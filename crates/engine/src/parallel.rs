//! Encryption and decryption on helper threads (the `parallel-crypto` feature).
//!
//! The thread that reads packets hands whole batches to the helpers in turn and goes on
//! reading; the thread that sends or writes the result takes the batches in the order they
//! were read, waiting for each one, so packets never change order.
//!
//! It adapts to the load: [`Load`] turns it on only while one thread is short of time. The rest
//! of the time the helpers sleep, and packets take the same path as without the feature.

use std::io;
use std::net::IpAddr;
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use oxiwg_platform::PacketBatch;
use tracing::debug;

/// Helper threads per direction.
const MAX_HELPERS: usize = 3;

/// How often [`Load`] decides.
const WINDOW: Duration = Duration::from_millis(20);

/// Decides whether one thread can keep up. The helpers start when it spends most of its time on
/// packets, whatever speed that is on this computer, and stop when traffic drops to half of what
/// it could do alone.
#[derive(Debug)]
pub struct Load {
    since: Instant,
    busy: Duration,
    bytes: usize,
    parallel: bool,
    /// Bytes per second one thread was handling when the helpers started.
    alone: f64,
}

impl Load {
    pub fn new(now: Instant) -> Self {
        Self {
            since: now,
            busy: Duration::ZERO,
            bytes: 0,
            parallel: false,
            alone: 0.0,
        }
    }

    /// Counts a batch about to be handled; `spent` is what the previous one took on this thread
    /// (zero if a helper got it). Returns whether to use the helpers.
    pub fn parallel(&mut self, now: Instant, bytes: usize, spent: Duration) -> bool {
        self.busy += spent;
        let elapsed = now.saturating_duration_since(self.since);
        if elapsed >= WINDOW {
            let rate = self.bytes as f64 / elapsed.as_secs_f64();
            let before = self.parallel;
            if before {
                self.parallel = rate > self.alone / 2.0;
            } else if self.busy > elapsed / 2 && elapsed < WINDOW * 2 {
                self.parallel = true;
                self.alone = rate;
            }
            if self.parallel != before {
                debug!(
                    parallel = self.parallel,
                    mbit = rate * 8.0 / 1e6,
                    "crypto threads"
                );
            }
            self.since = now;
            self.busy = Duration::ZERO;
            self.bytes = 0;
        }
        self.bytes += bytes;
        self.parallel
    }
}

/// A batch after encryption or decryption.
#[derive(Debug, Default)]
pub struct Processed {
    pub packets: PacketBatch,
    /// Decryption: source address of each packet.
    pub sources: Vec<IpAddr>,
    /// Bytes of IP packets processed.
    pub bytes: usize,
    /// Messages that passed authentication, keepalives included.
    pub authentic: usize,
    /// The batch it came from, kept to reuse its buffer.
    pub input: PacketBatch,
}

impl Processed {
    fn clear(&mut self) {
        self.packets.clear();
        self.sources.clear();
        self.bytes = 0;
        self.authentic = 0;
    }
}

/// Encrypts or decrypts one packet into the result.
type Cipher = dyn Fn(&[u8], &mut Processed) + Send;

struct Job {
    cipher: Box<Cipher>,
    work: Processed,
    done: SyncSender<Processed>,
}

/// The helper threads of one direction. They end when this is dropped, after what they have
/// queued.
pub struct Crew {
    helpers: Vec<SyncSender<Job>>,
    next: usize,
}

impl Crew {
    /// `name` tells the directions apart in the thread list.
    pub fn new(name: &str) -> Self {
        let cpus = thread::available_parallelism().map_or(1, usize::from);
        Self::with(name, cpus.saturating_sub(1).min(MAX_HELPERS))
    }

    fn with(name: &str, helpers: usize) -> Self {
        let start = |i: usize| -> io::Result<SyncSender<Job>> {
            let (jobs, todo) = sync_channel::<Job>(2);
            thread::Builder::new()
                .name(format!("oxiwg-{name}{i}"))
                .spawn(move || {
                    for Job {
                        cipher,
                        mut work,
                        done,
                    } in todo
                    {
                        work.clear();
                        let input = std::mem::take(&mut work.input);
                        for packet in input.iter() {
                            cipher(packet, &mut work);
                        }
                        work.input = input;
                        let _ = done.send(work);
                    }
                })?;
            Ok(jobs)
        };
        // Fewer helpers only means less speed.
        let helpers = (0..helpers)
            .map_while(|i| {
                start(i)
                    .inspect_err(|e| debug!(error = %e, "could not start a crypto thread"))
                    .ok()
            })
            .collect();
        Self { helpers, next: 0 }
    }

    /// Whether there are enough helpers to gain anything.
    pub fn is_useful(&self) -> bool {
        self.helpers.len() > 1
    }

    /// Queues `work.input` for the next helper. The result comes out of the returned channel;
    /// a helper that died (a panic) closes it, and that batch counts as lost on the way.
    /// Only call it while [`is_useful`](Self::is_useful).
    pub fn submit(
        &mut self,
        work: Processed,
        cipher: impl Fn(&[u8], &mut Processed) + Send + 'static,
    ) -> Receiver<Processed> {
        let (done, result) = sync_channel(1);
        if self.helpers.is_empty() {
            return result; // closed: all the helpers died since the last look
        }
        self.next = (self.next + 1) % self.helpers.len();
        let job = Job {
            cipher: Box::new(cipher),
            work,
            done,
        };
        if self.helpers[self.next].send(job).is_err() {
            self.helpers.remove(self.next); // don't lose the next ones too
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_follows_the_traffic() {
        let ms = Duration::from_millis;
        let mut now = Instant::now();
        let mut load = Load::new(now);
        let mut run = |bytes: usize, spent: Duration| {
            let mut last = false;
            for _ in 0..100 {
                now += ms(1);
                last = load.parallel(now, bytes, spent);
            }
            last
        };
        assert!(!run(1000, Duration::from_micros(100)), "10% busy");
        assert!(run(8000, Duration::from_micros(800)), "80% busy");
        assert!(run(6000, Duration::ZERO), "still more than half of it");
        assert!(!run(1000, Duration::ZERO), "quiet again");
        assert!(!run(1000, Duration::from_micros(100)));
    }

    #[test]
    fn a_burst_after_silence_does_not_start_the_helpers() {
        let start = Instant::now();
        let mut load = Load::new(start);
        assert!(!load.parallel(start + Duration::from_secs(5), 64_000, Duration::ZERO));
        assert!(!load.parallel(start + Duration::from_secs(10), 64_000, Duration::from_micros(60)));
    }

    #[test]
    fn results_come_out_in_the_order_they_went_in() {
        let mut crew = Crew::with("test", 3);
        let results: Vec<_> = (0..6u8)
            .map(|n| {
                let mut work = Processed::default();
                work.input.push(&[n, 0]);
                work.input.push(&[n, 1]);
                crew.submit(work, move |p, out| {
                    // The first ones take longest.
                    thread::sleep(Duration::from_millis(u64::from(6 - n)));
                    out.packets.push(p);
                    out.bytes += p.len();
                })
            })
            .collect();
        for (n, r) in results.into_iter().enumerate() {
            let work = r.recv().unwrap();
            let n = n as u8;
            assert_eq!(work.packets.iter().collect::<Vec<_>>(), [&[n, 0][..], &[n, 1]]);
            assert_eq!(work.bytes, 4);
        }
    }
}

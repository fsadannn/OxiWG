//! An engine whose `up` and `down` run on their own thread with a time limit.
//!
//! Both end in driver calls that nothing can cancel. If one never returned, the caller would
//! wait forever holding the service's state: the firewall stays on (no DNS) and no request is
//! answered. Past the limit the engine is given up: its thread is left to finish by itself,
//! and an engine that comes up that late is taken down again.

use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::time::{Duration, Instant};

use oxiwg_config::TunnelConfig;
use oxiwg_platform::{Engine, EthernetLink, PlatformError, Result, TunnelBackend, TunnelStats};
use tracing::{info, warn};

/// Closing an engine normally takes well under a second.
const DOWN_LIMIT: Duration = Duration::from_secs(10);

pub(crate) struct Guarded {
    engine: Engine,
    /// `None` once a call got stuck: its thread has it.
    backend: Option<Box<dyn TunnelBackend>>,
    down_limit: Duration,
}

impl Guarded {
    pub fn new(backend: Box<dyn TunnelBackend>) -> Self {
        Guarded {
            engine: backend.engine(),
            backend: Some(backend),
            down_limit: DOWN_LIMIT,
        }
    }

    /// A call never returned: this engine is lost and needs a new backend.
    pub fn is_stuck(&self) -> bool {
        self.backend.is_none()
    }

    fn stuck(&self) -> PlatformError {
        PlatformError::Other(format!(
            "the {} engine stopped responding; if it doesn't recover, quit OxiWG and open it again, or restart the computer",
            self.engine
        ))
    }

    fn run(
        &mut self,
        what: &'static str,
        limit: Duration,
        f: impl FnOnce(&mut dyn TunnelBackend) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        let engine = self.engine;
        let mut backend = self.backend.take().ok_or_else(|| self.stuck())?;
        let started = Instant::now();
        info!(%engine, "engine {what}: started");
        // No buffer: a send succeeds only if this side takes the engine back, so an engine
        // that finishes at the last moment is never lost in the channel.
        let (tx, rx) = sync_channel::<(Box<dyn TunnelBackend>, Result<()>)>(0);
        std::thread::spawn(move || {
            let result = f(backend.as_mut());
            if let Err(late) = tx.send((backend, result)) {
                let (mut backend, _) = late.0;
                warn!(%engine, took_ms = started.elapsed().as_millis() as u64, "engine {what}: finished too late; closing it");
                if let Err(e) = backend.down() {
                    warn!(%engine, error = %e, "could not close the late engine");
                }
            }
        });
        match rx.recv_timeout(limit) {
            Ok((backend, result)) => {
                self.backend = Some(backend);
                let took_ms = started.elapsed().as_millis() as u64;
                match &result {
                    Ok(()) => info!(%engine, took_ms, "engine {what}: done"),
                    Err(e) => warn!(%engine, took_ms, error = %e, "engine {what}: failed"),
                }
                result
            }
            Err(RecvTimeoutError::Timeout) => {
                warn!(%engine, limit_s = limit.as_secs(), "engine {what}: not responding; giving up on it");
                Err(self.stuck())
            }
            // The thread panicked; the crash report has the details.
            Err(RecvTimeoutError::Disconnected) => {
                warn!(%engine, "engine {what}: crashed");
                Err(self.stuck())
            }
        }
    }
}

impl TunnelBackend for Guarded {
    fn engine(&self) -> Engine {
        self.engine
    }

    fn up(&mut self, config: &TunnelConfig) -> Result<()> {
        let config = config.clone();
        self.run("up", self.up_limit(), move |b| b.up(&config))
    }

    fn down(&mut self) -> Result<()> {
        self.run("down", self.down_limit, |b| b.down())
    }

    fn set_config(&mut self, config: &TunnelConfig) -> Result<()> {
        let stuck = self.stuck();
        self.backend.as_mut().ok_or(stuck)?.set_config(config)
    }

    fn stats(&self) -> Result<TunnelStats> {
        self.backend
            .as_ref()
            .map_or_else(|| Ok(TunnelStats::default()), |b| b.stats())
    }

    fn interface_index(&self) -> Option<u64> {
        self.backend.as_ref()?.interface_index()
    }

    fn ethernet_link(&self) -> Option<EthernetLink> {
        self.backend.as_ref()?.ethernet_link()
    }

    fn up_limit(&self) -> Duration {
        self.backend.as_ref().map_or(self.down_limit, |b| b.up_limit())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, Sender, channel};

    /// Each `up` waits for a message; `down` reports that it ran.
    struct Slow(Receiver<()>, Sender<()>);

    impl TunnelBackend for Slow {
        fn engine(&self) -> Engine {
            Engine::Tap
        }
        fn up(&mut self, _: &TunnelConfig) -> Result<()> {
            let _ = self.0.recv();
            Ok(())
        }
        fn down(&mut self) -> Result<()> {
            let _ = self.1.send(());
            Ok(())
        }
        fn set_config(&mut self, _: &TunnelConfig) -> Result<()> {
            Ok(())
        }
        fn stats(&self) -> Result<TunnelStats> {
            Ok(TunnelStats::default())
        }
        fn interface_index(&self) -> Option<u64> {
            Some(1)
        }
        fn up_limit(&self) -> Duration {
            Duration::from_millis(100)
        }
    }

    #[test]
    fn an_engine_that_comes_up_too_late_is_given_up_and_closed() {
        let config: TunnelConfig =
            "[Interface]\nPrivateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress=10.0.0.2/32\n"
                .parse()
                .unwrap();
        let ((go, wait), (closed_tx, closed)) = (channel(), channel());
        let mut g = Guarded::new(Box::new(Slow(wait, closed_tx)));
        let e = g.up(&config).unwrap_err().to_string();
        assert!(e.contains("TAP engine stopped responding"), "{e}");
        assert!(g.is_stuck() && g.interface_index().is_none());
        assert!(g.down().is_err(), "nothing left to close");
        // The driver call returns at last.
        go.send(()).unwrap();
        closed.recv_timeout(Duration::from_secs(5)).unwrap();
    }
}

//! The last log lines, kept in memory: on a phone there is no console and no log file to look
//! at, so the app shows them itself.

use std::collections::VecDeque;
use std::fmt::{self, Write};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

const MAX_LINES: usize = 400;

static LINES: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());
static START: OnceLock<Instant> = OnceLock::new();

struct Memory;

struct Fields<'a>(&'a mut String);

impl Visit for Fields<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let _ = match field.name() {
            "message" => write!(self.0, " {value:?}"),
            // `log` crate records carry where they come from as fields.
            name if name.starts_with("log.") => Ok(()),
            name => write!(self.0, " {name}={value:?}"),
        };
    }
}

impl<S: Subscriber> Layer<S> for Memory {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let secs = START.get_or_init(Instant::now).elapsed().as_secs_f32();
        let mut line = format!("{secs:9.2} {:5}", event.metadata().level());
        event.record(&mut Fields(&mut line));
        let mut lines = LINES.lock().unwrap_or_else(|e| e.into_inner());
        if lines.len() == MAX_LINES {
            lines.pop_front();
        }
        lines.push_back(line);
    }
}

/// Starts keeping the log. More calls do nothing.
pub fn init_logging() {
    START.get_or_init(Instant::now);
    let filter = Targets::new()
        .with_default(LevelFilter::from_level(Level::WARN))
        .with_target("oxiwg", Level::INFO);
    let _ = tracing_subscriber::registry()
        .with(Memory.with_filter(filter))
        .try_init();
}

/// The last lines, oldest first. Each starts with the seconds since [`init_logging`] (time
/// asleep not counted).
pub fn recent_log() -> String {
    let lines = LINES.lock().unwrap_or_else(|e| e.into_inner());
    lines.iter().fold(String::new(), |mut all, line| {
        all.push_str(line);
        all.push('\n');
        all
    })
}

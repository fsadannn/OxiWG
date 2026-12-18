//! Local reports. Nothing here sends anything anywhere: OxiWG has no telemetry.
//!
//! - [`crash`]: every build saves a panic's message, location and backtrace to a file, and the
//!   tray shows it on its next start.
//! - `usage` (only with the `usage-log` feature, built by `cargo xtask dist-log`): a local,
//!   rotating log of usage events and of the service log, a temporary verbose mode, and a zip
//!   export of it all for analysis.

pub mod crash;
#[cfg(feature = "usage-log")]
pub mod usage;
#[cfg(feature = "usage-log")]
pub mod zip;

/// Records a usage event in the usage log; does nothing (and compiles to nothing) in builds
/// without the `usage-log` feature, so call sites need no `cfg`.
///
/// ```ignore
/// oxiwg_reports::usage!("connect", { "tunnel": name, "engine": engine.to_string() });
/// ```
#[cfg(feature = "usage-log")]
#[macro_export]
macro_rules! usage {
    ($event:expr, { $($key:literal : $value:expr),* $(,)? }) => {
        $crate::usage::record($event, $crate::usage::__json!({ $($key: $value),* }))
    };
    ($event:expr) => {
        $crate::usage::record($event, $crate::usage::__json!({}))
    };
}

/// Records a usage event in the usage log; does nothing (and compiles to nothing) in builds
/// without the `usage-log` feature, so call sites need no `cfg`.
#[cfg(not(feature = "usage-log"))]
#[macro_export]
macro_rules! usage {
    // The values are borrowed in dead code, so the variables they name count as used, and
    // nothing is evaluated or kept in the binary.
    ($event:expr, { $($key:literal : $value:expr),* $(,)? }) => {
        if false {
            let _ = ($event, $(&$value,)*);
        }
    };
    ($event:expr) => {};
}

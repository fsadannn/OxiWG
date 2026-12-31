//! CPU time of the engine's threads. The whole process's also counts the app's window, which
//! can cost more than the tunnel.

use std::collections::BTreeMap;

/// Milliseconds per thread name, without the `oxiwg-` prefix.
pub type ThreadCpu = BTreeMap<String, u64>;

/// What each running engine thread has used so far. Empty where there is no `/proc`.
pub fn engine_threads() -> ThreadCpu {
    let mut used = ThreadCpu::new();
    let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
        return used;
    };
    for task in tasks.flatten() {
        // A thread may end while this runs.
        let Ok(stat) = std::fs::read_to_string(task.path().join("stat")) else {
            continue;
        };
        if let Some((name, ms)) = parse(&stat) {
            *used.entry(name).or_default() += ms;
        }
    }
    used
}

fn parse(stat: &str) -> Option<(String, u64)> {
    // `tid (name) state ...`; user and system time are the 12th and 13th fields after the name.
    let (start, rest) = stat.rsplit_once(')')?;
    let name = start.split_once('(')?.1.strip_prefix("oxiwg-")?;
    let mut times = rest.split_whitespace().skip(11);
    let ticks = times.next()?.parse::<u64>().ok()? + times.next()?.parse::<u64>().ok()?;
    // The kernel always reports 100 ticks a second to programs on ARM and x86.
    Some((name.to_owned(), ticks * 10))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_the_engines_threads() {
        let stat = |name: &str| format!("77 ({name}) S 1 1 1 0 -1 4 9 9 9 9 120 34 0 0 20 0 1 0 5");
        assert_eq!(parse(&stat("oxiwg-udp")), Some(("udp".into(), 1540)));
        assert_eq!(parse(&stat("1.raster (x)")), None);
    }
}

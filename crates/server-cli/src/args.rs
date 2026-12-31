//! Command line arguments: words and `--options`, in any order.

/// Options that take a value.
const WITH_VALUE: &[&str] = &[
    "--interface",
    "--config-dir",
    "--ip",
    "--endpoint",
    "--dns",
    "--allowed-ips",
    "--mtu",
    "--keepalive",
    "--save-config",
    "--port",
    "--person",
    "--warn-unused",
    "--warn-keys",
    "--isolate",
    "--expires",
];
const FLAGS: &[&str] = &[
    "--conf",
    "--qr",
    "--dry-run",
    "--yes",
    "--force",
    "--keep-old",
    "--cancel",
    "--once",
    "--help",
    "--version",
];
const SHORT: &[(&str, &str)] = &[
    ("-i", "--interface"),
    ("-y", "--yes"),
    ("-h", "--help"),
    ("-V", "--version"),
];

#[derive(Debug, Default)]
pub struct Args {
    pub words: Vec<String>,
    options: Vec<(&'static str, String)>,
    flags: Vec<&'static str>,
}

impl Args {
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut parsed = Self::default();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            if !arg.starts_with('-') || arg == "-" {
                parsed.words.push(arg);
                continue;
            }
            let (name, inline) = match arg.split_once('=') {
                Some((n, v)) => (n.to_owned(), Some(v.to_owned())),
                None => (arg, None),
            };
            let long = SHORT
                .iter()
                .find(|(s, _)| *s == name)
                .map_or(name.as_str(), |(_, l)| l);
            if let Some(flag) = FLAGS.iter().find(|f| **f == long) {
                if inline.is_some() {
                    return Err(format!("{flag} takes no value"));
                }
                parsed.flags.push(flag);
            } else if let Some(option) = WITH_VALUE.iter().find(|o| **o == long) {
                if parsed.option(option).is_some() {
                    return Err(format!("{option} is repeated"));
                }
                let value = inline.or_else(|| args.next());
                let value = value.ok_or_else(|| format!("{option} needs a value"))?;
                parsed.options.push((option, value));
            } else {
                return Err(format!("unknown option {name}"));
            }
        }
        Ok(parsed)
    }

    pub fn option(&self, name: &str) -> Option<&str> {
        self.options
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn flag(&self, name: &str) -> bool {
        self.flags.contains(&name)
    }

    /// Fails if there is any option other than `allowed` and the ones every command takes, so
    /// that nothing the user asked for is silently ignored.
    pub fn only(&self, allowed: &[&str]) -> Result<(), String> {
        const EVERYWHERE: &[&str] = &["--interface", "--config-dir"];
        let used = self
            .options
            .iter()
            .map(|(n, _)| *n)
            .chain(self.flags.iter().copied());
        for name in used {
            if !allowed.contains(&name) && !EVERYWHERE.contains(&name) {
                return Err(format!("this command doesn't take {name}"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> Result<Args, String> {
        Args::parse(line.split_whitespace().map(str::to_owned))
    }

    #[test]
    fn takes_options_anywhere() {
        let a = parse("-i wg1 add --conf celu --ip=10.8.0.9").unwrap();
        assert_eq!(a.words, ["add", "celu"]);
        assert_eq!(
            (a.option("--interface"), a.option("--ip")),
            (Some("wg1"), Some("10.8.0.9"))
        );
        assert!(a.flag("--conf") && !a.flag("--qr"));
        assert!(a.only(&["--conf", "--ip"]).is_ok());
        assert!(a.only(&["--conf"]).is_err());
    }

    #[test]
    fn refuses_what_it_does_not_know() {
        for bad in ["--nope", "--ip", "--yes=1", "--ip 1 --ip 2"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}

//! Stored tunnels: `<name>.conf` (protected, see `secret.rs`) plus `<name>.json` with its settings.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use oxiwg_config::{ParseError, TunnelConfig};
use oxiwg_ipc::TunnelSettings;
use thiserror::Error;
use tracing::{info, warn};

use crate::secret::{self, CONF_EXT};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("invalid tunnel name `{0}`: use 1-15 letters, digits or `_=+.-`")]
    InvalidName(String),
    #[error("the tunnel name `{0}` can't be used: it starts with `-` or is reserved by Windows")]
    ReservedName(String),
    #[error("no tunnel named `{0}`")]
    NotFound(String),
    #[error("invalid configuration: {0}")]
    Config(#[from] ParseError),
    #[error("invalid settings for `{0}`: {1}")]
    Settings(String, serde_json::Error),
    #[error(transparent)]
    Io(#[from] io::Error),
}

type Result<T> = std::result::Result<T, StoreError>;

/// Same rule as `wg-quick` interface names, so a name can later become an interface name.
pub fn validate_name(name: &str) -> Result<()> {
    let ok = (1..=15).contains(&name.len())
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_=+.-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(StoreError::InvalidName(name.into()))
    }
}

/// For a tunnel that doesn't exist yet: also refuses names that bring trouble. Tunnels already saved
/// with one still work, and can be renamed.
pub fn validate_new_name(name: &str) -> Result<()> {
    validate_name(name)?;
    // Other programs would take it for an option.
    if name.starts_with('-') {
        return Err(StoreError::ReservedName(name.into()));
    }
    // Device names on Windows, with any extension. Refused everywhere, so a tunnel can move between systems.
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    let numbered = |prefix: &str| {
        stem.strip_prefix(prefix)
            .is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
    };
    if ["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str()) || numbered("COM") || numbered("LPT") {
        return Err(StoreError::ReservedName(name.into()));
    }
    Ok(())
}

#[derive(Debug)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// Default directory, overridable with `OXIWG_DATA_DIR`.
    pub fn default_dir() -> PathBuf {
        if let Some(d) = std::env::var_os("OXIWG_DATA_DIR") {
            return d.into();
        }
        if cfg!(windows) {
            let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
            PathBuf::from(base).join("OxiWG").join("tunnels")
        } else if cfg!(target_os = "macos") {
            "/Library/Application Support/OxiWG/tunnels".into()
        } else {
            "/etc/oxiwg/tunnels".into()
        }
    }

    pub fn open(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        match secret::restrict_dir(&dir) {
            // Each file is private by itself there; the folder only adds to it.
            Err(e) if cfg!(windows) => warn!(error = %e, "could not restrict the tunnels' folder"),
            r => r?,
        }
        let store = Store { dir };
        store.convert_outdated();
        Ok(store)
    }

    /// Saves again the tunnels only this account can open (see [`secret`]).
    fn convert_outdated(&self) {
        for name in self.names().unwrap_or_default() {
            let path = self.conf_path(&name);
            let converted = secret::read(&path).and_then(|c| {
                if c.outdated {
                    write_private(&path, &secret::protect(&c.data)?)?;
                }
                Ok(c.outdated)
            });
            match converted {
                Ok(true) => info!(%name, "tunnel file converted for the service and the on-demand helper"),
                Ok(false) => {}
                Err(e) => warn!(%name, error = %e, "can't open this tunnel's file"),
            }
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn conf_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.{CONF_EXT}"))
    }

    fn settings_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.json"))
    }

    /// Stored tunnel names, sorted.
    pub fn names(&self) -> Result<Vec<String>> {
        let suffix = format!(".{CONF_EXT}");
        let mut names: Vec<String> = fs::read_dir(&self.dir)?
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter_map(|f| f.strip_suffix(&suffix).map(str::to_owned))
            .filter(|n| validate_name(n).is_ok())
            .collect();
        names.sort();
        Ok(names)
    }

    pub fn exists(&self, name: &str) -> bool {
        validate_name(name).is_ok() && self.conf_path(name).exists()
    }

    fn check(&self, name: &str) -> Result<()> {
        validate_name(name)?;
        if self.conf_path(name).exists() {
            Ok(())
        } else {
            Err(StoreError::NotFound(name.into()))
        }
    }

    /// Validates and stores a `.conf`, replacing one with the same name. Its settings are kept.
    pub fn import(&self, name: &str, conf: &str) -> Result<()> {
        if !self.exists(name) {
            validate_new_name(name)?;
        }
        conf.parse::<TunnelConfig>()?;
        write_private(&self.conf_path(name), &secret::protect(conf.as_bytes())?)?;
        Ok(())
    }

    /// The `.conf` as stored, keys included (for the editor).
    pub fn conf_text(&self, name: &str) -> Result<String> {
        self.check(name)?;
        let bytes = secret::read(&self.conf_path(name))?.data;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub fn config(&self, name: &str) -> Result<TunnelConfig> {
        self.check(name)?;
        let bytes = secret::read(&self.conf_path(name))?.data;
        Ok(String::from_utf8_lossy(&bytes).parse()?)
    }

    /// Settings of a tunnel; the defaults if it has none yet.
    pub fn settings(&self, name: &str) -> Result<TunnelSettings> {
        self.check(name)?;
        match fs::read(self.settings_path(name)) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| StoreError::Settings(name.into(), e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(TunnelSettings::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn set_settings(&self, name: &str, settings: &TunnelSettings) -> Result<()> {
        self.check(name)?;
        let json = serde_json::to_vec_pretty(settings).map_err(|e| StoreError::Settings(name.into(), e))?;
        write_private(&self.settings_path(name), &json)?;
        Ok(())
    }

    pub fn remove(&self, name: &str) -> Result<()> {
        self.check(name)?;
        fs::remove_file(self.conf_path(name))?;
        match fs::remove_file(self.settings_path(name)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}

/// Writes to a temp file and renames it, so a crash never leaves a half-written file.
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    io::Write::write_all(&mut secret::create_private(&tmp)?, data)?;
    fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_names_that_bring_trouble_are_refused() {
        for bad in [
            "-x", "--help", "CON", "nul", "aux.home", "com1", "LPT9.x", "../x", "",
        ] {
            assert!(validate_new_name(bad).is_err(), "{bad}");
        }
        for good in [
            "home", "a-b", "_x", "console", "com", "com10", "comx", "nul-1", "my.con",
        ] {
            assert!(validate_new_name(good).is_ok(), "{good}");
        }
    }

    #[test]
    fn a_tunnel_already_saved_with_a_refused_name_still_works() {
        let dir = std::env::temp_dir().join(format!("oxiwg-names-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = Store::open(&dir).unwrap();
        let conf = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";
        assert!(matches!(
            store.import("-old", conf),
            Err(StoreError::ReservedName(_))
        ));
        write_private(
            &store.conf_path("-old"),
            &secret::protect(conf.as_bytes()).unwrap(),
        )
        .unwrap();
        assert_eq!(store.names().unwrap(), ["-old"]);
        store.import("-old", conf).unwrap();
        assert_eq!(store.conf_text("-old").unwrap(), conf);
        store.remove("-old").unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }
}

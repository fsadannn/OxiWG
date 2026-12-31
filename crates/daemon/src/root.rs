//! The service's data folder on Windows, `%ProgramData%\OxiWG`.
//!
//! Every user of the computer may create things in `%ProgramData%`, and by default in the folders
//! inside too. Without this, another user could create the folder (or `crashes` in it) first, as a
//! link to somewhere else, and the service would write and delete files there with its own rights.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL,
};

use crate::secret;

/// Makes sure that only the service's accounts can change what is in `root`, which is created if
/// needed. What somebody else put there, or in its folders, is set aside under another name.
/// Everyone can read it, for the button that opens it; the tunnels' folder is private by itself.
pub fn secure(root: &Path) -> io::Result<()> {
    set_aside_if_foreign(root)?;
    fs::create_dir_all(root)?;
    // Links first, so that the access list doesn't get to where they go.
    set_aside_foreign_in(root)?;
    match secret::protect_root(root) {
        // Only without administrator's rights, and then there is nothing to abuse.
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Ok(()),
        r => r?,
    }
    // And what could be created until then.
    if is_foreign(root)? {
        return Err(foreign(root));
    }
    set_aside_foreign_in(root)?;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        // The tunnels' files are checked one by one when they are read.
        if entry.file_type()?.is_dir() && entry.file_name() != "tunnels" {
            set_aside_foreign_in(&entry.path())?;
        }
    }
    Ok(())
}

fn foreign(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{} was created by another user of this computer", path.display()),
    )
}

/// Opens the file or folder itself: a link isn't followed.
fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// Whether `path` is a link, or was created by neither the service nor an administrator.
fn is_foreign(path: &Path) -> io::Result<bool> {
    let link = fs::symlink_metadata(path)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    Ok(link || !secret::is_trusted(&open(path)?)?)
}

fn set_aside_if_foreign(path: &Path) -> io::Result<()> {
    match is_foreign(path) {
        Ok(false) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        // One whose owner can't even be read isn't ours either.
        Ok(true) | Err(_) => {}
    }
    fs::rename(path, aside(path)).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", foreign(path))))
}

fn aside(path: &Path) -> PathBuf {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".untrusted-{}", now.as_nanos()));
    name.into()
}

fn set_aside_foreign_in(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        // Already aside.
        if !entry.file_name().to_string_lossy().contains(".untrusted-") {
            set_aside_if_foreign(&entry.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_are_set_aside_and_our_files_stay() {
        let base = std::env::temp_dir().join(format!("oxiwg-root-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let (root, elsewhere) = (base.join("OxiWG"), base.join("elsewhere"));
        fs::create_dir_all(root.join("usage")).unwrap();
        fs::create_dir_all(&elsewhere).unwrap();
        fs::write(root.join("history.json"), "[]").unwrap();
        fs::write(elsewhere.join("keep.txt"), "x").unwrap();
        // Junctions, which anyone can create.
        let junction = |link: &Path| {
            let made = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .args([link, &elsewhere])
                .output()
                .unwrap();
            assert!(made.status.success(), "{made:?}");
        };
        junction(&root.join("crashes"));
        junction(&root.join("usage").join("x"));

        secure(&root).unwrap();
        assert!(!root.join("crashes").exists());
        assert!(!root.join("usage").join("x").exists());
        assert_eq!(fs::read_to_string(root.join("history.json")).unwrap(), "[]");
        assert!(elsewhere.join("keep.txt").exists());
        // Again, with nothing to do, and still writable for us.
        secure(&root).unwrap();
        fs::write(root.join("oxiwg-service.log"), "x").unwrap();

        // The folder itself is a link.
        let linked = base.join("Linked");
        junction(&linked);
        secure(&linked).unwrap();
        assert_eq!(fs::read_dir(&linked).unwrap().count(), 0);
        assert!(elsewhere.join("keep.txt").exists());
        let _ = fs::remove_dir_all(&base);
    }
}

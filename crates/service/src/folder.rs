//! Who can change the programs in a folder (Windows). The installed service runs as SYSTEM, so
//! whoever can replace its program can do anything on the computer.

// Reading owners and access lists needs the Windows API.
#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::null_mut;

use oxiwg_ipc::transport::current_user;
use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_WRITE, LocalFree};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, INHERIT_ONLY_ACE,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_DATA, READ_CONTROL,
    WRITE_DAC, WRITE_OWNER,
};

/// Rights that let somebody swap what a folder holds, or the folder itself.
const REPLACE: u32 = DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
/// Rights that let somebody change a file, or add one to a folder.
const WRITE: u32 = REPLACE | FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE;

/// SYSTEM, administrators, Windows' own installer, and "the owner", who is checked apart.
const TRUSTED: [&str; 4] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    "S-1-3-4",
];

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;

/// Whether only administrators (and who runs this, who is one) can change the program `exe`, its
/// folder and the folders above it.
pub fn is_protected(exe: &Path) -> io::Result<bool> {
    let exe = exe.canonicalize()?;
    let me = current_user()?;
    for (depth, path) in exe.ancestors().enumerate() {
        // The program and its folder; above it, adding things next to ours does no harm.
        let rights = if depth < 2 { WRITE } else { REPLACE };
        if others_have(path, rights, &me)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether someone besides the trusted accounts and `me` owns `path` or has one of `rights` on it.
fn others_have(path: &Path, rights: u32, me: &str) -> io::Result<bool> {
    let file: File = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let trusted = |sid: &str| sid == me || TRUSTED.contains(&sid);
    let (mut owner, mut dacl, mut descriptor): (PSID, *mut ACL, PSECURITY_DESCRIPTOR) =
        (null_mut(), null_mut(), null_mut());
    // SAFETY: open file; the owner and the access list point into the descriptor, which Descriptor
    // frees after their last use.
    unsafe {
        let code = GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        );
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let _descriptor = Descriptor(descriptor);
        // No access list: everyone can do anything.
        if dacl.is_null() || !trusted(&sid_text(owner)?) {
            return Ok(true);
        }
        for i in 0..u32::from((*dacl).AceCount) {
            let mut ace = null_mut();
            if GetAce(dacl, i, &mut ace) == 0 {
                return Err(io::Error::last_os_error());
            }
            let header = &*ace.cast::<ACE_HEADER>();
            let allows = matches!(
                header.AceType,
                ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE
            );
            if !allows || u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
                continue;
            }
            // Both types start the same: header, rights, SID.
            let ace = ace.cast::<ACCESS_ALLOWED_ACE>();
            if (*ace).Mask & rights != 0 {
                let sid: PSID = (&raw mut (*ace).SidStart).cast();
                if !trusted(&sid_text(sid)?) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by GetSecurityInfo with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

/// SAFETY: `sid` is a valid SID.
unsafe fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text = null_mut();
    // SAFETY: as the caller promises; the text is NUL-terminated and freed after copying it.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn icacls(path: &Path, args: &[&str]) {
        let out = std::process::Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }

    #[test]
    fn a_folder_other_users_can_change_is_told_apart() {
        // In Windows' own folder, because the temporary one could be anywhere. Needs an administrator,
        // as on the CI runner.
        let base = Path::new(&std::env::var_os("ProgramFiles").unwrap())
            .join(format!("oxiwg-folder-{}", std::process::id()));
        let folder = base.join("app");
        if std::fs::create_dir_all(&folder).is_err() {
            return;
        }
        let exe = folder.join("x.exe");
        std::fs::write(&exe, "x").unwrap();
        assert!(is_protected(&exe).unwrap());
        // Reading and running is fine.
        icacls(&folder, &["/grant", "*S-1-5-11:(OI)(CI)RX"]);
        assert!(is_protected(&exe).unwrap());
        // Adding files next to the program isn't, but it is in the folder above.
        icacls(&base, &["/grant", "*S-1-5-11:(WD,AD)"]);
        assert!(is_protected(&exe).unwrap());
        icacls(&folder, &["/grant", "*S-1-5-11:(WD)"]);
        assert!(!is_protected(&exe).unwrap());
        icacls(&folder, &["/remove", "*S-1-5-11"]);
        assert!(is_protected(&exe).unwrap());
        // Replacing the whole folder from above.
        icacls(&base, &["/grant", "*S-1-5-11:(DC)"]);
        assert!(!is_protected(&exe).unwrap());
        icacls(&base, &["/remove", "*S-1-5-11"]);
        // Only the program itself.
        icacls(&exe, &["/grant", "*S-1-5-11:M"]);
        assert!(!is_protected(&exe).unwrap());
        std::fs::remove_dir_all(&base).unwrap();
    }
}

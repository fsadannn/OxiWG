//! Protection of `.conf` files at rest, since they hold private keys.
//!
//! - Windows: DPAPI in the computer's scope, in files only SYSTEM and administrators can open.
//!   The service runs as SYSTEM when it is installed and as the user, elevated, when it is
//!   started on demand, and both have to open the same tunnels. The computer's scope lets any
//!   account of this computer decrypt, so the file's access list is what keeps other users out,
//!   and only files that SYSTEM, an administrator or this same user created are believed.
//!   (Versions up to 0.1.5 used the scope of the account that saved the tunnel, which the other
//!   one could not open; those files are converted by [`Store::open`](crate::Store::open).)
//! - Unix: plain text in a root-only directory (`0700`, files `0600`), like `/etc/wireguard`.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// File extension of a stored tunnel.
pub const CONF_EXT: &str = if cfg!(windows) { "conf.dpapi" } else { "conf" };

/// A `.conf` read from disk.
pub struct Opened {
    pub data: Vec<u8>,
    /// Saved in a way only one account can open: worth saving again.
    pub outdated: bool,
}

/// Reads and decrypts a stored `.conf`.
pub fn read(path: &Path) -> io::Result<Opened> {
    let mut file = File::open(path)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    #[cfg(windows)]
    return windows::open(&file, &data);
    #[cfg(not(windows))]
    Ok(Opened {
        data,
        outdated: false,
    })
}

#[cfg(not(windows))]
pub fn protect(data: &[u8]) -> io::Result<Vec<u8>> {
    Ok(data.to_vec())
}

/// Creates (or empties) a file only the service's accounts can open.
#[cfg(not(windows))]
pub fn create_private(path: &Path) -> io::Result<File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(path)
}

/// Makes a folder private to the service's accounts.
#[cfg(not(windows))]
pub fn restrict_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let _ = dir;
    Ok(())
}

#[cfg(windows)]
pub use windows::{create_private, is_trusted, protect, protect_root, restrict_dir};

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_INVALID_OWNER, ERROR_PATH_NOT_FOUND, GENERIC_WRITE, INVALID_HANDLE_VALUE,
        LocalFree, NTE_BAD_KEY_STATE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
        SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
        CryptUnprotectData,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    };
    use windows_sys::Win32::Storage::FileSystem::{CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL};

    use super::Opened;

    /// Stored next to the encrypted data; tells the computer-wide files from the older ones.
    const DESCRIPTION: &str = "OxiWG tunnel (this computer)";
    /// SYSTEM, administrators and the owner (an administrator, except in a developer's tests).
    const FILE_ACCESS: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)";
    const DIR_ACCESS: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)";
    /// The data folder: the same, and everyone else only reads.
    const ROOT_ACCESS: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)(A;OICI;0x1200a9;;;BU)";
    const SYSTEM: &str = "S-1-5-18";
    const ADMINISTRATORS: &str = "S-1-5-32-544";

    fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain(Some(0)).collect()
    }

    /// SAFETY: `text` is null or a NUL-terminated string from an API that allocates with
    /// LocalAlloc; it is freed here.
    unsafe fn take_string(text: *mut u16) -> String {
        if text.is_null() {
            return String::new();
        }
        // SAFETY: as the caller promises.
        unsafe {
            let n = (0..).take_while(|&i| *text.add(i) != 0).count();
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
            LocalFree(text.cast());
            s
        }
    }

    fn blob(data: &[u8]) -> io::Result<CRYPT_INTEGER_BLOB> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(data.len()).map_err(io::Error::other)?,
            pbData: data.as_ptr().cast_mut(),
        })
    }

    /// SAFETY: `out` was filled by a DPAPI call that succeeded; it is freed here.
    unsafe fn take_blob(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        // SAFETY: as the caller promises: `cbData` bytes allocated with LocalAlloc.
        unsafe {
            let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            LocalFree(out.pbData.cast());
            bytes
        }
    }

    const EMPTY: CRYPT_INTEGER_BLOB = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    fn encrypt(data: &[u8], description: &str, scope: u32) -> io::Result<Vec<u8>> {
        let (input, description, mut out) = (blob(data)?, wide(description), EMPTY);
        let flags = scope | CRYPTPROTECT_UI_FORBIDDEN;
        // SAFETY: `input` and `description` outlive the call; `out` is filled by it.
        unsafe {
            if CryptProtectData(
                &input,
                description.as_ptr(),
                null(),
                null(),
                null(),
                flags,
                &mut out,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(take_blob(out))
        }
    }

    pub fn protect(data: &[u8]) -> io::Result<Vec<u8>> {
        encrypt(data, DESCRIPTION, CRYPTPROTECT_LOCAL_MACHINE)
    }

    /// Decrypts what was read from `file`.
    pub fn open(file: &File, data: &[u8]) -> io::Result<Opened> {
        let (input, mut out, mut description) = (blob(data)?, EMPTY, null_mut());
        // SAFETY: `input` outlives the call; the outputs are filled by it.
        let (data, description) = unsafe {
            let flags = CRYPTPROTECT_UI_FORBIDDEN;
            if CryptUnprotectData(&input, &mut description, null(), null(), null(), flags, &mut out) == 0 {
                let e = io::Error::last_os_error();
                // The helper gets the first one for a file of the service. The service gets one of
                // the others for a file of the user: SYSTEM has no folder with that user's keys.
                let other_account = [
                    NTE_BAD_KEY_STATE,
                    ERROR_FILE_NOT_FOUND as i32,
                    ERROR_PATH_NOT_FOUND as i32,
                ];
                return Err(if e.raw_os_error().is_some_and(|c| other_account.contains(&c)) {
                    io::Error::other(
                        "an older OxiWG saved this tunnel for the other way of running it (installed as a \
                         service, or started on demand) and it can't be opened from this one: switch back \
                         once, or import the .conf again",
                    )
                } else {
                    e
                });
            }
            (take_blob(out), take_string(description))
        };
        if description != DESCRIPTION {
            // Only this account could have encrypted it.
            return Ok(Opened { data, outdated: true });
        }
        // Any account of the computer could have.
        if !is_trusted(file)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "this tunnel was not saved by OxiWG: another user of this computer created its file",
            ));
        }
        Ok(Opened {
            data,
            outdated: false,
        })
    }

    /// Whether SYSTEM, an administrator or this same user created a file or folder.
    pub fn is_trusted(file: &File) -> io::Result<bool> {
        let owner = owner(file)?;
        Ok(owner == SYSTEM || owner == ADMINISTRATORS || owner == oxiwg_ipc::transport::current_user()?)
    }

    /// The SID of a file's owner.
    fn owner(file: &File) -> io::Result<String> {
        let (mut sid, mut descriptor): (PSID, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut());
        // SAFETY: open file; the SID points into the descriptor, freed after its last use.
        unsafe {
            let code = GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut sid,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            );
            if code != 0 {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            let mut text = null_mut();
            let ok = ConvertSidToStringSidW(sid, &mut text);
            let e = io::Error::last_os_error();
            LocalFree(descriptor);
            if ok == 0 { Err(e) } else { Ok(take_string(text)) }
        }
    }

    /// A security descriptor from its text form.
    struct Descriptor(PSECURITY_DESCRIPTOR);

    impl Descriptor {
        fn new(sddl: &str) -> io::Result<Self> {
            let (sddl, mut d) = (wide(sddl), null_mut());
            // SAFETY: NUL-terminated text; the descriptor is freed in Drop.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut d,
                    null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Descriptor(d))
        }
    }

    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
            unsafe { LocalFree(self.0) };
        }
    }

    /// Always a new file: writing into one somebody else created would leave it theirs.
    pub fn create_private(path: &Path) -> io::Result<File> {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let name = wide(path);
        let create = |sddl: &str| {
            let descriptor = Descriptor::new(sddl)?;
            let security = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor.0,
                bInheritHandle: 0,
            };
            // SAFETY: the name and the descriptor outlive the call; the handle is owned at once.
            unsafe {
                let h = CreateFileW(
                    name.as_ptr(),
                    GENERIC_WRITE,
                    0,
                    &security,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL,
                    null_mut(),
                );
                if h == INVALID_HANDLE_VALUE {
                    return Err(io::Error::last_os_error());
                }
                Ok(File::from(OwnedHandle::from_raw_handle(h)))
            }
        };
        // Owned by the administrators, so that the service and the helper believe each other's
        // files. Only an administrator may say so; anyone else (tests) owns their own.
        match create(&format!("O:BA{FILE_ACCESS}")) {
            Err(e) if e.raw_os_error() == Some(ERROR_INVALID_OWNER as i32) => create(FILE_ACCESS),
            r => r,
        }
    }

    pub fn restrict_dir(dir: &Path) -> io::Result<()> {
        set_access(dir, DIR_ACCESS)
    }

    pub fn protect_root(dir: &Path) -> io::Result<()> {
        set_access(dir, ROOT_ACCESS)
    }

    fn set_access(dir: &Path, sddl: &str) -> io::Result<()> {
        let descriptor = Descriptor::new(sddl)?;
        let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut::<ACL>());
        // SAFETY: valid descriptor; the access list points into it and is only used while it lives.
        unsafe {
            if GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted) == 0 {
                return Err(io::Error::last_os_error());
            }
            let code = SetNamedSecurityInfoW(
                wide(dir).as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null(),
            );
            if code != 0 {
                return Err(io::Error::from_raw_os_error(code as i32));
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn protect_for_this_account(data: &[u8]) -> io::Result<Vec<u8>> {
        encrypt(data, "", 0)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::Store;

    const CONF: &str = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";

    #[test]
    fn a_tunnel_saved_for_one_account_is_converted() {
        let dir = std::env::temp_dir().join(format!("oxiwg-secret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("old.{CONF_EXT}"));
        std::fs::write(&path, windows::protect_for_this_account(CONF.as_bytes()).unwrap()).unwrap();
        assert!(read(&path).unwrap().outdated);

        let store = Store::open(&dir).unwrap();
        let opened = read(&path).unwrap();
        assert!(!opened.outdated);
        assert_eq!(opened.data, CONF.as_bytes());
        assert_eq!(store.conf_text("old").unwrap(), CONF);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

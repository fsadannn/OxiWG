//! Protection of `.conf` files at rest, since they hold private keys.
//!
//! - Windows: DPAPI in the service account's scope (SYSTEM), like the official WireGuard
//!   client, so only the service can read them even though `%ProgramData%` is readable.
//! - Unix: plain text in a root-only directory (`0700`, files `0600`), like `/etc/wireguard`.

/// File extension of a stored tunnel.
pub const CONF_EXT: &str = if cfg!(windows) { "conf.dpapi" } else { "conf" };

#[cfg(not(windows))]
pub fn protect(data: &[u8]) -> std::io::Result<Vec<u8>> {
    Ok(data.to_vec())
}

#[cfg(not(windows))]
pub fn unprotect(data: &[u8]) -> std::io::Result<Vec<u8>> {
    Ok(data.to_vec())
}

#[cfg(windows)]
pub use dpapi::{protect, unprotect};

#[cfg(windows)]
#[allow(unsafe_code)]
mod dpapi {
    use std::io;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };

    type Call = unsafe extern "system" fn(*const CRYPT_INTEGER_BLOB, *mut CRYPT_INTEGER_BLOB) -> i32;

    fn transform(data: &[u8], call: Call) -> io::Result<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(data.len()).map_err(io::Error::other)?,
            pbData: data.as_ptr().cast_mut(),
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        // SAFETY: `input` points to `data`, alive during the call; `out` is filled by the API.
        if unsafe { call(&input, &mut out) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the API returned a buffer of `cbData` bytes, freed with LocalFree below.
        let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
        // SAFETY: allocated by the API with LocalAlloc.
        unsafe { LocalFree(out.pbData.cast()) };
        Ok(bytes)
    }

    unsafe extern "system" fn protect_call(i: *const CRYPT_INTEGER_BLOB, o: *mut CRYPT_INTEGER_BLOB) -> i32 {
        // SAFETY: forwarded from `transform`.
        unsafe { CryptProtectData(i, null(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, o) }
    }

    unsafe extern "system" fn unprotect_call(
        i: *const CRYPT_INTEGER_BLOB,
        o: *mut CRYPT_INTEGER_BLOB,
    ) -> i32 {
        // SAFETY: forwarded from `transform`.
        unsafe {
            CryptUnprotectData(
                i,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                o,
            )
        }
    }

    pub fn protect(data: &[u8]) -> io::Result<Vec<u8>> {
        transform(data, protect_call)
    }

    pub fn unprotect(data: &[u8]) -> io::Result<Vec<u8>> {
        transform(data, unprotect_call)
    }
}

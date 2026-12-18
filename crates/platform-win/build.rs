//! Prepares the official binaries embedded in the Windows executable:
//! `wintun.dll` (Userspace engine), `wireguard.dll` (Kernel engine, WireGuardNT) and the
//! TAP-Windows6 installer (TAP engine, installed on demand when the driver is missing).
//!
//! The official zips are downloaded with pinned version and SHA-256, the hash is checked and
//! the DLL for the target architecture is extracted to `OUT_DIR`. The TAP-Windows installer is
//! a single signed NSIS `.exe` for every architecture, downloaded and checked the same way.
//! Uses `curl` and `tar`, which ship with Windows 10 and later.
//!
//! Offline: put the files in a folder and point `OXIWG_DLL_DIR` at it (`wintun.dll` and
//! `wireguard.dll` for the right architecture, plus `tap-windows.exe`). Their hash is still
//! recorded.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

use sha2::{Digest, Sha256};

struct Dll {
    file: &'static str,
    url: &'static str,
    zip_sha256: &'static str,
    /// Path inside the zip; `{arch}` is amd64, arm64 or x86.
    inner: &'static str,
}

const DLLS: [Dll; 2] = [
    Dll {
        file: "wintun.dll",
        url: "https://www.wintun.net/builds/wintun-0.14.1.zip",
        zip_sha256: "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
        inner: "wintun/bin/{arch}/wintun.dll",
    },
    Dll {
        file: "wireguard.dll",
        url: "https://download.wireguard.com/wireguard-nt/wireguard-nt-1.1.zip",
        zip_sha256: "dceb30a9bc4be48cce0f74160fc88a585a2c2627366e8f846fc6658f9038dace",
        inner: "wireguard-nt/bin/{arch}/wireguard.dll",
    },
];

/// TAP-Windows6 installer from OpenVPN (GPLv2, source: github.com/OpenVPN/tap-windows6, tag
/// 9.24.7). Signed by OpenVPN Inc.; the `Win10` build has drivers for amd64, arm64 and x86.
const TAP_VERSION: &str = "9.24.7";
const TAP_FILE: &str = "tap-windows.exe";
const TAP_URL: &str = "https://build.openvpn.net/downloads/releases/tap-windows-9.24.7-I601-Win10.exe";
const TAP_SHA256: &str = "1c44e77ab148ddfb174de8041100efc38c4f23500183faff88f9badac5782e3c";

fn sha256(path: &Path) -> String {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn run(cmd: &mut Command) {
    let status = cmd.status().unwrap_or_else(|e| panic!("run {cmd:?}: {e}"));
    assert!(status.success(), "{cmd:?} failed");
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=OXIWG_DLL_DIR");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "x86",
        other => panic!("unsupported Windows architecture: {other}"),
    };
    let local = env::var_os("OXIWG_DLL_DIR").map(PathBuf::from);

    let mut hashes = String::new();
    for dll in &DLLS {
        let dest = out.join(dll.file);
        if let Some(dir) = &local {
            fs::copy(dir.join(dll.file), &dest)
                .unwrap_or_else(|e| panic!("copy {} from OXIWG_DLL_DIR: {e}", dll.file));
        } else if !dest.exists() {
            let zip = out.join(format!("{}.zip", dll.file));
            run(Command::new("curl").args(["-fsSL", "-o"]).arg(&zip).arg(dll.url));
            let got = sha256(&zip);
            assert_eq!(got, dll.zip_sha256, "unexpected SHA-256 for {}", dll.url);
            let inner = dll.inner.replace("{arch}", arch);
            run(Command::new("tar")
                .arg("-xf")
                .arg(&zip)
                .arg("-C")
                .arg(&out)
                .arg(&inner));
            fs::rename(out.join(&inner), &dest).expect("move the extracted DLL");
        }
        // The DLL hash is embedded to check it again when extracting it at runtime.
        hashes.push_str(&format!(
            "pub const {}: &str = \"{}\";\n",
            dll.file.replace(".dll", "").to_uppercase() + "_SHA256",
            sha256(&dest)
        ));
    }

    let tap = out.join(TAP_FILE);
    if let Some(dir) = &local {
        fs::copy(dir.join(TAP_FILE), &tap)
            .unwrap_or_else(|e| panic!("copy {TAP_FILE} from OXIWG_DLL_DIR: {e}"));
    } else if !tap.exists() || sha256(&tap) != TAP_SHA256 {
        let tmp = out.join(format!("{TAP_FILE}.download"));
        run(Command::new("curl").args(["-fsSL", "-o"]).arg(&tmp).arg(TAP_URL));
        let got = sha256(&tmp);
        assert_eq!(got, TAP_SHA256, "unexpected SHA-256 for {TAP_URL}");
        fs::rename(&tmp, &tap).expect("move the TAP-Windows installer");
    }
    hashes.push_str(&format!(
        "pub const TAP_WINDOWS_SHA256: &str = \"{}\";\npub const TAP_WINDOWS_VERSION: &str = \"{TAP_VERSION}\";\n",
        sha256(&tap)
    ));
    fs::write(out.join("dll_hashes.rs"), hashes).unwrap();
}

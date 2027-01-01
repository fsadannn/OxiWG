//! Repository tasks, run with `cargo xtask <command>` (alias in `.cargo/config.toml`).
//!
//! `cargo xtask dist` builds the release binaries for one target (the host by default) and
//! collects them, with the README and licenses, in `dist/oxiwg-<commit>-<platform>/`. The manual
//! "Release build" workflow (`.github/workflows/release.yml`) runs it too, so both give the same
//! folder:
//!
//! ```text
//! oxiwg-tray, oxiwg-service, oxiwg     (.exe on Windows)
//! README.md, LICENSE-MIT, LICENSE-APACHE
//! windows-testing.md                   (Windows only)
//! THIRD-PARTY/
//!   rust-dependencies.txt              (cargo-about: every crate's license text)
//!   Inter-LICENSE.txt, JetBrainsMono-LICENSE.txt
//!   <every file in third-party/windows/> (Windows only: Wintun, WireGuardNT...)
//! ```
//!
//! `cargo xtask dist-log` builds the same release binaries with the `usage-log` feature (local
//! usage log, verbose mode, zip export); its folder ends in `-usagelog`.
//!
//! `cargo xtask dist-server` builds `oxiwg-server`, the server administration command, and
//! collects it with the licenses in `dist/oxiwg-server-linux-<arch>/`. By default it is a static
//! program (musl) that runs on any distribution, and it can be built on Windows and macOS too.
//!
//! `cargo xtask dist-android` builds the Android app with Flutter, which builds its Rust part, and
//! leaves it in `dist/oxiwg-<commit>-android-arm64.apk`.
//!
//! With `--installer` (Windows targets), the folder is also turned into a setup program with
//! NSIS (`installer/windows/oxiwg.nsi`): `dist/oxiwg-<version>-windows-x64-setup.exe`.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::{Args, Parser, Subcommand};

/// Packages built for a release.
const PACKAGES: &[&str] = &["oxiwg-service", "oxiwg-cli", "oxiwg-tray"];
/// Features of the usage-log build (`dist-log`).
const USAGE_LOG_FEATURES: &str = "oxiwg-service/usage-log,oxiwg-tray/usage-log,oxiwg-cli/usage-log";
/// Binaries copied from those packages (without the `.exe` suffix).
const BINARIES: &[&str] = &["oxiwg-tray", "oxiwg-service", "oxiwg"];
/// Package and binary of the server tool (`dist-server`), packaged on its own.
const SERVER_PACKAGE: &str = "oxiwg-server-cli";
const SERVER_BINARY: &str = "oxiwg-server";
const SERVER_MANIFEST: &str = "crates/server-cli/Cargo.toml";
const SERVER_FILES: &[&str] = &["docs/server.md", "LICENSE-MIT", "LICENSE-APACHE"];
/// The Android app's folder and where Flutter leaves the APK in it.
const ANDROID_DIR: &str = "mobile";
const ANDROID_APK: &str = "build/app/outputs/flutter-apk/app-release.apk";
/// Where mobile/android/app/build.gradle.kts finds the signing key and its password.
const KEYSTORE: &str = "OXIWG_KEYSTORE";
const KEYSTORE_PASSWORD: &str = "OXIWG_KEYSTORE_PASSWORD";
/// Files copied for every platform, relative to the workspace root.
const FILES: &[&str] = &["README.md", "LICENSE-MIT", "LICENSE-APACHE"];
/// Extra files for Windows builds.
const WINDOWS_FILES: &[&str] = &["docs/windows-testing.md"];
/// Folder for third-party notices inside the package.
const THIRD_PARTY: &str = "THIRD-PARTY";
/// Third-party licenses for every platform. The fonts are embedded in the tray, and the OFL
/// asks for their license to travel with them.
const THIRD_PARTY_FILES: &[&str] = &[
    "assets/fonts/Inter-LICENSE.txt",
    "assets/fonts/JetBrainsMono-LICENSE.txt",
];
/// Licenses of components embedded only in Windows builds; everything in it is copied.
const THIRD_PARTY_WINDOWS_DIR: &str = "third-party/windows";
/// Windows release builds use the static C runtime, so the `.exe` files need no Visual C++
/// redistributable (same as the workflow). Setting RUSTFLAGS makes Cargo drop
/// .cargo/config.toml's flags, so the fiat backend flag from there is repeated here.
const MSVC_RUSTFLAGS: &str = "-C target-feature=+crt-static --cfg=curve25519_dalek_backend=\"fiat\"";
/// NSIS script for `--installer`, relative to the workspace root.
const INSTALLER_SCRIPT: &str = "installer/windows/oxiwg.nsi";
/// Where NSIS's compiler is looked for on Windows, after `MAKENSIS` and before `PATH`.
const MAKENSIS_DIRS: &[&str] = &["ProgramFiles(x86)", "ProgramFiles"];

type Result<T> = std::result::Result<T, String>;

/// Repository tasks for OxiWG
#[derive(Debug, Parser)]
#[command(name = "cargo xtask", bin_name = "cargo xtask")]
struct Cli {
    #[command(subcommand)]
    command: Task,
}

#[derive(Debug, Subcommand)]
enum Task {
    /// Build the client's release binaries and collect them in dist/
    Dist(DistOptions),
    /// Same as dist, as the usage-log build: local usage log, verbose mode and zip export
    ///
    /// The folder's name ends in -usagelog.
    DistLog(DistOptions),
    /// Build oxiwg-server, the command for WireGuard servers (Linux), and collect it in dist/
    ///
    /// By default it is a static program for this computer's architecture that runs on any Linux
    /// distribution (<arch>-unknown-linux-musl). It can be built on Windows and macOS too.
    #[command(mut_arg("target", |arg| {
        arg.help("Linux target to build for [default: <arch>-unknown-linux-musl]")
    }))]
    DistServer(PackageOptions),
    /// Build the Android app's APK and leave it in dist/
    ///
    /// Needs Flutter and the Android SDK. Signed with the key in OXIWG_KEYSTORE (its path) and
    /// OXIWG_KEYSTORE_PASSWORD, or with this computer's debug key without them.
    DistAndroid(AndroidOptions),
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Task::Dist(opts) => dist(&opts, false),
        Task::DistLog(opts) => dist(&opts, true),
        Task::DistServer(opts) => dist_server(&opts),
        Task::DistAndroid(opts) => dist_android(&opts),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Debug, Args)]
struct PackageOptions {
    /// Target to build for [default: the host]
    #[arg(long, value_name = "TRIPLE")]
    target: Option<String>,
    /// Output folder [default: <workspace>/dist]
    #[arg(long, value_name = "DIR")]
    out: Option<PathBuf>,
    /// Only package binaries already in target/<triple>/release
    #[arg(long)]
    no_build: bool,
    /// Skip the Rust dependencies' license notices (they need cargo-about)
    #[arg(long)]
    no_notices: bool,
}

#[derive(Debug, Args)]
struct DistOptions {
    #[command(flatten)]
    package: PackageOptions,
    /// Windows targets: also build the setup program with NSIS 3.08+
    ///
    /// It is dist/oxiwg-<version>-<platform>-setup.exe. Set MAKENSIS to the compiler's path if it
    /// isn't found (Linux and macOS: the nsis package).
    #[arg(long)]
    installer: bool,
}

#[derive(Debug, Args)]
struct AndroidOptions {
    /// Build for the emulator on an x86-64 PC instead of 64-bit ARM phones
    #[arg(long)]
    emulator: bool,
    /// Output folder [default: <workspace>/dist]
    #[arg(long, value_name = "DIR")]
    out: Option<PathBuf>,
}

/// `dist`, or `dist-log` with `usage_log`.
fn dist(opts: &DistOptions, usage_log: bool) -> Result<()> {
    let DistOptions {
        package: opts,
        installer: with_installer,
    } = opts;
    let root = workspace_root();
    let target = match &opts.target {
        Some(t) => t.clone(),
        None => host_triple()?,
    };
    let windows = target.contains("windows");
    let exe = if windows { ".exe" } else { "" };

    // Checked first, so a missing tool doesn't show up only after a long build.
    if *with_installer && !windows {
        return Err(format!(
            "--installer is for Windows targets only (target: {target})"
        ));
    }
    let makensis = if *with_installer {
        Some(find_makensis()?)
    } else {
        None
    };
    if !opts.no_notices {
        ensure_cargo_about()?;
    }
    if !opts.no_build {
        build(&root, &target, usage_log)?;
    }

    let release_dir = target_dir(&root)?.join(&target).join("release");
    let suffix = if usage_log { "-usagelog" } else { "" };
    let name = format!("oxiwg-{}-{}{suffix}", commit(&root), platform_name(&target));
    let out = opts.out.clone().unwrap_or_else(|| root.join("dist")).join(&name);

    if out.exists() {
        fs::remove_dir_all(&out).map_err(|e| format!("remove {}: {e}", out.display()))?;
    }
    fs::create_dir_all(&out).map_err(|e| format!("create {}: {e}", out.display()))?;

    for bin in BINARIES {
        copy(&release_dir.join(format!("{bin}{exe}")), &out)?;
    }
    let extra = if windows { WINDOWS_FILES } else { &[] };
    for file in FILES.iter().chain(extra) {
        copy(&root.join(file), &out)?;
    }

    let third_party = out.join(THIRD_PARTY);
    fs::create_dir_all(&third_party).map_err(|e| format!("create {}: {e}", third_party.display()))?;
    for file in THIRD_PARTY_FILES {
        copy(&root.join(file), &third_party)?;
    }
    if windows {
        for file in files_in(&root.join(THIRD_PARTY_WINDOWS_DIR))? {
            copy(&file, &third_party)?;
        }
    }
    if opts.no_notices {
        println!("Skipping {THIRD_PARTY}/rust-dependencies.txt (--no-notices)");
    } else {
        rust_notices(&root, &target, None, &third_party.join("rust-dependencies.txt"))?;
    }

    println!("\nPackaged {}", out.display());
    for file in files_in(&out)?.into_iter().chain(files_in(&third_party)?) {
        let size = fs::metadata(&file).map(|m| m.len()).unwrap_or(0);
        let shown = file.strip_prefix(&out).unwrap_or(&file);
        println!("  {:>10}  {}", human_size(size), shown.display());
    }

    // In GitHub Actions, tell the next steps which folder (and setup program) to upload.
    github_env("PKG", &name)?;
    if let Some(makensis) = makensis {
        let version = version(&root)?;
        let setup = format!("oxiwg-{version}-{}{suffix}-setup.exe", platform_name(&target));
        let dest = out.parent().unwrap_or(&out).join(&setup);
        let files = target_dir(&root)?.join(format!("{name}-files.nsh"));
        fs::write(&files, files_nsh(&out)?).map_err(|e| format!("write {}: {e}", files.display()))?;
        installer(&makensis, &root, &version, &files, &dest)?;
        let size = fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
        println!("\nSetup program {} ({})", dest.display(), human_size(size));
        github_env("SETUP", &setup)?;
    }
    Ok(())
}

/// `dist-server`: a folder with `oxiwg-server` and its notices. Its name has no version, so that
/// the link to the latest release's file never changes.
fn dist_server(opts: &PackageOptions) -> Result<()> {
    let root = workspace_root();
    let target = match &opts.target {
        Some(t) => t.clone(),
        None => static_linux(&host_triple()?),
    };
    if !target.contains("linux") {
        return Err(format!("oxiwg-server is for Linux only (target: {target})"));
    }
    if !opts.no_notices {
        ensure_cargo_about()?;
    }
    if !opts.no_build {
        ensure_target(&target)?;
        let mut cmd = Command::new(cargo());
        cmd.current_dir(&root)
            .args(["build", "--release", "--locked", "--target", &target])
            .args(["-p", SERVER_PACKAGE]);
        // Windows and macOS have no linker for Linux, but Rust brings one. It is enough for musl:
        // Rust has that C library too, and the server tool has no C code.
        let linker = format!("CARGO_TARGET_{}_LINKER", target.to_uppercase().replace('-', "_"));
        if !cfg!(target_os = "linux") && target.ends_with("-musl") && env::var_os(&linker).is_none() {
            cmd.env(linker, "rust-lld");
        }
        run(&mut cmd)?;
    }
    let platform = platform_name(&target);
    let name = format!("oxiwg-server-{}", platform.trim_end_matches("-musl"));
    let out = opts.out.clone().unwrap_or_else(|| root.join("dist")).join(&name);
    if out.exists() {
        fs::remove_dir_all(&out).map_err(|e| format!("remove {}: {e}", out.display()))?;
    }
    fs::create_dir_all(&out).map_err(|e| format!("create {}: {e}", out.display()))?;
    let binary = target_dir(&root)?
        .join(&target)
        .join("release")
        .join(SERVER_BINARY);
    copy(&binary, &out)?;
    for file in SERVER_FILES {
        copy(&root.join(file), &out)?;
    }
    if !opts.no_notices {
        let dest = out.join("THIRD-PARTY.txt");
        rust_notices(&root, &target, Some(SERVER_MANIFEST), &dest)?;
    }
    println!("\nPackaged {}", out.display());
    github_env("PKG", &name)
}

/// `dist-android`: the APK, built by Flutter. Its Gradle build runs Cargo for `crates/android`.
fn dist_android(opts: &AndroidOptions) -> Result<()> {
    let root = workspace_root();
    let (platform, rust_target, arch) = if opts.emulator {
        ("android-x64", "x86_64-linux-android", "x64")
    } else {
        ("android-arm64", "aarch64-linux-android", "arm64")
    };
    // Checked first: Gradle takes minutes to get to these.
    ensure_target(rust_target)?;
    let keystore = env::var_os(KEYSTORE).map(PathBuf::from);
    if let Some(path) = &keystore {
        if !path.is_file() {
            return Err(format!("{KEYSTORE}={} is not a file", path.display()));
        }
        if env::var_os(KEYSTORE_PASSWORD).is_none() {
            return Err(format!("{KEYSTORE} is set but {KEYSTORE_PASSWORD} isn't"));
        }
    }

    let app = root.join(ANDROID_DIR);
    // Without the extension, Windows only looks for a flutter.exe.
    let flutter = if cfg!(windows) { "flutter.bat" } else { "flutter" };
    let mut cmd = Command::new(flutter);
    cmd.current_dir(&app)
        .args(["build", "apk", "--release", "--target-platform", platform]);
    if let Some(path) = &keystore {
        // Gradle would take a relative path from its own folder.
        let path = std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))?;
        cmd.env(KEYSTORE, path);
    }
    println!("Building the Android app for {platform}");
    let status = cmd.status().map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => "Flutter was not found on PATH: install it from \
             https://docs.flutter.dev/get-started/install (`flutter doctor` checks the Android SDK)"
            .to_string(),
        _ => format!("run {cmd:?}: {e}"),
    })?;
    if !status.success() {
        return Err(format!("{cmd:?} failed ({status})"));
    }

    let out = opts.out.clone().unwrap_or_else(|| root.join("dist"));
    fs::create_dir_all(&out).map_err(|e| format!("create {}: {e}", out.display()))?;
    let name = format!("oxiwg-{}-android-{arch}.apk", commit(&root));
    let apk = out.join(&name);
    let built = app.join(ANDROID_APK);
    let size = fs::copy(&built, &apk).map_err(|e| format!("copy {}: {e}", built.display()))?;
    println!("\nPackaged {} ({})", apk.display(), human_size(size));
    if keystore.is_none() {
        println!(
            "Signed with this computer's debug key ({KEYSTORE} is not set): it won't install as an \
             update of an app signed with another key."
        );
    }
    github_env("APK", &name)
}

/// The Linux target with musl for the architecture of `host`.
fn static_linux(host: &str) -> String {
    let arch = host.split('-').next().unwrap_or_default();
    format!("{arch}-unknown-linux-musl")
}

/// Checks that Rust's standard library for `target` is installed.
fn ensure_target(target: &str) -> Result<()> {
    let dir = output(Command::new(rustc()).args(["--print", "target-libdir", "--target", target]))?;
    if Path::new(dir.trim()).is_dir() {
        Ok(())
    } else {
        Err(format!(
            "Rust can't build for {target} yet: run `rustup target add {target}`"
        ))
    }
}

/// Appends `key=value` to `$GITHUB_ENV` when running in GitHub Actions.
fn github_env(key: &str, value: &str) -> Result<()> {
    if let Some(path) = env::var_os("GITHUB_ENV") {
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .and_then(|mut f| writeln!(f, "{key}={value}"))
            .map_err(|e| format!("write GITHUB_ENV: {e}"))?;
    }
    Ok(())
}

/// The workspace's version (`[workspace.package] version`), which every binary reports and
/// the installer compares to decide between upgrade and downgrade.
fn version(root: &Path) -> Result<String> {
    // `path+file:///…/crates/tray#oxiwg-tray@0.1.0`, or `…#0.1.0` with older Cargo.
    let id = output(
        Command::new(cargo())
            .current_dir(root)
            .args(["pkgid", "-p", "oxiwg-tray"]),
    )?;
    let id = id.trim();
    let version = id.rsplit(['@', '#']).next().unwrap_or_default();
    if version.is_empty() || !version.starts_with(|c: char| c.is_ascii_digit()) {
        return Err(format!("can't read the version from `cargo pkgid`: {id}"));
    }
    Ok(version.to_string())
}

/// NSIS's compiler: `MAKENSIS`, then (Windows) `NSIS\makensis.exe` in Program Files, then
/// `makensis` on `PATH`.
fn find_makensis() -> Result<PathBuf> {
    if let Some(p) = env::var_os("MAKENSIS") {
        let p = PathBuf::from(p);
        return if p.is_file() {
            Ok(p)
        } else {
            Err(format!("MAKENSIS={} is not a file", p.display()))
        };
    }
    let exe = format!("makensis{}", env::consts::EXE_SUFFIX);
    let program_files = MAKENSIS_DIRS
        .iter()
        .filter(|_| cfg!(windows))
        .filter_map(env::var_os)
        .map(|base| PathBuf::from(base).join("NSIS"));
    let path = env::split_paths(&env::var_os("PATH").unwrap_or_default()).collect::<Vec<_>>();
    program_files
        .chain(path)
        .map(|dir| dir.join(&exe))
        .find(|p| p.is_file())
        .ok_or_else(|| {
            "NSIS's makensis was not found: install NSIS 3.08 or newer (https://nsis.sourceforge.io; \
             `apt install nsis` / `brew install makensis`) or set MAKENSIS to its path"
                .to_string()
        })
}

/// Quotes `s` for an NSIS string: `$` and `"` are escaped.
fn nsis_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('$', "$$").replace('"', "$\\\""))
}

/// The packaged files as two NSIS macros: `InstallFiles` copies each one into the same place
/// under `$INSTDIR`, and `UninstallFiles` deletes exactly those (never the whole folder, which
/// might be shared with other files).
fn files_nsh(source: &Path) -> Result<String> {
    fn walk(dir: &Path, rel: &str, files: &mut Vec<(String, PathBuf)>, dirs: &mut Vec<String>) -> Result<()> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|e| format!("read {}: {e}", dir.display()))?
            .filter_map(|e| e.ok())
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            let rel = if rel.is_empty() {
                name
            } else {
                format!("{rel}\\{name}")
            };
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                dirs.push(rel.clone());
                walk(&e.path(), &rel, files, dirs)?;
            } else {
                files.push((rel, e.path()));
            }
        }
        Ok(())
    }
    let (mut files, mut dirs) = (Vec::new(), Vec::new());
    walk(source, "", &mut files, &mut dirs)?;

    let mut out = String::from("; Generated by `cargo xtask dist --installer`.\n!macro InstallFiles\n");
    let mut current = None;
    for (rel, path) in &files {
        let dir = rel.rsplit_once('\\').map(|(d, _)| d);
        if current != Some(dir) {
            let sub = dir.map_or(String::new(), |d| format!("\\{}", d.replace('$', "$$")));
            out += &format!("  SetOutPath \"$INSTDIR{sub}\"\n");
            current = Some(dir);
        }
        out += &format!("  File {}\n", nsis_quote(&path.display().to_string()));
    }
    out += "  SetOutPath \"$INSTDIR\"\n!macroend\n!macro UninstallFiles\n";
    for (rel, _) in &files {
        out += &format!("  Delete \"$INSTDIR\\{}\"\n", rel.replace('$', "$$"));
    }
    // Deepest first, so each folder is empty by the time it is removed.
    for dir in dirs.iter().rev() {
        out += &format!("  RMDir \"$INSTDIR\\{}\"\n", dir.replace('$', "$$"));
    }
    out += "!macroend\n";
    Ok(out)
}

/// Builds the setup program `dest` with the files listed in `files`.
fn installer(makensis: &Path, root: &Path, version: &str, files: &Path, dest: &Path) -> Result<()> {
    println!("Building the setup program with NSIS");
    let mut cmd = Command::new(makensis);
    cmd.current_dir(root)
        .args(["-V2", "-INPUTCHARSET", "UTF8", "-WX"])
        .arg(format!("-DVERSION={version}"))
        .arg(format!("-DFILES_NSH={}", files.display()))
        .arg(format!("-DOUT_FILE={}", dest.display()))
        .arg(root.join(INSTALLER_SCRIPT));
    run(&mut cmd)
}

const CARGO_ABOUT_INSTALL: &[&str] = &["install", "cargo-about", "--locked", "--features", "cli"];

/// Makes sure `cargo about` runs. When it doesn't, offers to install it (in a terminal), or
/// explains how (in scripts and CI, which never install anything on their own).
fn ensure_cargo_about() -> Result<()> {
    let installed = || output(Command::new(cargo()).args(["about", "--version"])).is_ok();
    if installed() {
        return Ok(());
    }
    let command = format!("cargo {}", CARGO_ABOUT_INSTALL.join(" "));
    let hint = format!(
        "cargo-about is needed for THIRD-PARTY/rust-dependencies.txt: install it with \
         `{command}`, or pass --no-notices for a local test build"
    );
    if !io::stdin().is_terminal() {
        return Err(hint);
    }
    print!(
        "cargo-about is not installed; it generates the dependencies' license notices.\nRun `{command}` now? [Y/n] "
    );
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).map_err(|e| e.to_string())?;
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "" | "y" | "yes") {
        return Err(hint);
    }
    run(Command::new(cargo()).args(CARGO_ABOUT_INSTALL))?;
    if installed() {
        Ok(())
    } else {
        Err(format!(
            "cargo-about still doesn't run after installing it\n{hint}"
        ))
    }
}

/// The license texts of every crate in the dependency graph for `target`, of the whole workspace
/// or of one package (`manifest`), via
/// cargo-about (`about.toml` and `about.hbs` at the workspace root).
fn rust_notices(root: &Path, target: &str, manifest: Option<&str>, dest: &Path) -> Result<()> {
    println!("Generating Rust dependency notices with cargo-about");
    let mut cmd = Command::new(cargo());
    cmd.current_dir(root)
        .args(["about", "generate", "--locked", "--fail"])
        .args(match manifest {
            Some(path) => vec!["--manifest-path", path],
            None => vec!["--workspace"],
        })
        .args(["--target", target])
        .arg("--output-file")
        .arg(dest)
        .arg("about.hbs");
    run(&mut cmd)
}

/// Regular files in `dir`, sorted by name.
fn files_in(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("read {}: {e}", dir.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
        .collect();
    files.sort();
    Ok(files)
}

/// `cargo build --release --locked --target <target> -p ...`, as in the workflow; the
/// usage-log build adds its features.
fn build(root: &Path, target: &str, usage_log: bool) -> Result<()> {
    let mut cmd = Command::new(cargo());
    cmd.current_dir(root)
        .args(["build", "--release", "--locked", "--target", target]);
    if usage_log {
        cmd.args(["--features", USAGE_LOG_FEATURES]);
    }
    for package in PACKAGES {
        cmd.args(["-p", package]);
    }
    if target.ends_with("windows-msvc") {
        add_rustflags(&mut cmd, MSVC_RUSTFLAGS);
    }
    println!(
        "Building {} binaries for {target}",
        if usage_log { "usage-log" } else { "release" }
    );
    run(&mut cmd)
}

/// Appends `flags` to the user's own RUSTFLAGS instead of replacing them. With `--target`,
/// RUSTFLAGS only reach the target's crates, not build scripts or proc macros.
fn add_rustflags(cmd: &mut Command, flags: &str) {
    if let Some(encoded) = env::var_os("CARGO_ENCODED_RUSTFLAGS") {
        // Takes precedence over RUSTFLAGS; its flags are separated by 0x1f.
        let mut value = encoded;
        if !value.is_empty() {
            value.push("\u{1f}");
        }
        value.push(flags.split(' ').collect::<Vec<_>>().join("\u{1f}"));
        cmd.env("CARGO_ENCODED_RUSTFLAGS", value);
    } else {
        let mut value = env::var_os("RUSTFLAGS").unwrap_or_default();
        if !value.is_empty() {
            value.push(" ");
        }
        value.push(flags);
        cmd.env("RUSTFLAGS", value);
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives inside the workspace")
        .to_path_buf()
}

fn cargo() -> OsString {
    env::var_os("CARGO").unwrap_or_else(|| "cargo".into())
}

fn rustc() -> OsString {
    env::var_os("RUSTC").unwrap_or_else(|| "rustc".into())
}

fn host_triple() -> Result<String> {
    let out = output(Command::new(rustc()).arg("-vV"))?;
    out.lines()
        .find_map(|l| l.strip_prefix("host: "))
        .map(|h| h.trim().to_string())
        .ok_or_else(|| "`rustc -vV` printed no host triple".to_string())
}

/// Cargo's target directory, which `CARGO_TARGET_DIR` or `build.target-dir` can move.
fn target_dir(root: &Path) -> Result<PathBuf> {
    let json = output(Command::new(cargo()).current_dir(root).args([
        "metadata",
        "--format-version",
        "1",
        "--no-deps",
    ]))?;
    json_string(&json, "target_directory")
        .map(PathBuf::from)
        .ok_or_else(|| "`cargo metadata` printed no target_directory".to_string())
}

/// Reads a top-level string field from `cargo metadata`'s JSON without a JSON dependency.
fn json_string(json: &str, key: &str) -> Option<String> {
    let start = json.find(&format!("\"{key}\":\""))? + key.len() + 4;
    let mut value = String::new();
    let mut chars = json[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(value),
            '\\' => match chars.next()? {
                'n' => value.push('\n'),
                't' => value.push('\t'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    value.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                }
                other => value.push(other),
            },
            c => value.push(c),
        }
    }
    None
}

/// Short commit hash, with `-dirty` when the working tree has uncommitted changes.
fn commit(root: &Path) -> String {
    let git = |args: &[&str]| output(Command::new("git").current_dir(root).args(args));
    let Ok(hash) = git(&["rev-parse", "--short", "HEAD"]) else {
        return "nogit".to_string();
    };
    let dirty = git(&["status", "--porcelain"]).is_ok_and(|s| !s.trim().is_empty());
    format!("{}{}", hash.trim(), if dirty { "-dirty" } else { "" })
}

/// `windows-x64`, `linux-x64`, `macos-arm64`... as in the workflow; the triple otherwise.
fn platform_name(target: &str) -> String {
    let arch = match target.split('-').next().unwrap_or_default() {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "i686" => "x86",
        _ => return target.to_string(),
    };
    let os = if target.contains("windows") {
        "windows"
    } else if target.contains("apple-darwin") {
        "macos"
    } else if target.contains("linux") {
        "linux"
    } else {
        return target.to_string();
    };
    // Keep non-default variants (windows-gnu, linux-musl) apart from the workflow's builds.
    let suffix = if target.ends_with("windows-gnu") {
        "-gnu"
    } else if target.ends_with("linux-musl") {
        "-musl"
    } else {
        ""
    };
    format!("{os}-{arch}{suffix}")
}

fn copy(src: &Path, dir: &Path) -> Result<()> {
    let name = src
        .file_name()
        .ok_or_else(|| format!("no file name: {}", src.display()))?;
    fs::copy(src, dir.join(name)).map_err(|e| format!("copy {}: {e}", src.display()))?;
    Ok(())
}

fn run(cmd: &mut Command) -> Result<()> {
    let status = cmd.status().map_err(|e| format!("run {cmd:?}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{cmd:?} failed ({status})"))
    }
}

fn output(cmd: &mut Command) -> Result<String> {
    let out = cmd.output().map_err(|e| format!("run {cmd:?}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{cmd:?} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("{cmd:?} printed invalid UTF-8: {e}"))
}

fn human_size(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit + 1 < UNITS.len() {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_names_match_the_workflow() {
        assert_eq!(platform_name("x86_64-pc-windows-msvc"), "windows-x64");
        assert_eq!(platform_name("x86_64-unknown-linux-gnu"), "linux-x64");
        assert_eq!(platform_name("aarch64-apple-darwin"), "macos-arm64");
        assert_eq!(platform_name("x86_64-pc-windows-gnu"), "windows-x64-gnu");
        assert_eq!(
            platform_name("riscv64gc-unknown-linux-gnu"),
            "riscv64gc-unknown-linux-gnu"
        );
    }

    #[test]
    fn reads_escaped_target_directory() {
        let json = r#"{"packages":[],"target_directory":"C:\\src\\OxiWG\\target","version":1}"#;
        assert_eq!(
            json_string(json, "target_directory").as_deref(),
            Some(r"C:\src\OxiWG\target")
        );
    }

    #[test]
    fn parses_options() {
        use clap::CommandFactory;
        Cli::command().debug_assert();

        let parse = |args: &str| Cli::try_parse_from(["xtask"].into_iter().chain(args.split(' ')));
        let Task::Dist(opts) = parse("dist --target x86_64-pc-windows-gnu --no-build --installer")
            .unwrap()
            .command
        else {
            panic!("not dist");
        };
        assert_eq!(opts.package.target.as_deref(), Some("x86_64-pc-windows-gnu"));
        assert!(opts.package.no_build && opts.installer && !opts.package.no_notices);
        assert!(parse("dist --target").is_err());
        assert!(parse("dist-server --installer").is_err());
        assert!(matches!(
            parse("dist-android --emulator").unwrap().command,
            Task::DistAndroid(AndroidOptions { emulator: true, .. })
        ));
    }

    #[test]
    fn server_target_is_static_linux() {
        assert_eq!(
            static_linux("x86_64-pc-windows-msvc"),
            "x86_64-unknown-linux-musl"
        );
        assert_eq!(static_linux("aarch64-apple-darwin"), "aarch64-unknown-linux-musl");
    }

    #[test]
    fn reads_the_workspace_version() {
        let v = version(&workspace_root()).unwrap();
        assert_eq!(v, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn lists_files_for_nsis() {
        let dir = env::temp_dir().join(format!("xtask-nsh-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("THIRD-PARTY")).unwrap();
        fs::write(dir.join("oxiwg.exe"), "").unwrap();
        fs::write(dir.join("THIRD-PARTY").join("a$b.txt"), "").unwrap();
        let nsh = files_nsh(&dir).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(nsh.contains("  SetOutPath \"$INSTDIR\\THIRD-PARTY\"\n"));
        assert!(nsh.contains("  Delete \"$INSTDIR\\THIRD-PARTY\\a$$b.txt\"\n"));
        assert!(nsh.contains("  Delete \"$INSTDIR\\oxiwg.exe\"\n"));
        assert!(nsh.contains("  RMDir \"$INSTDIR\\THIRD-PARTY\"\n"));
        assert!(nsh.find("THIRD-PARTY\"\n").unwrap() < nsh.find("oxiwg.exe").unwrap());
    }
}

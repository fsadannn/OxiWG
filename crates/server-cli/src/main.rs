//! `oxiwg-server`: manages the devices of a WireGuard server that runs with `wg-quick`.

#[cfg(target_os = "linux")]
mod args;
#[cfg(target_os = "linux")]
mod commands;
#[cfg(target_os = "linux")]
mod qr;
#[cfg(target_os = "linux")]
mod show;
#[cfg(target_os = "linux")]
mod ssh;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    commands::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("oxiwg-server only works on Linux servers");
    std::process::exit(1);
}

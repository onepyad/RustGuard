#![cfg_attr(windows, windows_subsystem = "windows")]
#[cfg(windows)]
mod client;
#[cfg(windows)]
#[allow(dead_code, unused_imports)]
#[path = "../ipc.rs"]
mod ipc;
#[cfg(windows)]
#[path = "../request.rs"]
mod request;
#[cfg(windows)]
mod settings;
#[cfg(windows)]
mod sidebar;
#[cfg(windows)]
mod table;
#[cfg(windows)]
mod window;

#[cfg(windows)]
fn main() {
    window::run();
}
#[cfg(not(windows))]
fn main() {
    eprintln!("RustGuard Desktop requires Windows");
}

#![cfg_attr(windows, windows_subsystem = "windows")]

mod about;
mod advanced_dlg;
mod central_dlg;
mod client;
mod deploy_dlg;
mod dpi;
mod duration;
mod general_dlg;
#[allow(dead_code, unused_imports)]
#[path = "../ipc.rs"]
mod ipc;
#[path = "../request.rs"]
mod request;
mod service_dlg;
mod settings;
mod sidebar;
mod table;
mod updater;
mod window;

fn main() {
    window::run();
}

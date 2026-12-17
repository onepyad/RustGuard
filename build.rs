use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/rustguard.ico");
    println!("cargo:rerun-if-changed=assets/rustguard.rc");
    println!("cargo:rerun-if-changed=assets/rustguard.manifest");

    if std::env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }

    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    // Compile combined Win32 resource (1 ICON + 1 RT_MANIFEST) so every Windows
    // binary gets the RustGuard icon in Explorer, shortcuts, taskbar, and tray.
    if target_env == "gnu" {
        let obj = out_dir.join("rustguard_res.o");
        let status = Command::new("windres")
            .args(["-O", "coff", "-I", "assets", "assets/rustguard.rc"])
            .arg(&obj)
            .status();
        if let Ok(s) = status
            && s.success()
        {
            println!("cargo:rustc-link-arg-bins={}", obj.display());
            return;
        }
    } else if target_env == "msvc" {
        let res = out_dir.join("rustguard.res");
        let status = Command::new("rc.exe")
            .args(["/nologo", "/fo"])
            .arg(&res)
            .arg("assets/rustguard.rc")
            .status();
        if let Ok(s) = status
            && s.success()
        {
            println!("cargo:rustc-link-arg-bins={}", res.display());
            return;
        }
    }

    // Fallback: embed manifest only if no resource compiler is available.
    let manifest = embed_manifest::new_manifest("RustGuard.Desktop")
        .dpi_awareness(embed_manifest::manifest::DpiAwareness::System);
    embed_manifest::embed_manifest(manifest).expect("Windows application manifest");
}

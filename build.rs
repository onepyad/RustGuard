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
    // binary gets the RustGuard icon in Explorer, Start Menu, taskbar, Installed Apps, and tray.
    if target_env == "gnu" {
        let obj = out_dir.join("rustguard_res.o");
        // Try windres with `zig cc` preprocessor first (for portable zig+mingw setups),
        // then fall back to standard windres (gcc preprocessor).
        let ok = Command::new("windres")
            .args([
                "--preprocessor=zig",
                "--preprocessor-arg=cc",
                "--preprocessor-arg=-E",
                "--preprocessor-arg=-xc",
                "--preprocessor-arg=-DRC_INVOKED",
                "-O",
                "coff",
                "-I",
                "assets",
                "assets/rustguard.rc",
            ])
            .arg(&obj)
            .status()
            .is_ok_and(|s| s.success())
            || Command::new("windres")
                .args(["-O", "coff", "-I", "assets", "assets/rustguard.rc"])
                .arg(&obj)
                .status()
                .is_ok_and(|s| s.success());
        if ok && obj.exists() {
            println!("cargo:rustc-link-arg-bins={}", obj.display());
            return;
        }
        println!("cargo:warning=windres failed to compile assets/rustguard.rc; falling back to manifest-only");
    } else if target_env == "msvc" {
        let res = out_dir.join("rustguard.res");
        let status = Command::new("rc.exe")
            .args(["/nologo", "/fo"])
            .arg(&res)
            .arg("assets/rustguard.rc")
            .status();
        if let Ok(s) = status
            && s.success()
            && res.exists()
        {
            println!("cargo:rustc-link-arg-bins={}", res.display());
            return;
        }
        println!("cargo:warning=rc.exe failed to compile assets/rustguard.rc; falling back to manifest-only");
    }

    // Fallback: embed manifest only if no resource compiler is available.
    let manifest = embed_manifest::new_manifest("RustGuard.Desktop")
        .dpi_awareness(embed_manifest::manifest::DpiAwareness::System);
    embed_manifest::embed_manifest(manifest).expect("Windows application manifest");
}

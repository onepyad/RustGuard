fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let manifest = embed_manifest::new_manifest("RustGuard.Desktop")
            .dpi_awareness(embed_manifest::manifest::DpiAwareness::System);
        embed_manifest::embed_manifest(manifest).expect("Windows application manifest");
    }
    println!("cargo:rerun-if-changed=build.rs");
}

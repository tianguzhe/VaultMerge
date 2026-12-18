fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=src/owner_auth.m");
        cc::Build::new()
            .file("src/owner_auth.m")
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .compile("vaultmerge_auth");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
        println!("cargo:rustc-link-lib=framework=Foundation");
    }
    tauri_build::build()
}

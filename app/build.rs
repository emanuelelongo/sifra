fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=src/pairing_camera.m");
        println!("cargo:rerun-if-changed=apple/CloudKitVault.h");
        println!("cargo:rerun-if-changed=apple/CloudKitVault.m");
        println!("cargo:rerun-if-changed=apple/PasswordGenerator.m");
        cc::Build::new()
            .file("src/pairing_camera.m")
            .file("apple/CloudKitVault.m")
            .file("apple/PasswordGenerator.m")
            .flag("-fobjc-arc")
            .compile("sifra_pairing_camera");
        println!("cargo:rustc-link-lib=framework=AVFoundation");
        println!("cargo:rustc-link-lib=framework=AppKit");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=CoreMedia");
        println!("cargo:rustc-link-lib=framework=CoreText");
        println!("cargo:rustc-link-lib=framework=CoreVideo");
        println!("cargo:rustc-link-lib=framework=Vision");
        println!("cargo:rustc-link-lib=framework=PDFKit");
        println!("cargo:rustc-link-lib=framework=CloudKit");
    }
}

fn main() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("aarch64") {
        return;
    }
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let kernel = std::env::var("KERNEL_ELF").unwrap_or_else(|_| format!("{dir}/empty"));
    let initramfs = std::env::var("INITRAMFS").unwrap_or_else(|_| format!("{dir}/empty"));
    println!("cargo:rustc-env=KERNEL_ELF={kernel}");
    println!("cargo:rustc-env=INITRAMFS={initramfs}");
    println!("cargo:rerun-if-env-changed=KERNEL_ELF");
    println!("cargo:rerun-if-env-changed=INITRAMFS");
    println!("cargo:rerun-if-changed={kernel}");
    println!("cargo:rerun-if-changed={initramfs}");
    println!("cargo:rustc-link-arg=-T{dir}/linker.ld");
    println!("cargo:rerun-if-changed={dir}/linker.ld");
}

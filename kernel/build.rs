fn main() {
    let target = std::env::var("TARGET").unwrap_or_default();
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
        .unwrap()
        .replace('\\', "/");

    let script = if target.contains("aarch64") {
        "linker/arm64.ld"
    } else if target.contains("riscv64") {
        "linker/riscv64.ld"
    } else {
        return;
    };

    println!("cargo:rustc-link-arg=-T{}/{}", manifest_dir, script);
    println!("cargo:rerun-if-changed={}", script);
}

//! Architecture artifact builder, `distro/distro.toml` reader, and initrd bundler.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use crate::config::load_distro_config;
use crate::tar::TarArchive;

pub fn arch_to_kernel_target(arch: &str) -> Option<&'static str> {
    match arch {
        "arm64" => Some("aarch64-unknown-none-softfloat"),
        "riscv64" => Some("riscv64imac-unknown-none-elf"),
        _ => None,
    }
}

pub fn arch_to_uspace_target(arch: &str) -> Option<&'static str> {
    match arch {
        "arm64" => Some("aarch64-unknown-none"),
        "riscv64" => Some("riscv64gc-unknown-none-elf"),
        _ => None,
    }
}

pub fn get_workspace_root() -> PathBuf {
    let manifest_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent());
    if let Some(root) = manifest_root {
        if root.join("distro/distro.toml").exists() {
            return root.to_path_buf();
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn resolve_override_dir(root: &Path, env_key: &str, default_sub: &str) -> PathBuf {
    if let Some(val) = std::env::var_os(env_key) {
        let p = PathBuf::from(val);
        if p.is_absolute() {
            return p;
        }
        return root.join(p);
    }
    root.join(default_sub)
}

pub fn get_kernel_dir(root: &Path) -> PathBuf {
    resolve_override_dir(root, "QUARK_KERNEL_DIR", "kernel")
}

pub fn get_uspace_dir(root: &Path) -> PathBuf {
    resolve_override_dir(root, "QUARK_USPACE_DIR", "uspace")
}

fn resolve_target_dir(root: &Path, env_key: &str, workspace_dir: &Path) -> PathBuf {
    if let Some(val) = std::env::var_os(env_key) {
        let p = PathBuf::from(val);
        return if p.is_absolute() { p } else { root.join(p) };
    }
    workspace_dir.join("target")
}

#[derive(Copy, Clone, Debug, Default)]
pub struct BuildOptions {
    pub skip_kernel: bool,
    pub skip_uspace: bool,
}

pub fn get_distro_dir(root: &Path) -> PathBuf {
    root.join("distro")
}

fn find_artifact(
    root: &Path,
    env_key: &str,
    workspace_dir: &Path,
    target: &str,
    mode_name: &str,
    bin_name: &str,
) -> Option<PathBuf> {
    if let Some(val) = std::env::var_os(env_key) {
        let base = PathBuf::from(val);
        let dir = if base.is_absolute() { base } else { root.join(base) };
        let nested = dir.join(target).join(mode_name).join(bin_name);
        if nested.exists() {
            return Some(nested);
        }
        let flat = dir.join(bin_name);
        if flat.exists() {
            return Some(flat);
        }
        return None;
    }

    let out_nested = workspace_dir.join("out").join(target).join(mode_name).join(bin_name);
    if out_nested.exists() {
        return Some(out_nested);
    }
    let out_flat = workspace_dir.join("out").join(bin_name);
    if out_flat.exists() {
        return Some(out_flat);
    }
    let tgt = workspace_dir.join("target").join(target).join(mode_name).join(bin_name);
    if tgt.exists() {
        return Some(tgt);
    }
    None
}

pub fn build_arch(arch: &str, profile_override: Option<&str>, release: bool) -> io::Result<()> {
    build_arch_with_opts(arch, profile_override, release, BuildOptions::default())
}

pub fn package_arch(arch: &str, profile_override: Option<&str>, release: bool) -> io::Result<()> {
    build_arch_with_opts(
        arch,
        profile_override,
        release,
        BuildOptions {
            skip_kernel: true,
            skip_uspace: true,
        },
    )
}

pub fn build_arch_with_opts(
    arch: &str,
    profile_override: Option<&str>,
    release: bool,
    opts: BuildOptions,
) -> io::Result<()> {
    let kernel_target = arch_to_kernel_target(arch).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Unsupported architecture: {}", arch),
        )
    })?;
    let uspace_target = arch_to_uspace_target(arch).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Unsupported architecture: {}", arch),
        )
    })?;

    let root = get_workspace_root();
    let kernel_dir = get_kernel_dir(&root);
    let uspace_dir = get_uspace_dir(&root);
    let kernel_out = resolve_target_dir(&root, "QUARK_KERNEL_OUT", &kernel_dir);
    let uspace_out = resolve_target_dir(&root, "QUARK_USPACE_OUT", &uspace_dir);
    let distro_dir = get_distro_dir(&root);

    let cfg = load_distro_config(&distro_dir)?;
    let profile = profile_override.unwrap_or(&cfg.default_profile);
    let modules = cfg.profiles.get(profile).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("Profile '{}' not defined in distro.toml", profile),
        )
    })?;

    let mode_name = if release { "release" } else { "debug" };
    let action = if opts.skip_kernel && opts.skip_uspace {
        "Packaging"
    } else {
        "Building"
    };

    println!("===========================================================");
    println!(
        " {} QuarkOS: {} [kernel={}, uspace={}, profile={}, mode={}]",
        action, arch, kernel_target, uspace_target, profile, mode_name
    );
    println!("===========================================================");

    // 1. Build Layer 1 (`kernel/` including merged early boot entry)
    if opts.skip_kernel {
        println!(">>> Skipping kernel build (--skip-kernel), reusing prebuilt artifact...");
    } else {
        println!(">>> Building kernel layer (quark-kernel) [{}]...", mode_name);
        let mut k_args = vec!["build", "-p", "quark-kernel", "--target", kernel_target];
        if release {
            k_args.push("--release");
        }
        let status = Command::new("cargo")
            .current_dir(&kernel_dir)
            .env("CARGO_TARGET_DIR", &kernel_out)
            .args(&k_args)
            .status()?;
        if !status.success() {
            return Err(io::Error::new(io::ErrorKind::Other, "Failed to build quark-kernel"));
        }
    }

    // 2. Build Layer 2 (selective `-p` user crates driven by `distro.toml`)
    if opts.skip_uspace {
        println!(">>> Skipping uspace build (--skip-uspace), reusing prebuilt artifacts...");
    } else {
        println!(">>> Building uspace layer (selective -p) [{}]...", mode_name);
        let mut u_args: Vec<&str> = vec!["build", "--target", uspace_target];
        if release {
            u_args.push("--release");
        }
        for comp in modules {
            u_args.push("-p");
            u_args.push(comp.as_str());
        }
        let status = Command::new("cargo")
            .current_dir(&uspace_dir)
            .env("CARGO_TARGET_DIR", &uspace_out)
            .args(&u_args)
            .status()?;
        if !status.success() {
            return Err(io::Error::new(io::ErrorKind::Other, "Failed to build uspace workspace"));
        }
    }

    // 3. Install artifacts under `dist/<arch>/`
    let dist_dir = root.join("dist").join(arch);
    let stage_dir = dist_dir.join("bin");
    fs::create_dir_all(&stage_dir)?;

    let kernel_src = find_artifact(
        &root,
        "QUARK_KERNEL_OUT",
        &kernel_dir,
        kernel_target,
        mode_name,
        "quark-kernel",
    )
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "Prebuilt kernel 'quark-kernel' not found for target '{}' ({})",
                kernel_target, mode_name
            ),
        )
    })?;
    let kernel_dst = dist_dir.join("kernel.elf");
    fs::copy(&kernel_src, &kernel_dst)?;
    println!("  Installed Kernel: {}", kernel_dst.display());

    // 4. Package initrd.tar (POSIX ustar format) driven by `distro/distro.toml`
    println!(">>> Packaging initrd.tar from distro/distro.toml [profiles.{}]...", profile);
    let mut tar = TarArchive::new();

    if cfg.bundle_kernel_in_initrd {
        let kdata = fs::read(&kernel_dst)?;
        println!("  Added 'kernel.elf' ({} bytes)", kdata.len());
        tar.append_file("kernel.elf", &kdata);
    }

    for comp in modules {
        let comp_path = find_artifact(
            &root,
            "QUARK_USPACE_OUT",
            &uspace_dir,
            uspace_target,
            mode_name,
            comp,
        )
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "Configured module '{}' missing for target '{}' ({})",
                    comp, uspace_target, mode_name
                ),
            )
        })?;
        let staged_path = stage_dir.join(comp);
        fs::copy(&comp_path, &staged_path)?;
        if release {
            let _ = Command::new("rust-strip")
                .arg(staged_path.to_str().unwrap())
                .status();
        }
        let data = fs::read(&staged_path)?;
        println!("  Added '{}' ({} bytes)", comp, data.len());
        tar.append_file(comp, &data);
    }

    let tar_bytes = tar.finish();
    let initrd_dst = dist_dir.join("initrd.tar");
    let mut initrd_file = File::create(&initrd_dst)?;
    initrd_file.write_all(&tar_bytes)?;
    println!("  Generated Initrd: {} ({} bytes)", initrd_dst.display(), tar_bytes.len());

    // 5. Generate bootable `quark.img`: flat Linux Image on ARM64, ELF64 image on RISC-V 64.
    let img_dst = dist_dir.join("quark.img");
    if arch == "arm64" {
        let objcopy_ok = Command::new("rust-objcopy")
            .args([
                "-O",
                "binary",
                kernel_dst.to_str().unwrap(),
                img_dst.to_str().unwrap(),
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !objcopy_ok {
            fs::copy(&kernel_dst, &img_dst)?;
        }
    } else {
        fs::copy(&kernel_dst, &img_dst)?;
        if release {
            let _ = Command::new("rust-strip")
                .args(["--strip-debug", img_dst.to_str().unwrap()])
                .status();
        }
    }
    println!("  Generated Bootable Image: {}", img_dst.display());

    println!("===========================================================");
    println!(" [SUCCESS] Built QuarkOS for Arch: {}", arch);
    println!("===========================================================\n");

    Ok(())
}

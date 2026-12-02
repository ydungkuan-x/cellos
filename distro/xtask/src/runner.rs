//! QEMU Interactive Runner for QuarkOS (`minimal` headless / `desktop` ramfb+virtio-input).

use std::io;
use std::process::Command;
use crate::builder::{build_arch, get_distro_dir, get_workspace_root};
use crate::config::load_distro_config;

pub fn arm64_machine_arg(gic_version: u8, iommu: &str) -> &'static str {
    match (gic_version, iommu) {
        (3, "smmuv3") => "virt,gic-version=3,iommu=smmuv3",
        (_, "smmuv3") => "virt,iommu=smmuv3",
        (3, _) => "virt,gic-version=3",
        _ => "virt",
    }
}

pub fn run_qemu(
    arch: &str,
    profile_opt: Option<&str>,
    force_gui: bool,
    release: bool,
    smp: usize,
    gic_version: u8,
    cpu_opt: Option<&str>,
    iommu: &str,
) -> io::Result<()> {
    let root = get_workspace_root();
    let distro_dir = get_distro_dir(&root);
    let cfg = load_distro_config(&distro_dir)?;
    let profile = profile_opt.unwrap_or(&cfg.default_profile);
    let gui = force_gui || profile == "desktop";
    let arm64_cpu = cpu_opt.unwrap_or("cortex-a53");
    let cpu_label = if arch == "arm64" { arm64_cpu } else { "default" };
    let iommu_label = if arch == "arm64" { iommu } else { "none" };

    build_arch(arch, Some(profile), release)?;

    let rel_img = format!("dist/{}/quark.img", arch);
    let rel_initrd = format!("dist/{}/initrd.tar", arch);
    let smp_str = smp.max(1).to_string();

    println!("===========================================================");
    println!(
        " Launching QEMU: arch={} profile={} smp={} gic=v{} cpu={} iommu={} (GUI: {})",
        arch, profile, smp_str, gic_version, cpu_label, iommu_label, gui
    );
    println!(" Press Ctrl+A then X to exit QEMU (or close graphical window)");
    println!("===========================================================");

    let mut cmd = match arch {
        "arm64" => {
            let mut c = Command::new("qemu-system-aarch64");
            let machine = arm64_machine_arg(gic_version, iommu);
            c.args([
                "-M", machine,
                "-cpu", arm64_cpu,
                "-smp", &smp_str,
                "-m", "512M",
                "-kernel", &rel_img,
                "-initrd", &rel_initrd,
            ]);
            if gui {
                c.args([
                    "-device", "ramfb",
                    "-device", "virtio-keyboard-device",
                    "-device", "virtio-tablet-device",
                    "-serial", "stdio",
                ]);
            } else {
                c.arg("-nographic");
            }
            c
        }
        "riscv64" => {
            let mut c = Command::new("qemu-system-riscv64");
            c.args([
                "-M", "virt",
                "-smp", &smp_str,
                "-m", "512M",
                "-bios", "default",
                "-kernel", &rel_img,
                "-initrd", &rel_initrd,
            ]);
            if gui {
                c.args([
                    "-device", "ramfb",
                    "-device", "virtio-keyboard-device",
                    "-device", "virtio-tablet-device",
                    "-serial", "stdio",
                ]);
            } else {
                c.arg("-nographic");
            }
            c
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Unsupported architecture: {}", arch),
            ));
        }
    };

    cmd.current_dir(&root);

    let status = cmd.status()?;
    if !status.success() {
        eprintln!("QEMU exited with non-zero status: {:?}", status);
    }

    Ok(())
}

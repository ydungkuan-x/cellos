//! QuarkOS Distro Packaging, Image Building and QEMU CI Runner CLI.

pub mod builder;
pub mod config;
pub mod runner;
pub mod tar;
pub mod tester;

use std::env;
use std::io;
use builder::{build_arch_with_opts, package_arch, BuildOptions};
use runner::run_qemu;
use tester::{test_all, test_arch};

fn print_usage() {
    println!("QuarkOS Build, Initrd & QEMU CI CLI (distro/xtask)");
    println!("Usage:");
    println!("  cargo xtask build   --arch <arm64|riscv64|all> [--profile <minimal|desktop>] [--release] [--skip-kernel] [--skip-uspace]");
    println!("  cargo xtask package --arch <arm64|riscv64|all> [--profile <minimal|desktop>] [--release]");
    println!("  cargo xtask run     --arch <arm64|riscv64> [--profile <minimal|desktop>] [--gui] [--release] [--smp <n>] [--gic-version <2|3>] [--cpu <model>] [--iommu <none|smmuv3>]");
    println!("  cargo xtask test    --arch <arm64|riscv64|all> [--profile <minimal|desktop>] [--release] [--smp <n>] [--gic-version <2|3>] [--cpu <model>] [--iommu <none|smmuv3>]");
}

fn parse_flag_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    for i in 0..args.len() {
        if args[i] == flag && i + 1 < args.len() {
            return Some(&args[i + 1]);
        }
    }
    None
}

fn main() -> io::Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return Ok(());
    }

    let command = args[1].as_str();
    let arch_opt = parse_flag_val(&args[2..], "--arch");
    let profile_opt = parse_flag_val(&args[2..], "--profile");
    let smp_count: usize = parse_flag_val(&args[2..], "--smp")
        .and_then(|s| s.parse().ok())
        .unwrap_or(2)
        .max(1);
    let gic_version: u8 = parse_flag_val(&args[2..], "--gic-version")
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let cpu_opt = parse_flag_val(&args[2..], "--cpu");
    let iommu = parse_flag_val(&args[2..], "--iommu").unwrap_or("none");
    if gic_version != 2 && gic_version != 3 {
        eprintln!("Error: Invalid --gic-version {} (expected 2 or 3)", gic_version);
        std::process::exit(1);
    }
    if iommu != "none" && iommu != "smmuv3" {
        eprintln!("Error: Invalid --iommu {} (expected none or smmuv3)", iommu);
        std::process::exit(1);
    }
    let gui_flag = args.iter().any(|arg| arg == "--gui");
    let release_flag = args.iter().any(|arg| arg == "--release");
    let skip_kernel = args.iter().any(|arg| arg == "--skip-kernel");
    let skip_uspace = args.iter().any(|arg| arg == "--skip-uspace");

    match command {
        "build" => {
            let arch = arch_opt.unwrap_or("all");
            let opts = BuildOptions {
                skip_kernel,
                skip_uspace,
            };
            if arch == "all" {
                for &a in &["arm64", "riscv64"] {
                    build_arch_with_opts(a, profile_opt, release_flag, opts)?;
                }
            } else {
                build_arch_with_opts(arch, profile_opt, release_flag, opts)?;
            }
        }
        "package" => {
            let arch = arch_opt.unwrap_or("all");
            if arch == "all" {
                for &a in &["arm64", "riscv64"] {
                    package_arch(a, profile_opt, release_flag)?;
                }
            } else {
                package_arch(arch, profile_opt, release_flag)?;
            }
        }
        "run" => {
            let arch = match arch_opt {
                Some(a) => a,
                None => {
                    eprintln!("Error: Missing --arch <arm64|riscv64>");
                    print_usage();
                    return Ok(());
                }
            };
            run_qemu(arch, profile_opt, gui_flag, release_flag, smp_count, gic_version, cpu_opt, iommu)?;
        }
        "test" => {
            let arch = arch_opt.unwrap_or("all");
            let success = if arch == "all" {
                test_all(profile_opt, release_flag, smp_count, gic_version, cpu_opt, iommu)?
            } else {
                test_arch(arch, profile_opt, release_flag, smp_count, gic_version, cpu_opt, iommu)?
            };
            if !success {
                std::process::exit(1);
            }
        }
        _ => {
            print_usage();
        }
    }

    Ok(())
}

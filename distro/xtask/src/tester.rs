//! Automated End-to-End 64-bit QEMU CI Runner (`minimal` & `desktop` profiles).

use std::fs;
use std::io;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use crate::builder::{build_arch, get_workspace_root};
use crate::runner::arm64_machine_arg;

struct Milestone {
    name: &'static str,
    patterns: Vec<String>,
}

fn milestones_for(
    arch: &str,
    profile: &str,
    smp: usize,
    gic_version: u8,
    cpu: &str,
    iommu: &str,
) -> Vec<Milestone> {
    let uname_pat = match arch {
        "arm64" => "[aarch64]",
        "riscv64" => "on riscv64 (RV64IMAC Sv39)",
        _ => "QuarkOS",
    };

    let mut m1_pats: Vec<String> = vec![
        "[kernel] Entered early kernel entry".into(),
        "[QuarkOS] Microkernel booted on".into(),
        "Higher-Half".into(),
        "[kernel] Bootstrapping initial user tasks: ns, init".into(),
    ];
    if arch == "arm64" && gic_version == 3 {
        m1_pats.push("[arm64] GICv3 (GICD=".into());
    }
    if arch == "arm64" && cpu == "max" {
        m1_pats.push("[arm64] FEAT_PAN enabled".into());
    }
    if arch == "arm64" && iommu == "smmuv3" {
        m1_pats.push("[arm64] SMMUv3 enabled".into());
    }
    if smp >= 2 {
        m1_pats.push("[smp] Secondary CPU #1".into());
        m1_pats.push(format!("[smp] Active CPUs: {}", smp));
    }

    let mut list = vec![
        Milestone {
            name: "Milestone 1: Higher-Half Kernel + MMU + Minimal Bootstrap (ns, init ONLY)",
            patterns: m1_pats,
        },
        Milestone {
            name: "Milestone 2: Init Coordinator & Multiserver Task Spawning",
            patterns: [
                "[kernel] Loading 'ns' (ELF) into user space...",
                "[ns] QuarkOS Naming Service Server started",
                "[kernel] Loading 'init' (ELF) into user space...",
                "[init] QuarkOS Multiserver Init Task started",
                "[init] spawned devman",
                "[init] spawned vfs",
                "[init] spawned uart-drv",
                "[init] spawned nsh",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
        Milestone {
            name: "Milestone 3: Typed DDI Discovery (SysinfoDevice + CapHandle + IRQ)",
            patterns: [
                "[devman] QuarkOS Device Manager started",
                "[uart-drv] SysinfoDevice(",
                "[uart-drv] Mapped physical MMIO",
                "[devman] Registered driver (Service: 4) as Device ID: 1",
                "[init] Naming Service is ALIVE",
                "[init] Connected to Device Manager",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
        Milestone {
            name: "Milestone 4: User Shell (nsh) Architecture & VFS (including IPC_M_DATA_WRITE >4B)",
            patterns: [
                "Quark User Shell (nsh) v0.1.0",
                uname_pat,
                "/README.txt",
                "/etc/version",
                "[nsh] fputest: dual-thread f32/f64/SIMD isolation VERIFIED",
                "[nsh] futextest: blocking FutexLock + timeout VERIFIED",
                "[nsh] ringtest: cross-process SHM SPSC Ring + Futex VERIFIED",
                "[nsh] demandtest: 16MB LATE_RESERVE consumed",
                "[nsh] smptest: concurrent SMP FPU/NEON + AS area create/destroy VERIFIED",
                "[nsh] smp4test: 4-thread SMP futex/wakeup stress VERIFIED",
                "[vfs] IPC_M_DATA_WRITE (>4B) verified",
                "[nsh] tmpfstest: /tmp/test.txt 4KB bulk write/read/unlink VERIFIED",
                "[nsh] All shell test suites executed successfully!",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
        Milestone {
            name: "Milestone 5: Security Probe (unprivileged DDI, Reboot, Priority, TaskKill & SHM blocked -> EPERM)",
            patterns: [
                "[nsh] secprobe: MmioMap=Err(EPerm), IrqSubscribe=Err(EPerm), Reboot=Err(EPerm)",
                "[nsh] secprobe: ThreadSetPriority(0)=Err(EPerm), TaskKill=Err(EPerm)",
                "[nsh] secprobe verdict: EPERM",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        },
    ];

    if profile == "desktop" {
        list.push(Milestone {
            name: "Milestone 6: Profile Desktop (init spawn + 2MB HUGE_2M DMA -> display SHM)",
            patterns: [
                "[init] spawned fb-drv",
                "[init] spawned input-drv",
                "[init] spawned display",
                "[init] spawned desktop",
                "[fb-drv] VRAM DMA allocated with HUGE_2M",
                "[fb-drv] Configured etc/ramfb:",
                "[fb-drv] Registered service 'fb'",
                "[input-drv] Registered service 'input'",
                "[display] Registered SERVICE_DISPLAY",
                "[desktop] QuarkOS Symbian S60 GUI rendered via pure IPC!",
                "[desktop] Benchmark: zero-copy swapchain frame0=",
                "[demo3d] SMP 3D speedup:",
                "[demo3d] 60 frames",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        });
    }

    list
}

fn all_patterns_matched(content: &str, milestones: &[Milestone]) -> bool {
    milestones
        .iter()
        .all(|m| m.patterns.iter().all(|pat| content.contains(pat.as_str())))
}

fn run_profile_test(
    arch: &str,
    profile: &str,
    release: bool,
    smp: usize,
    gic_version: u8,
    cpu_opt: Option<&str>,
    iommu: &str,
) -> io::Result<bool> {
    build_arch(arch, Some(profile), release)?;

    let arm64_cpu = cpu_opt.unwrap_or("cortex-a53");
    let cpu_label = if arch == "arm64" { arm64_cpu } else { "default" };
    let iommu_label = if arch == "arm64" { iommu } else { "none" };
    let mode_tag = if release { "release" } else { "debug" };
    let smp_str = smp.max(1).to_string();
    let root = get_workspace_root();
    let gic_suffix = if arch == "arm64" && gic_version == 3 { "_gicv3" } else { "" };
    let cpu_suffix = if arch == "arm64" && arm64_cpu != "cortex-a53" {
        format!("_{}", arm64_cpu.replace(|c: char| !c.is_ascii_alphanumeric(), "_"))
    } else {
        String::new()
    };
    let iommu_suffix = if arch == "arm64" && iommu != "none" {
        format!("_{}", iommu.replace(|c: char| !c.is_ascii_alphanumeric(), "_"))
    } else {
        String::new()
    };
    let log_filename = format!(
        "dist/{}/ci_{}_{}_smp{}{}{}{}.log",
        arch, profile, mode_tag, smp_str, gic_suffix, cpu_suffix, iommu_suffix
    );
    let log_file = root.join(&log_filename);
    if log_file.exists() {
        let _ = fs::remove_file(&log_file);
    }

    println!("\n-----------------------------------------------------------");
    println!(
        ">>> End-to-End QEMU CI Test: {} [profile={}, mode={}, smp={}, gic=v{}, cpu={}, iommu={}] <<<",
        arch, profile, mode_tag, smp_str, gic_version, cpu_label, iommu_label
    );
    println!("-----------------------------------------------------------");

    let serial_arg = format!("file:{}", log_filename);
    let rel_img = format!("dist/{}/quark.img", arch);
    let rel_initrd = format!("dist/{}/initrd.tar", arch);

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
            c
        }
        _ => return Ok(false),
    };

    if profile == "desktop" {
        cmd.args([
            "-device", "ramfb",
            "-device", "virtio-keyboard-device",
            "-device", "virtio-tablet-device",
            "-display", "none",
            "-monitor", "none",
            "-serial", &serial_arg,
        ]);
    } else {
        cmd.args([
            "-nographic",
            "-monitor", "none",
            "-serial", &serial_arg,
        ]);
    }

    cmd.current_dir(&root);
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());

    let milestones = milestones_for(arch, profile, smp, gic_version, arm64_cpu, iommu);
    let mut child = cmd.spawn()?;
    let start = Instant::now();
    let max_wait = if profile == "desktop" && !release {
        Duration::from_secs(60)
    } else {
        Duration::from_secs(15)
    };

    while start.elapsed() < max_wait {
        thread::sleep(Duration::from_millis(250));
        if let Ok(content) = fs::read_to_string(&log_file) {
            if all_patterns_matched(&content, &milestones) {
                break;
            }
        }
    }

    let _ = child.kill();
    let _ = child.wait();

    if !log_file.exists() {
        eprintln!("[FAIL] Serial log not produced for {} [{}]", arch, profile);
        return Ok(false);
    }

    let content = fs::read_to_string(&log_file).unwrap_or_default();
    let mut all_passed = true;

    for milestone in &milestones {
        let mut milestone_ok = true;
        for pat in &milestone.patterns {
            if !content.contains(pat.as_str()) {
                milestone_ok = false;
                all_passed = false;
                eprintln!("  [MISSING PATTERN] '{}' in {}", pat, milestone.name);
            }
        }
        if milestone_ok {
            println!("  [PASS] {}", milestone.name);
        } else {
            eprintln!("  [FAIL] {}", milestone.name);
        }
    }

    println!("--- Serial Log Excerpt ({}) ---", log_filename);
    println!("{}", content);
    println!("--- End Serial Log ({} [{}]) ---", arch, profile);

    if all_passed {
        println!(">>> Architecture '{}' [{}] Passed All Milestones! [PASS]\n", arch, profile);
    } else {
        eprintln!(">>> Architecture '{}' [{}] Failed Verification! [FAIL]\n", arch, profile);
    }

    Ok(all_passed)
}

pub fn test_arch(
    arch: &str,
    profile: Option<&str>,
    release: bool,
    smp: usize,
    gic_version: u8,
    cpu_opt: Option<&str>,
    iommu: &str,
) -> io::Result<bool> {
    if let Some(p) = profile {
        return run_profile_test(arch, p, release, smp, gic_version, cpu_opt, iommu);
    }
    let min_ok = run_profile_test(arch, "minimal", release, smp, gic_version, cpu_opt, iommu)?;
    let desk_ok = run_profile_test(arch, "desktop", release, smp, gic_version, cpu_opt, iommu)?;
    Ok(min_ok && desk_ok)
}

pub fn test_all(
    profile: Option<&str>,
    release: bool,
    smp: usize,
    gic_version: u8,
    cpu_opt: Option<&str>,
    iommu: &str,
) -> io::Result<bool> {
    println!("===========================================================");
    println!(
        " QuarkOS Distro Automated QEMU CI Matrix (2 Archs, {}, smp={}, gic=v{}, arm64_cpu={}, iommu={}) ",
        if release { "release" } else { "debug" },
        smp,
        gic_version,
        cpu_opt.unwrap_or("cortex-a53"),
        iommu
    );
    println!("===========================================================");

    let archs = ["arm64", "riscv64"];
    let mut total_passed = true;

    for &arch in &archs {
        let ok = test_arch(arch, profile, release, smp, gic_version, cpu_opt, iommu)?;
        if !ok {
            total_passed = false;
        }
    }

    println!("===========================================================");
    if total_passed {
        println!(" [SUCCESS] ALL ARCHITECTURES & PROFILES PASSED E2E CI!");
    } else {
        println!(" [FAILURE] SOME ARCHITECTURES FAILED END-TO-END CI TESTS!");
    }
    println!("===========================================================");

    Ok(total_passed)
}

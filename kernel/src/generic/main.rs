//! Architecture-independent Microkernel Main Routine.

extern crate alloc;

use quark_abi::{BootInfo, MemType, MemZone, PhysAddr, BOOTINFO_MAGIC};
use crate::hal::{ConsoleHal, CpuHal, CurrentConsole, CurrentCpu, CurrentInterrupt, CurrentMmu, InterruptHal, MmuHal};
use crate::kprintln;

extern "C" {
    static __kernel_start: u8;
    static __kernel_end: u8;
}

/// Shared early-boot normalization: parses BootInfo/FDT, applies RAM fallback, locates initrd, and enters `kernel_main`.
pub fn early_boot_handoff(dtb_ptr: usize, default_ram_start: u64, initrd_probes: &[usize]) -> ! {
    CurrentConsole::early_puts("[kernel] Entered early kernel entry\n");

    let mut bootinfo = BootInfo::new();
    let mut parsed_ok = false;

    let fdt_virt = if dtb_ptr == 0 {
        0
    } else if crate::hal::KERNEL_VIRT_OFFSET != 0 && (dtb_ptr as u64) < crate::hal::KERNEL_VIRT_OFFSET {
        crate::hal::phys_to_virt(dtb_ptr as u64)
    } else {
        dtb_ptr
    };

    if fdt_virt != 0 {
        // SAFETY: Inspecting firmware DTB or pre-populated BootInfo magic pointer.
        let magic = unsafe { core::ptr::read_unaligned(fdt_virt as *const u64) };
        if magic == BOOTINFO_MAGIC {
            // SAFETY: Valid pre-populated BootInfo structure.
            bootinfo = unsafe { core::ptr::read_volatile(fdt_virt as *const BootInfo) };
            parsed_ok = true;
        } else {
            let mut hw = crate::generic::fdt::FdtHwDevices::arch_defaults();
            let mut rsv = crate::generic::fdt::FdtReservedRegions::new();
            parsed_ok = crate::generic::fdt::parse_fdt_with_reserves(
                fdt_virt,
                &mut bootinfo,
                &mut hw,
                &mut rsv,
            );
            if parsed_ok {
                crate::generic::fdt::apply_platform_hardware(&hw, rsv.count);
            }
        }
    }

    if !parsed_ok || bootinfo.memmap.cnt == 0 {
        bootinfo.memmap.cnt = 1;
        bootinfo.memmap.total = 512 * 1024 * 1024;
        bootinfo.memmap.zones[0] = MemZone {
            mem_type: MemType::Available,
            start: PhysAddr::new(default_ram_start),
            size: 512 * 1024 * 1024,
        };
    }

    if bootinfo.initrd_start.as_u64() == 0 || bootinfo.initrd_size == 0 {
        let mut probes = [0u64; 8];
        let n = initrd_probes.len().min(probes.len());
        for i in 0..n {
            probes[i] = initrd_probes[i] as u64;
        }
        if let Some((addr, sz)) =
            crate::generic::fdt::probe_initrd_in_ram(&probes[..n], crate::hal::phys_to_virt)
        {
            bootinfo.initrd_start = PhysAddr::new(addr);
            bootinfo.initrd_size = sz;
        }
    }

    if bootinfo.dtb_ptr == 0 && dtb_ptr != 0 {
        bootinfo.dtb_ptr = dtb_ptr as u64;
    }

    if bootinfo.taskmap.cnt == 0 {
        crate::generic::initrd::populate_taskmap_from_initrd(&mut bootinfo);
    }

    kernel_main(&bootinfo);
}

/// Architecture-independent kernel entry point after CPU bootstrap and BSS clearing.
pub fn kernel_main(boot_info: &BootInfo) -> ! {
    crate::generic::proc::init_boot_cpu(CurrentCpu::cpu_id());
    let total_ram_mb = if boot_info.memmap.total > 0 {
        boot_info.memmap.total / (1024 * 1024)
    } else {
        128
    };

    kprintln!("=======================================================");
    kprintln!("[QuarkOS] Microkernel booted on {} | RAM: {} MB", CurrentCpu::ARCH_NAME, total_ram_mb);
    kprintln!("=======================================================");
    kprintln!("[kernel] CPU Core: {}, Magic: {:#018x}", CurrentCpu::cpu_id(), boot_info.magic);

    for i in 0..boot_info.memmap.cnt.min(quark_abi::boot::MEMMAP_MAX_RECORDS) {
        let z = &boot_info.memmap.zones[i];
        kprintln!(
            "  Zone #{}: {:#018x} - {:#018x} ({} MB) [{:?}]",
            i,
            z.start.as_u64(),
            z.start.as_u64() + z.size,
            z.size / (1024 * 1024),
            z.mem_type
        );
    }

    for i in 0..boot_info.taskmap.cnt.min(quark_abi::boot::TASKMAP_MAX_RECORDS) {
        let t = &boot_info.taskmap.tasks[i];
        let nlen = t.name.iter().position(|&c| c == 0).unwrap_or(t.name.len());
        let name = core::str::from_utf8(&t.name[..nlen]).unwrap_or("<invalid>");
        kprintln!("  Task #{}: '{}' @ {:#018x} ({} bytes)", i, name, t.addr.as_u64(), t.size);
    }

    // 1. Expand Higher-Half direct-map to cover all detected physical RAM BEFORE initializing Buddy/Heap
    CurrentMmu::init_paging(&boot_info.memmap);

    // 2. Initialize Physical Frame Allocator (reserving kernel, DTB, initrd, & FDT reserved spans) then Kernel Heap
    let fdt_virt = if boot_info.dtb_ptr == 0 {
        0
    } else if crate::hal::KERNEL_VIRT_OFFSET != 0 && boot_info.dtb_ptr < crate::hal::KERNEL_VIRT_OFFSET {
        crate::hal::phys_to_virt(boot_info.dtb_ptr)
    } else {
        boot_info.dtb_ptr as usize
    };
    let fdt_rsv = crate::generic::fdt::extract_fdt_reserves(fdt_virt);
    let k_start = PhysAddr::new(crate::hal::virt_to_phys((&raw const __kernel_start) as usize));
    let k_end = PhysAddr::new(crate::hal::virt_to_phys((&raw const __kernel_end) as usize));
    {
        let mut reserves = [(0u64, 0u64); 4 + crate::generic::fdt::FDT_MAX_RESERVED_REGIONS];
        let mut r_cnt = 0usize;
        reserves[r_cnt] = (k_start.as_u64(), k_end.as_u64());
        r_cnt += 1;
        if boot_info.dtb_ptr != 0 {
            let dtb_pa = if crate::hal::KERNEL_VIRT_OFFSET != 0 && boot_info.dtb_ptr >= crate::hal::KERNEL_VIRT_OFFSET {
                crate::hal::virt_to_phys(boot_info.dtb_ptr as usize)
            } else {
                boot_info.dtb_ptr
            };
            let dtb_span = fdt_rsv
                .as_ref()
                .map(|r| r.totalsize)
                .filter(|&sz| sz > 0)
                .unwrap_or(core::mem::size_of::<BootInfo>() as u64);
            reserves[r_cnt] = (dtb_pa, dtb_pa.saturating_add(dtb_span));
            r_cnt += 1;
        }
        if boot_info.initrd_start.as_u64() > 0 && boot_info.initrd_size > 0 {
            let s = boot_info.initrd_start.as_u64();
            reserves[r_cnt] = (s, s.saturating_add(boot_info.initrd_size));
            r_cnt += 1;
        }
        if let Some(ref rsv) = fdt_rsv {
            for &(rs, re) in &rsv.regions[..rsv.count] {
                if re > rs && r_cnt < reserves.len() {
                    reserves[r_cnt] = (rs, re);
                    r_cnt += 1;
                }
            }
        }
        let mut fa = crate::generic::mm::FRAME_ALLOCATOR.lock();
        fa.init_with_reserves(&boot_info.memmap, &reserves[..r_cnt]);
    }
    crate::generic::mm::init_kernel_heap();
    kprintln!(
        "[kernel] MM initialized: {} free 4KB frames.",
        crate::generic::mm::FRAME_ALLOCATOR.lock().free_count()
    );
    if let Some(ref rsv) = fdt_rsv {
        kprintln!(
            "[fdt] DTB totalsize={} B, reserved_regions={} (mem_rsvmap + /reserved-memory)",
            rsv.totalsize,
            rsv.count
        );
    }

    // 3. Enable Interrupt Controller, optional SMMUv3 IOMMU, and hardware sysinfo from BootInfo / DTB
    CurrentInterrupt::init_controller();
    #[cfg(target_arch = "aarch64")]
    {
        let _ = crate::arch::arm64::smmuv3::init_from_fdt();
    }
    crate::generic::sysinfo::init_from_bootinfo(boot_info, fdt_virt);

    // 4. Initialize Scheduler and bring secondary CPUs online before running self-tests / initrd
    crate::generic::proc::init_scheduler();
    CurrentCpu::enable_irq();
    crate::generic::proc::percpu::boot_secondary_cpus();
#[cfg(feature = "selftest")]
    {
        kprintln!("[kernel] Running hardening self-tests (SMP CPUs: {})...", crate::generic::proc::online_cpu_count());
        crate::generic::selftest::run_all();
    }

    // 4. Load & enter User Mode for initial multiserver tasks from initrd
    if boot_info.initrd_start.as_u64() > 0 && boot_info.initrd_size > 0 {
        let initrd_va = crate::hal::phys_to_virt(boot_info.initrd_start.as_u64()) as *const u8;
        // SAFETY: Validated non-null initrd span reserved in FRAME_ALLOCATOR
        crate::generic::initrd::parse_and_load_initrd(
            initrd_va,
            boot_info.initrd_size as usize,
        );
    }

    kprintln!("[kernel] Entering microkernel idle loop...");
    crate::generic::proc::enter_idle_mode();
    loop {
        crate::generic::proc::reap_dead_threads();
        crate::generic::proc::schedule_yield();
        crate::generic::proc::percpu::mark_cpu_idle(0, true);
        let empty = crate::generic::proc::SCHEDULER
            .try_lock()
            .map(|s| !s.has_ready_threads())
            .unwrap_or(false);
        if empty {
            CurrentCpu::wait_for_interrupt();
        }
        crate::generic::proc::percpu::mark_cpu_idle(0, false);
    }
}

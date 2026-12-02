//! Ustar initrd parser and Kernel Minimal Bootstrap (`ns` + `init` ONLY).

extern crate alloc;

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use quark_abi::{CapRights, PhysAddr};
use crate::generic::cap::{CapObject, DmaCap, IrqObject, MmioCap};
use crate::generic::elf::ElfBinary;
use crate::generic::ipc::set_ipc_box_0;
use crate::generic::mm::AddressSpace;
use crate::generic::proc::{schedule_yield, spawn_user_thread, Task, Thread, ThreadState};
use crate::generic::synch::{IrqSpinLock, Mutex};
use crate::hal::{CurrentIommu, IommuDomainId, IommuHal};
use crate::kprintln;

static LIVE_USER_TASKS: Mutex<Vec<Weak<Task>>> = Mutex::new(Vec::new());
static INITRD_MODULES: Mutex<Vec<(&'static str, &'static [u8])>> = Mutex::new(Vec::new());

/// Returns total count of ELF64 user modules discovered inside `initrd.tar`.
pub fn module_count() -> usize {
    INITRD_MODULES.lock().len()
}

/// Returns the static module name at `index`.
pub fn module_name(index: usize) -> Option<&'static str> {
    INITRD_MODULES.lock().get(index).map(|&(n, _)| n)
}

/// Resolves the static module `(name, elf_bytes)` pair matching `name`.
pub fn find_module_entry(name: &str) -> Option<(&'static str, &'static [u8])> {
    INITRD_MODULES
        .lock()
        .iter()
        .find(|&&(n, _)| n == name)
        .copied()
}

/// Grants root `init` its bootstrap capability authority (`Spawn`, `Sysinfo`, `Dma`,
/// and hardware `Mmio` / `Irq` caps with `DELEGATE` right for child drivers).
fn grant_init_bootstrap_caps(task: &Task) {
    let devices = crate::generic::sysinfo::all_devices();
    let hw = crate::generic::sysinfo::hw_summary();
    let mut tbl = task.cap_table.lock();

    let _ = tbl.publish_new(CapObject::Spawn, CapRights::SPAWN | CapRights::DELEGATE);
    let _ = tbl.publish_new(CapObject::Sysinfo, CapRights::READ | CapRights::DELEGATE);
    let dma_domain = CurrentIommu::create_domain(task.id.as_u64() as u32).unwrap_or(IommuDomainId(0));
    let _ = tbl.publish_new(
        CapObject::Dma(DmaCap::new(16 * 1024 * 1024, dma_domain)),
        CapRights::MAP | CapRights::DELEGATE,
    );
    let _ = tbl.publish_new(
        CapObject::Profile(crate::generic::proc::thread::ThreadPriority::Realtime),
        CapRights::WRITE | CapRights::TRANSFER | CapRights::DELEGATE,
    );
    let _ = tbl.publish_new(
        CapObject::Profile(crate::generic::proc::thread::ThreadPriority::Interactive),
        CapRights::WRITE | CapRights::TRANSFER | CapRights::DELEGATE,
    );

    let mut seen_mmio: Vec<(u64, usize)> = Vec::new();
    let mut seen_irq: Vec<u32> = Vec::new();

    let mut add_mmio = |paddr: u64, size: u64| {
        if paddr == 0 {
            return;
        }
        let base = paddr & !0xfff;
        let end = (paddr + size.max(1) + 0xfff) & !0xfff;
        let len = (end - base) as usize;
        if !seen_mmio.iter().any(|&(b, l)| base >= b && (base + len as u64) <= (b + l as u64)) {
            seen_mmio.push((base, len));
        }
    };

    for dev in &devices {
        add_mmio(dev.mmio_base, dev.mmio_size);
        if dev.irq != 0 && !seen_irq.contains(&dev.irq) {
            seen_irq.push(dev.irq);
        }
    }

    // Ensure baseline UART and fw_cfg capabilities are present if FDT omitted any slot.
    add_mmio(hw.uart_paddr, 0x1000);
    if hw.uart_irq != 0 && !seen_irq.contains(&hw.uart_irq) {
        seen_irq.push(hw.uart_irq);
    }
    add_mmio(hw.fw_cfg_paddr, hw.fw_cfg_size.max(0x1000));

    for (base, len) in seen_mmio {
        let _ = tbl.publish_new(
            CapObject::Mmio(MmioCap {
                paddr: PhysAddr::new(base),
                size: len,
            }),
            CapRights::MAP | CapRights::DELEGATE,
        );
    }
    for irq in seen_irq {
        let _ = tbl.publish_new(
            CapObject::Irq(Arc::new(IrqSpinLock::new(IrqObject {
                irq,
                task_id: task.id,
            }))),
            CapRights::IRQ | CapRights::DELEGATE,
        );
    }
}

fn launch_bootstrap_task(name: &'static str, data: &[u8], is_ns: bool, is_init: bool) -> Option<Arc<IrqSpinLock<Thread>>> {
    let elf = ElfBinary::parse(data).ok()?;
    let mut task_as = AddressSpace::new_user().ok()?;
    let task_id = Task::alloc_id();
    kprintln!("[kernel] Loading '{}' (ELF) into user space...", name);
    let (entry, user_sp) = elf.load_elf(&mut task_as, task_id).ok()?;

    let task = Task::spawn_arc_with(task_id, name, task_as, None);
    if is_init {
        grant_init_bootstrap_caps(&task);
    }
    if is_ns {
        set_ipc_box_0(Arc::clone(&task.answerbox));
        task.connect_ns(Arc::clone(&task.answerbox));
    }
    kprintln!("[kernel] Transitioned to User Mode for task '{}' (entry: {:#x})", name, entry.as_usize());
    {
        let mut live = LIVE_USER_TASKS.lock();
        live.retain(|w| w.strong_count() > 0);
        live.push(Arc::downgrade(&task));
    }
    Some(spawn_user_thread(name, entry, user_sp, task))
}

fn run_until_blocked_or_done(th: &Arc<IrqSpinLock<Thread>>, max_yields: usize) {
    for _ in 0..max_yields {
        let st = th.lock().state;
        if st == ThreadState::Blocked || st == ThreadState::Terminated {
            break;
        }
        schedule_yield();
    }
}

/// Scans POSIX USTAR archive headers to populate `BootInfo::taskmap` during early boot.
pub fn populate_taskmap_from_initrd(info: &mut quark_abi::BootInfo) {
    let base_pa = info.initrd_start.as_u64();
    let size = info.initrd_size as usize;
    if base_pa == 0 || size < 512 {
        return;
    }
    let base = crate::hal::phys_to_virt(base_pa);
    let mut offset = 0usize;
    while offset + 512 <= size && info.taskmap.cnt < quark_abi::boot::TASKMAP_MAX_RECORDS {
        // SAFETY: Validated non-null physical initrd buffer accessed via kernel direct map.
        let hdr = unsafe { core::slice::from_raw_parts((base + offset) as *const u8, 512) };
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        if &hdr[257..262] != b"ustar" {
            offset += 512;
            continue;
        }
        let nlen = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = &hdr[..nlen];
        let mut fsize = 0usize;
        for &b in &hdr[124..136] {
            if (b'0'..=b'7').contains(&b) {
                fsize = (fsize << 3) | ((b - b'0') as usize);
            } else if fsize > 0 {
                break;
            }
        }
        let data_off = offset + 512;
        if data_off + fsize > size {
            break;
        }
        // SAFETY: Header-bounded payload slice within initrd RAM span.
        let payload = unsafe { core::slice::from_raw_parts((base + data_off) as *const u8, fsize) };
        if name != b"kernel.elf" && payload.len() >= 4 && &payload[..4] == b"\x7fELF" {
            let idx = info.taskmap.cnt;
            let rec = &mut info.taskmap.tasks[idx];
            rec.addr = quark_abi::PhysAddr::new(base_pa + data_off as u64);
            rec.size = fsize as u64;
            let cpy = nlen.min(rec.name.len() - 1);
            rec.name[..cpy].copy_from_slice(&name[..cpy]);
            rec.name[cpy] = 0;
            info.taskmap.cnt += 1;
        }
        offset = data_off + ((fsize + 511) & !511);
    }
}

/// Parses `initrd.tar`, registers all ELF64 user modules for `init`-driven `SYS_TASK_SPAWN`,
/// and strictly bootstraps ONLY the two initial user tasks (`ns` and `init`).
pub fn parse_and_load_initrd(initrd_ptr: *const u8, size: usize) {
    if initrd_ptr.is_null() || size < 512 {
        return;
    }

    kprintln!("[initrd] Parsing ustar archive ({} bytes)...", size);
    let mut entries: Vec<(&'static str, &'static [u8])> = Vec::new();
    let mut offset = 0usize;

    while offset + 512 <= size {
        // SAFETY: Validated non-null initrd memory span `[0..size)`
        let header = unsafe { core::slice::from_raw_parts(initrd_ptr.add(offset), 512) };
        if header.iter().all(|&b| b == 0) {
            break;
        }
        if &header[257..262] != b"ustar" {
            offset += 512;
            continue;
        }

        let name_len = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = core::str::from_utf8(&header[..name_len]).unwrap_or("unknown");

        let mut file_size = 0usize;
        for &b in &header[124..136] {
            if (b'0'..=b'7').contains(&b) {
                file_size = (file_size << 3) | ((b - b'0') as usize);
            } else if file_size > 0 {
                break;
            }
        }

        let data_off = offset + 512;
        if data_off + file_size > size {
            break;
        }
        // SAFETY: Payload within validated initrd bounds
        let data = unsafe { core::slice::from_raw_parts(initrd_ptr.add(data_off), file_size) };
        if name != "kernel.elf" && data.len() >= 4 && &data[..4] == b"\x7fELF" {
            entries.push((name, data));
        }

        offset = data_off + ((file_size + 511) / 512) * 512;
    }
    kprintln!("[initrd] Parsed {} user ELF module(s).", entries.len());

    {
        let mut reg = INITRD_MODULES.lock();
        reg.clear();
        reg.extend_from_slice(&entries);
    }

    kprintln!("[kernel] Bootstrapping initial user tasks: ns, init");

    // 1. Naming Service (`ns`) as default Phone 0 (`IPC_BOX_0`) endpoint
    if let Some(&(n, d)) = entries.iter().find(|&&(n, _)| n == "ns") {
        if let Some(th) = launch_bootstrap_task(n, d, true, false) {
            run_until_blocked_or_done(&th, 64);
        }
    }

    // 2. Root `init` coordinator (holds Spawn + Sysinfo + delegatable DDI caps)
    if let Some(&(n, d)) = entries.iter().find(|&&(n, _)| n == "init") {
        if let Some(th) = launch_bootstrap_task(n, d, false, true) {
            run_until_blocked_or_done(&th, 64);
        }
    }
}

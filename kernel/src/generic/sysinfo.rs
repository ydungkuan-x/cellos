//! Kernel Hardware Sysinfo Registry & `SYS_SYSINFO_GET` / `SYS_SYSINFO_DEV_GET` Handlers.

extern crate alloc;

use alloc::vec::Vec;
use quark_abi::boot::BootInfo;
use quark_abi::ddi::{DeviceKind, SysinfoDevice};
use quark_abi::mm::AreaFlags;
use quark_abi::{CapRights, CapType, Errno};
use crate::generic::fdt::{parse_fdt_full, FdtHwDevices};
use crate::generic::proc::sys::curr_task;
use crate::generic::synch::Mutex;
use crate::generic::syscall::copy::{
    copy_from_curr_user, copy_to_curr_user, validate_user_buffer, validate_user_buffer_flags,
};
use crate::hal::{CpuHal, CurrentCpu};

struct SysinfoState {
    hw: FdtHwDevices,
    devices: Vec<SysinfoDevice>,
    ram_total: u64,
    initrd_paddr: u64,
    initrd_size: u64,
}

static SYSINFO: Mutex<SysinfoState> = Mutex::new(SysinfoState {
    hw: FdtHwDevices::arch_defaults(),
    devices: Vec::new(),
    ram_total: 0,
    initrd_paddr: 0,
    initrd_size: 0,
});

fn push_default_devices(hw: &FdtHwDevices, out: &mut Vec<SysinfoDevice>) {
    let mut uart = SysinfoDevice {
        kind: DeviceKind::Uart,
        irq: hw.uart_irq,
        mmio_base: hw.uart_paddr,
        mmio_size: 0x1000,
        flags: 0,
        _pad0: 0,
        compatible: [0; 48],
    };
    let ucompat: &[u8] = if CurrentCpu::ARCH_NAME == "riscv64" { b"ns16550a" } else { b"arm,pl011" };
    uart.compatible[..ucompat.len()].copy_from_slice(ucompat);
    out.push(uart);

    let mut fw = SysinfoDevice {
        kind: DeviceKind::FwCfg,
        irq: 0,
        mmio_base: hw.fw_cfg_paddr,
        mmio_size: hw.fw_cfg_size.max(0x18),
        flags: 0,
        _pad0: 0,
        compatible: [0; 48],
    };
    fw.compatible[..16].copy_from_slice(b"qemu,fw-cfg-mmio");
    out.push(fw);

    let (step, count) = if CurrentCpu::ARCH_NAME == "riscv64" { (0x1000u64, 8u64) } else { (0x200u64, 32u64) };
    for i in 0..count {
        let mut vio = SysinfoDevice {
            kind: DeviceKind::VirtioInput,
            irq: hw.virtio_irq_base + i as u32,
            mmio_base: hw.virtio_mmio_base + i * step,
            mmio_size: step,
            flags: 0,
            _pad0: 0,
            compatible: [0; 48],
        };
        vio.compatible[..11].copy_from_slice(b"virtio,mmio");
        out.push(vio);
    }
}

/// Populates hardware sysinfo and device inventory from DTB and `BootInfo`.
pub fn init_from_bootinfo(boot_info: &BootInfo, fdt_virt: usize) {
    let parsed = parse_fdt_full(fdt_virt);
    let mut st = SYSINFO.lock();
    st.ram_total = boot_info.memmap.total;
    st.initrd_paddr = boot_info.initrd_start.as_u64();
    st.initrd_size = boot_info.initrd_size;
    st.devices.clear();

    if let Some((hw, devs)) = parsed {
        crate::generic::fdt::apply_platform_hardware(&hw, crate::generic::fdt::fdt_reserved_count());
        st.hw = hw;
        st.devices = devs;
    }
    if st.devices.is_empty() {
        let hw = st.hw;
        push_default_devices(&hw, &mut st.devices);
    }
}

pub fn hw_summary() -> FdtHwDevices {
    SYSINFO.lock().hw
}

pub fn all_devices() -> Vec<SysinfoDevice> {
    SYSINFO.lock().devices.clone()
}

pub fn device_count() -> usize {
    SYSINFO.lock().devices.len()
}

pub fn get_device(index: usize) -> Option<SysinfoDevice> {
    SYSINFO.lock().devices.get(index).copied()
}

pub fn find_device_by_kind(kind: DeviceKind, nth: usize) -> Option<SysinfoDevice> {
    SYSINFO
        .lock()
        .devices
        .iter()
        .filter(|d| d.kind == kind)
        .nth(nth)
        .copied()
}

pub fn find_device_by_compat(compat: &str, nth: usize) -> Option<SysinfoDevice> {
    SYSINFO
        .lock()
        .devices
        .iter()
        .filter(|d| d.compatible_str().contains(compat))
        .nth(nth)
        .copied()
}

/// Resolves a key-value hardware/platform property (`SYS_SYSINFO_GET`).
pub fn query_value(key: &str) -> Option<u64> {
    let info = SYSINFO.lock();
    let (step, count) = if CurrentCpu::ARCH_NAME == "riscv64" { (0x1000, 8) } else { (0x200, 32) };
    match key {
        "system.abi_version" => Some(quark_abi::QUARK_ABI_VERSION as u64),
        "system.platform" => Some(match CurrentCpu::ARCH_NAME { "arm64" => 2, "riscv64" => 3, _ => 0 }),
        "mm.ram_total" => Some(info.ram_total),
        "mm.free_frames" => Some(crate::generic::mm::FRAME_ALLOCATOR.lock().free_count() as u64),
        "boot.initrd_paddr" => Some(info.initrd_paddr),
        "boot.initrd_size" => Some(info.initrd_size),
        "boot.initrd.modules.count" => Some(crate::generic::initrd::module_count() as u64),
        "hw.devices.count" => Some(info.devices.len() as u64),
        "hw.fw_cfg.paddr" => Some(info.hw.fw_cfg_paddr),
        "hw.fw_cfg.size" => Some(info.hw.fw_cfg_size),
        "hw.virtio.mmio_base" => Some(info.hw.virtio_mmio_base),
        "hw.virtio.mmio_step" => Some(step),
        "hw.virtio.mmio_count" => Some(count),
        "hw.virtio.irq_base" => Some(info.hw.virtio_irq_base as u64),
        "hw.uart.paddr" => Some(info.hw.uart_paddr),
        "hw.uart.irq" => Some(info.hw.uart_irq as u64),
        "hw.timer.freq_hz" => Some(crate::generic::fdt::riscv_timebase_hz()),
        "hw.cpu.count" => Some(crate::generic::proc::online_cpu_count().max(info.hw.cpu_count) as u64),
        _ => None,
    }
}

/// Syscall handler for scalar `SYS_SYSINFO_GET`.
pub fn sys_sysinfo_get(name_ptr: usize, name_len: usize, out_val: usize) -> Result<usize, Errno> {
    if name_len > 128 || validate_user_buffer(name_ptr, name_len).is_err() {
        return Err(Errno::EInval);
    }
    if out_val != 0 && validate_user_buffer_flags(out_val, 8, AreaFlags::WRITE).is_err() {
        return Err(Errno::EInval);
    }
    let mut name_buf = [0u8; 128];
    copy_from_curr_user(&mut name_buf[..name_len], name_ptr)?;
    let key = core::str::from_utf8(&name_buf[..name_len]).map_err(|_| Errno::EInval)?;
    let is_public = matches!(
        key,
        "system.abi_version" | "system.platform" | "hw.cpu.count" | "mm.free_frames" | "mm.ram_total"
    );
    if !is_public {
        let task = curr_task().ok_or(Errno::EPerm)?;
        task.cap_table.lock().get_typed_any(CapType::Sysinfo, CapRights::READ)?;
    }
    let val = query_value(key).ok_or(Errno::ENoEnt)?;
    if out_val != 0 {
        copy_to_curr_user(out_val, &val.to_ne_bytes())?;
    }
    Ok(0)
}

/// Syscall handler for structured `SysinfoDevice` lookup (`SYS_SYSINFO_DEV_GET` / `SysinfoGetData`).
/// - `compat_len == 0`: if `kind_or_compat == 0`, returns device at `index`; else finds `nth = index` of `DeviceKind`.
/// - `compat_len > 0`: finds `nth = index` matching compatible substring read from `kind_or_compat..+compat_len`.
pub fn sys_sysinfo_device_get(
    index: usize,
    kind_or_compat: usize,
    compat_len: usize,
    out_dev_ptr: usize,
) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::EPerm)?;
    task.cap_table.lock().get_typed_any(CapType::Sysinfo, CapRights::READ)?;

    if out_dev_ptr == 0
        || validate_user_buffer_flags(out_dev_ptr, core::mem::size_of::<SysinfoDevice>(), AreaFlags::WRITE).is_err()
    {
        return Err(Errno::EInval);
    }

    let dev = if compat_len > 0 {
        if compat_len > 48 || validate_user_buffer(kind_or_compat, compat_len).is_err() {
            return Err(Errno::EInval);
        }
        let mut buf = [0u8; 48];
        copy_from_curr_user(&mut buf[..compat_len], kind_or_compat)?;
        let pat = core::str::from_utf8(&buf[..compat_len]).map_err(|_| Errno::EInval)?;
        find_device_by_compat(pat, index)
    } else if kind_or_compat == 0 {
        get_device(index)
    } else {
        let kind = match kind_or_compat {
            1 => DeviceKind::Uart,
            2 => DeviceKind::FwCfg,
            3 => DeviceKind::VirtioInput,
            4 => DeviceKind::VirtioGpu,
            5 => DeviceKind::VirtioBlk,
            _ => DeviceKind::Other,
        };
        find_device_by_kind(kind, index)
    }
    .ok_or(Errno::ENoEnt)?;

    // SAFETY: `SysinfoDevice` is `#[repr(C)]` POD value initialized above.
    let bytes = unsafe {
        core::slice::from_raw_parts(
            (&dev as *const SysinfoDevice) as *const u8,
            core::mem::size_of::<SysinfoDevice>(),
        )
    };
    copy_to_curr_user(out_dev_ptr, bytes)?;
    Ok(0)
}

/// Copies the `index`-th `initrd.tar` ELF module name into `out_ptr..out_len` (`SyscallId::InitrdModName`).
pub fn sys_initrd_mod_name(index: usize, out_ptr: usize, out_len: usize) -> Result<usize, Errno> {
    let task = curr_task().ok_or(Errno::EPerm)?;
    task.cap_table.lock().get_typed_any(CapType::Sysinfo, CapRights::READ)?;
    let name = crate::generic::initrd::module_name(index).ok_or(Errno::ENoEnt)?;
    if out_ptr != 0 && out_len > 0 {
        let copy_len = name.len().min(out_len);
        validate_user_buffer_flags(out_ptr, copy_len, AreaFlags::WRITE)?;
        copy_to_curr_user(out_ptr, &name.as_bytes()[..copy_len])?;
    }
    Ok(name.len())
}

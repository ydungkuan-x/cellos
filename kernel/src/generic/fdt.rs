//! Bounded Device Tree Blob (DTB) Parser with `mem_rsvmap`, `/reserved-memory`,
//! hardware clock/IRQ probing, and structured `SysinfoDevice` extraction.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use quark_abi::boot::{BootInfo, MemType, MemZone, MEMMAP_MAX_RECORDS};
use quark_abi::ddi::{DeviceKind, SysinfoDevice};
use quark_abi::PhysAddr;

pub const FDT_MIN_HEADER_SIZE: usize = 40;
pub const FDT_MAX_TOTALSIZE: usize = 16 * 1024 * 1024;
pub const FDT_MAX_RESERVED_REGIONS: usize = 32;

#[cfg(target_arch = "riscv64")]
const DEFAULT_UART_PADDR: u64 = 0x1000_0000;
#[cfg(not(target_arch = "riscv64"))]
const DEFAULT_UART_PADDR: u64 = 0x0900_0000;

static UART_PADDR: AtomicU64 = AtomicU64::new(DEFAULT_UART_PADDR);
static GICD_PADDR: AtomicU64 = AtomicU64::new(0x0800_0000);
static GICC_PADDR: AtomicU64 = AtomicU64::new(0x0801_0000);
static GIC_VERSION: AtomicU8 = AtomicU8::new(2);
static GICR_PADDR: AtomicU64 = AtomicU64::new(0);
static GICR_SIZE: AtomicU64 = AtomicU64::new(0);
static SMMUV3_PADDR: AtomicU64 = AtomicU64::new(0);
static SMMUV3_SIZE: AtomicUsize = AtomicUsize::new(0);
static PLIC_PADDR: AtomicU64 = AtomicU64::new(0x0c00_0000);
static RISCV_TIMEBASE_HZ: AtomicU64 = AtomicU64::new(10_000_000);
static RISCV_HAS_SVPBMT: AtomicBool = AtomicBool::new(false);
static FDT_RESERVED_COUNT: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub fn uart_paddr() -> u64 {
    UART_PADDR.load(Ordering::Acquire)
}

#[inline]
pub fn gicd_paddr() -> u64 {
    GICD_PADDR.load(Ordering::Acquire)
}

#[inline]
pub fn gicc_paddr() -> u64 {
    GICC_PADDR.load(Ordering::Acquire)
}

#[inline]
pub fn gic_version() -> u8 {
    GIC_VERSION.load(Ordering::Acquire)
}

#[inline]
pub fn gicr_paddr() -> u64 {
    GICR_PADDR.load(Ordering::Acquire)
}

#[inline]
pub fn gicr_size() -> u64 {
    GICR_SIZE.load(Ordering::Acquire)
}

/// Returns `(paddr, size)` of a discovered ARM SMMUv3 controller (`arm,smmu-v3`), if present.
#[inline]
pub fn smmuv3_paddr() -> Option<(u64, usize)> {
    let p = SMMUV3_PADDR.load(Ordering::Acquire);
    let sz = SMMUV3_SIZE.load(Ordering::Acquire);
    (p != 0 && sz != 0).then_some((p, sz))
}

#[inline]
pub fn plic_paddr() -> u64 {
    PLIC_PADDR.load(Ordering::Acquire)
}

#[inline]
pub fn riscv_timebase_hz() -> u64 {
    let hz = RISCV_TIMEBASE_HZ.load(Ordering::Acquire);
    if hz == 0 { 10_000_000 } else { hz }
}

#[inline]
pub fn riscv_has_svpbmt() -> bool {
    RISCV_HAS_SVPBMT.load(Ordering::Acquire)
}

#[cfg(feature = "selftest")]
pub fn selftest_set_riscv_svpbmt(enabled: bool) {
    RISCV_HAS_SVPBMT.store(enabled, Ordering::Release);
}

#[inline]
pub fn fdt_reserved_count() -> usize {
    FDT_RESERVED_COUNT.load(Ordering::Acquire)
}

/// Applies probed platform controller/UART addresses and timer frequency after real boot DTB parsing.
pub fn apply_platform_hardware(hw: &FdtHwDevices, reserved_count: usize) {
    if hw.uart_paddr != 0 {
        UART_PADDR.store(hw.uart_paddr, Ordering::Release);
    }
    if hw.gicd_paddr != 0 {
        GICD_PADDR.store(hw.gicd_paddr, Ordering::Release);
    }
    if hw.gicc_paddr != 0 {
        GICC_PADDR.store(hw.gicc_paddr, Ordering::Release);
    }
    GIC_VERSION.store(hw.gic_version.max(2), Ordering::Release);
    GICR_PADDR.store(hw.gicr_paddr, Ordering::Release);
    GICR_SIZE.store(hw.gicr_size, Ordering::Release);
    SMMUV3_PADDR.store(hw.smmuv3_paddr, Ordering::Release);
    SMMUV3_SIZE.store(hw.smmuv3_size, Ordering::Release);
    if hw.plic_paddr != 0 {
        PLIC_PADDR.store(hw.plic_paddr, Ordering::Release);
    }
    if hw.has_timebase_hz && hw.timebase_hz > 0 {
        RISCV_TIMEBASE_HZ.store(hw.timebase_hz, Ordering::Release);
    }
    RISCV_HAS_SVPBMT.store(hw.riscv_has_svpbmt, Ordering::Release);
    FDT_RESERVED_COUNT.store(reserved_count, Ordering::Release);
}

#[derive(Copy, Clone, Debug)]
pub struct FdtReservedRegions {
    pub totalsize: u64,
    pub regions: [(u64, u64); FDT_MAX_RESERVED_REGIONS],
    pub count: usize,
}

impl FdtReservedRegions {
    pub const fn new() -> Self {
        Self {
            totalsize: 0,
            regions: [(0, 0); FDT_MAX_RESERVED_REGIONS],
            count: 0,
        }
    }

    pub fn push(&mut self, start: u64, size: u64) {
        if size == 0 || self.count >= FDT_MAX_RESERVED_REGIONS {
            return;
        }
        let end = start.saturating_add(size);
        for &(s, e) in &self.regions[..self.count] {
            if s == start && e == end {
                return;
            }
        }
        self.regions[self.count] = (start, end);
        self.count += 1;
    }
}

#[derive(Copy, Clone, Debug)]
pub struct FdtHwDevices {
    pub fw_cfg_paddr: u64,
    pub fw_cfg_size: u64,
    pub virtio_mmio_base: u64,
    pub virtio_irq_base: u32,
    pub uart_paddr: u64,
    pub uart_irq: u32,
    pub gicd_paddr: u64,
    pub gicc_paddr: u64,
    pub gic_version: u8,
    pub gicr_paddr: u64,
    pub gicr_size: u64,
    pub smmuv3_paddr: u64,
    pub smmuv3_size: usize,
    pub plic_paddr: u64,
    pub timebase_hz: u64,
    pub has_timebase_hz: bool,
    pub riscv_has_svpbmt: bool,
    pub cpu_hw_ids: [u64; 8],
    pub cpu_count: usize,
    pub psci_smc: bool,
}

impl FdtHwDevices {
    pub const fn arch_defaults() -> Self {
        #[cfg(target_arch = "riscv64")]
        return Self {
            fw_cfg_paddr: 0x1010_0000,
            fw_cfg_size: 0x18,
            virtio_mmio_base: 0x1000_1000,
            virtio_irq_base: 1,
            uart_paddr: 0x1000_0000,
            uart_irq: 10,
            gicd_paddr: 0,
            gicc_paddr: 0,
            gic_version: 2,
            gicr_paddr: 0,
            gicr_size: 0,
            smmuv3_paddr: 0,
            smmuv3_size: 0,
            plic_paddr: 0x0c00_0000,
            timebase_hz: 10_000_000,
            has_timebase_hz: false,
            riscv_has_svpbmt: false,
            cpu_hw_ids: [0; 8],
            cpu_count: 1,
            psci_smc: false,
        };
        #[cfg(not(target_arch = "riscv64"))]
        return Self {
            fw_cfg_paddr: 0x0902_0000,
            fw_cfg_size: 0x18,
            virtio_mmio_base: 0x0a00_0000,
            virtio_irq_base: 48,
            uart_paddr: 0x0900_0000,
            uart_irq: 33,
            gicd_paddr: 0x0800_0000,
            gicc_paddr: 0x0801_0000,
            gic_version: 2,
            gicr_paddr: 0,
            gicr_size: 0,
            smmuv3_paddr: 0,
            smmuv3_size: 0,
            plic_paddr: 0,
            timebase_hz: 10_000_000,
            has_timebase_hz: false,
            riscv_has_svpbmt: false,
            cpu_hw_ids: [0; 8],
            cpu_count: 1,
            psci_smc: false,
        };
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Node {
    Other,
    Memory,
    ReservedChild,
    FwCfg,
    Virtio,
    Uart,
    Gic,
    SmmuV3,
    Plic,
    Cpu,
    Psci,
}

#[inline]
unsafe fn be32(p: usize) -> u32 {
    u32::from_be(core::ptr::read_unaligned(p as *const u32))
}

#[inline]
unsafe fn be64(p: usize) -> u64 {
    u64::from_be(core::ptr::read_unaligned(p as *const u64))
}

unsafe fn cstr_bounded<'a>(p: usize, end: usize) -> Option<&'a [u8]> {
    if p >= end {
        return None;
    }
    let max_len = end - p;
    let ptr = p as *const u8;
    let mut n = 0usize;
    while n < max_len {
        if core::ptr::read_volatile(ptr.add(n)) == 0 {
            return Some(core::slice::from_raw_parts(ptr, n));
        }
        n += 1;
    }
    None
}

fn has_compat(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn has_exact_compat(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.split(|&b| b == 0).any(|entry| entry == needle)
}

fn push_reserved_zone(boot: &mut BootInfo, start: u64, size: u64) {
    if size == 0 || boot.memmap.cnt >= MEMMAP_MAX_RECORDS {
        return;
    }
    for z in &boot.memmap.zones[..boot.memmap.cnt] {
        if z.mem_type == MemType::Reserved && z.start.as_u64() == start && z.size == size {
            return;
        }
    }
    let i = boot.memmap.cnt;
    boot.memmap.zones[i] = MemZone {
        mem_type: MemType::Reserved,
        start: PhysAddr::new(start),
        size,
    };
    boot.memmap.cnt += 1;
}

unsafe fn read_cell_pair(val: usize, off: usize, plen: usize, ac: u32, sc: u32) -> Option<(u64, u64, usize)> {
    let a_bytes = (ac as usize).checked_mul(4)?;
    let s_bytes = (sc as usize).checked_mul(4)?;
    let pair_bytes = a_bytes.checked_add(s_bytes)?;
    if a_bytes == 0 || s_bytes == 0 || off.checked_add(pair_bytes)? > plen {
        return None;
    }
    let base = match ac {
        1 => be32(val + off) as u64,
        2 => be64(val + off),
        _ => return None,
    };
    let size = match sc {
        1 => be32(val + off + a_bytes) as u64,
        2 => be64(val + off + a_bytes),
        _ => return None,
    };
    Some((base, size, pair_bytes))
}

pub fn parse_fdt_into(fdt_addr: usize, out: &mut BootInfo) -> bool {
    let mut rsv = FdtReservedRegions::new();
    parse_fdt_inner(fdt_addr, Some(out), None, Some(&mut rsv)).is_some()
}

pub fn parse_fdt_with_reserves(
    fdt_addr: usize,
    out: &mut BootInfo,
    hw_out: &mut FdtHwDevices,
    rsv_out: &mut FdtReservedRegions,
) -> bool {
    if let Some(hw) = parse_fdt_inner(fdt_addr, Some(out), None, Some(rsv_out)) {
        *hw_out = hw;
        true
    } else {
        false
    }
}

pub fn parse_fdt_full(fdt_addr: usize) -> Option<(FdtHwDevices, Vec<SysinfoDevice>)> {
    let mut devices = Vec::new();
    let hw = parse_fdt_inner(fdt_addr, None, Some(&mut devices), None)?;
    Some((hw, devices))
}

pub fn extract_fdt_reserves(fdt_addr: usize) -> Option<FdtReservedRegions> {
    let mut rsv = FdtReservedRegions::new();
    let _ = parse_fdt_inner(fdt_addr, None, None, Some(&mut rsv))?;
    Some(rsv)
}

fn parse_fdt_inner(
    fdt_addr: usize,
    mut boot_out: Option<&mut BootInfo>,
    mut devices: Option<&mut Vec<SysinfoDevice>>,
    mut rsv_out: Option<&mut FdtReservedRegions>,
) -> Option<FdtHwDevices> {
    if fdt_addr == 0 {
        return None;
    }
    // SAFETY: Caller passes DTB pointer; all accesses below are strictly bounded by `fdt_end = fdt_addr + totalsize`.
    unsafe {
        if be32(fdt_addr) != 0xd00d_feed {
            return None;
        }
        let totalsize = be32(fdt_addr + 4) as usize;
        if totalsize < FDT_MIN_HEADER_SIZE || totalsize > FDT_MAX_TOTALSIZE {
            return None;
        }
        let fdt_end = fdt_addr.checked_add(totalsize)?;

        let off_struct = be32(fdt_addr + 8) as usize;
        let off_strings = be32(fdt_addr + 12) as usize;
        let off_mem_rsvmap = be32(fdt_addr + 16) as usize;
        let version = be32(fdt_addr + 20);
        if off_struct < FDT_MIN_HEADER_SIZE
            || off_struct >= totalsize
            || off_strings < FDT_MIN_HEADER_SIZE
            || off_strings > totalsize
            || off_mem_rsvmap < FDT_MIN_HEADER_SIZE
            || off_mem_rsvmap > totalsize
        {
            return None;
        }

        let mut p = fdt_addr.checked_add(off_struct)?;
        let strings = fdt_addr.checked_add(off_strings)?;

        let mut struct_end = fdt_end;
        let mut strings_end = fdt_end;
        if version >= 17 {
            let size_strings = be32(fdt_addr + 32) as usize;
            let size_struct = be32(fdt_addr + 36) as usize;
            if size_strings > 0 {
                if let Some(end) = off_strings.checked_add(size_strings) {
                    if end <= totalsize {
                        strings_end = fdt_addr + end;
                    }
                }
            }
            if size_struct > 0 {
                if let Some(end) = off_struct.checked_add(size_struct) {
                    if end <= totalsize {
                        struct_end = fdt_addr + end;
                    }
                }
            }
        }

        if let Some(ref mut rsv) = rsv_out {
            rsv.totalsize = totalsize as u64;
        }

        let mut rsv_p = fdt_addr.checked_add(off_mem_rsvmap)?;
        for _ in 0..FDT_MAX_RESERVED_REGIONS {
            if rsv_p.checked_add(16).map_or(true, |e| e > fdt_end) {
                break;
            }
            let addr = be64(rsv_p);
            let size = be64(rsv_p + 8);
            rsv_p += 16;
            if addr == 0 && size == 0 {
                break;
            }
            if size > 0 {
                if let Some(ref mut rsv) = rsv_out {
                    rsv.push(addr, size);
                }
                if let Some(ref mut boot) = boot_out {
                    push_reserved_zone(boot, addr, size);
                }
            }
        }

        let mut hw = FdtHwDevices::arch_defaults();
        let mut parsed_cpus = 0usize;
        let mut pending = SysinfoDevice::default();
        let mut vmin = u64::MAX;
        let mut node = Node::Other;
        let mut depth = 0usize;
        let mut reserved_mem_depth: Option<usize> = None;
        let mut cpus_depth: Option<usize> = None;
        let mut root_ac = 2u32;
        let mut root_sc = 2u32;
        let mut rsv_ac = 2u32;
        let mut rsv_sc = 2u32;
        let mut cur_reg0: Option<(u64, u64)> = None;
        let mut cur_reg1: Option<(u64, u64)> = None;
        let mut node_committed = true;
        let mut initrd_start: Option<u64> = None;
        let mut initrd_end: Option<u64> = None;

        unsafe fn commit_node(
            node: Node,
            cur_reg0: Option<(u64, u64)>,
            cur_reg1: Option<(u64, u64)>,
            node_committed: &mut bool,
            pending: &mut SysinfoDevice,
            vmin: &mut u64,
            hw: &mut FdtHwDevices,
            devices: &mut Option<&mut Vec<SysinfoDevice>>,
        ) {
            if *node_committed {
                return;
            }
            *node_committed = true;
            if let Some((base, size)) = cur_reg0 {
                pending.mmio_base = base;
                pending.mmio_size = size;
                match node {
                    Node::FwCfg => {
                        hw.fw_cfg_paddr = base;
                        hw.fw_cfg_size = size;
                    }
                    Node::Virtio if base < *vmin => {
                        *vmin = base;
                        hw.virtio_mmio_base = base;
                    }
                    Node::Uart if base != 0 => {
                        hw.uart_paddr = base;
                    }
                    Node::Gic => {
                        if base != 0 {
                            hw.gicd_paddr = base;
                        }
                        if let Some((c_base, c_size)) = cur_reg1 {
                            if c_base != 0 {
                                if hw.gic_version == 3 {
                                    hw.gicr_paddr = c_base;
                                    hw.gicr_size = c_size;
                                } else {
                                    hw.gicc_paddr = c_base;
                                }
                            }
                        }
                    }
                    Node::Plic if base != 0 => {
                        hw.plic_paddr = base;
                    }
                    Node::SmmuV3 if base != 0 && size != 0 => {
                        hw.smmuv3_paddr = base;
                        hw.smmuv3_size = usize::try_from(size).unwrap_or(0);
                    }
                    _ => {}
                }
            }
            if let Some(ref mut list) = devices {
                if node == Node::Virtio && pending.mmio_base != 0 {
                    let va = crate::hal::phys_to_virt(pending.mmio_base);
                    let magic = core::ptr::read_volatile(va as *const u32);
                    let dev_id = core::ptr::read_volatile((va + 8) as *const u32);
                    if magic == 0x7472_6976 {
                        pending.kind = match dev_id {
                            16 => DeviceKind::VirtioGpu,
                            2 => DeviceKind::VirtioBlk,
                            18 | _ => DeviceKind::VirtioInput,
                        };
                    }
                }
                if matches!(node, Node::FwCfg | Node::Virtio | Node::Uart) && pending.mmio_base != 0 {
                    list.push(*pending);
                }
            }
        }

        while p.checked_add(4).map_or(false, |e| e <= struct_end) {
            let tok = be32(p);
            p += 4;
            match tok {
                1 => {
                    commit_node(
                        node,
                        cur_reg0,
                        cur_reg1,
                        &mut node_committed,
                        &mut pending,
                        &mut vmin,
                        &mut hw,
                        &mut devices,
                    );
                    let Some(name) = cstr_bounded(p, struct_end) else {
                        break;
                    };
                    let Some(next_p) = p
                        .checked_add(name.len() + 1)
                        .and_then(|v| v.checked_add(3))
                        .map(|v| v & !3)
                    else {
                        break;
                    };
                    if next_p > struct_end {
                        break;
                    }
                    p = next_p;
                    depth += 1;
                    pending = SysinfoDevice::default();
                    cur_reg0 = None;
                    cur_reg1 = None;
                    node_committed = false;

                    if depth == 2 && name == b"reserved-memory" {
                        reserved_mem_depth = Some(depth);
                        node = Node::Other;
                    } else if depth == 2 && name == b"cpus" {
                        cpus_depth = Some(depth);
                        node = Node::Other;
                    } else if reserved_mem_depth.map_or(false, |d| depth > d) {
                        node = Node::ReservedChild;
                    } else {
                        node = if name.starts_with(b"memory") {
                            Node::Memory
                        } else if name.starts_with(b"cpu@") || name == b"cpu" {
                            Node::Cpu
                        } else if name == b"psci" {
                            Node::Psci
                        } else if name.starts_with(b"fw-cfg") {
                            pending.kind = DeviceKind::FwCfg;
                            Node::FwCfg
                        } else if name.starts_with(b"virtio_mmio") {
                            pending.kind = DeviceKind::VirtioInput;
                            Node::Virtio
                        } else if name.starts_with(b"pl011")
                            || name.starts_with(b"uart")
                            || name.starts_with(b"serial")
                        {
                            pending.kind = DeviceKind::Uart;
                            Node::Uart
                        } else if name.starts_with(b"plic") {
                            Node::Plic
                        } else {
                            Node::Other
                        };
                    }
                }
                2 => {
                    commit_node(
                        node,
                        cur_reg0,
                        cur_reg1,
                        &mut node_committed,
                        &mut pending,
                        &mut vmin,
                        &mut hw,
                        &mut devices,
                    );
                    if reserved_mem_depth == Some(depth) {
                        reserved_mem_depth = None;
                    }
                    if cpus_depth == Some(depth) {
                        cpus_depth = None;
                    }
                    depth = depth.saturating_sub(1);
                    node = Node::Other;
                    cur_reg0 = None;
                    cur_reg1 = None;
                }
                3 => {
                    if p.checked_add(8).map_or(true, |e| e > struct_end) {
                        break;
                    }
                    let plen = be32(p) as usize;
                    let nameoff = be32(p + 4) as usize;
                    let val = p + 8;
                    let Some(val_end) = val.checked_add(plen) else {
                        break;
                    };
                    if val_end > struct_end {
                        break;
                    }
                    let Some(next_p) = val_end.checked_add(3).map(|v| v & !3) else {
                        break;
                    };
                    if next_p > struct_end {
                        break;
                    }
                    p = next_p;

                    let Some(pname) = strings
                        .checked_add(nameoff)
                        .and_then(|sp| cstr_bounded(sp, strings_end))
                    else {
                        break;
                    };

                    if pname == b"#address-cells" && plen >= 4 {
                        let ac = be32(val).clamp(1, 2);
                        if depth == 1 {
                            root_ac = ac;
                            rsv_ac = ac;
                        } else if reserved_mem_depth == Some(depth) {
                            rsv_ac = ac;
                        }
                    } else if pname == b"#size-cells" && plen >= 4 {
                        let sc = be32(val).clamp(1, 2);
                        if depth == 1 {
                            root_sc = sc;
                            rsv_sc = sc;
                        } else if reserved_mem_depth == Some(depth) {
                            rsv_sc = sc;
                        }
                    } else if pname == b"compatible" {
                        let s = core::slice::from_raw_parts(val as *const u8, plen);
                        let first_c = s.split(|&b| b == 0).next().unwrap_or(&[]);
                        let copy_len = first_c.len().min(pending.compatible.len() - 1);
                        pending.compatible[..copy_len].copy_from_slice(&first_c[..copy_len]);

                        if has_compat(s, b"qemu,fw-cfg-mmio") {
                            pending.kind = DeviceKind::FwCfg;
                            node = Node::FwCfg;
                        } else if has_compat(s, b"virtio,mmio") {
                            pending.kind = DeviceKind::VirtioInput;
                            node = Node::Virtio;
                        } else if has_compat(s, b"arm,pl011")
                            || has_compat(s, b"ns16550a")
                            || has_compat(s, b"snps,dw-apb-uart")
                        {
                            pending.kind = DeviceKind::Uart;
                            node = Node::Uart;
                        } else if has_exact_compat(s, b"arm,gic-v3") {
                            hw.gic_version = 3;
                            node = Node::Gic;
                        } else if has_exact_compat(s, b"arm,gic-400")
                            || has_exact_compat(s, b"arm,cortex-a15-gic")
                        {
                            if hw.gic_version != 3 {
                                hw.gic_version = 2;
                            }
                            node = Node::Gic;
                        } else if has_compat(s, b"arm,smmu-v3") {
                            node = Node::SmmuV3;
                        } else if has_exact_compat(s, b"riscv,plic0")
                            || has_exact_compat(s, b"sifive,plic-1.0.0")
                        {
                            node = Node::Plic;
                        }
                    } else if pname == b"method" && node == Node::Psci {
                        let s = core::slice::from_raw_parts(val as *const u8, plen);
                        if has_compat(s, b"smc") {
                            hw.psci_smc = true;
                        }
                    } else if (pname == b"riscv,isa" || pname == b"riscv,isa-extensions")
                        && node == Node::Cpu
                    {
                        let s = core::slice::from_raw_parts(val as *const u8, plen);
                        if has_compat(s, b"svpbmt") {
                            hw.riscv_has_svpbmt = true;
                        }
                    } else if pname == b"timebase-frequency"
                        && (cpus_depth.is_some() || node == Node::Cpu)
                        && plen >= 4
                    {
                        let hz = if plen >= 8 { be64(val) } else { be32(val) as u64 };
                        if hz > 0 {
                            hw.timebase_hz = hz;
                            hw.has_timebase_hz = true;
                        }
                    } else if pname == b"reg" && node == Node::Cpu && plen >= 4 {
                        let id = if plen >= 8 { be64(val) } else { be32(val) as u64 };
                        if parsed_cpus < hw.cpu_hw_ids.len() && !hw.cpu_hw_ids[..parsed_cpus].contains(&id) {
                            hw.cpu_hw_ids[parsed_cpus] = id;
                            parsed_cpus += 1;
                            hw.cpu_count = parsed_cpus;
                        }
                    } else if pname == b"reg" && node == Node::ReservedChild {
                        let mut off = 0usize;
                        while let Some((r_base, r_size, step)) =
                            read_cell_pair(val, off, plen, rsv_ac, rsv_sc)
                        {
                            if r_size > 0 {
                                if let Some(ref mut rsv) = rsv_out {
                                    rsv.push(r_base, r_size);
                                }
                                if let Some(ref mut boot) = boot_out {
                                    push_reserved_zone(boot, r_base, r_size);
                                }
                            }
                            off += step;
                        }
                    } else if pname == b"reg" && plen >= 8 {
                        let (ac, sc) = if node == Node::Memory { (root_ac, root_sc) } else { (2, 2) };
                        if node == Node::Memory {
                            if let Some(ref mut boot) = boot_out {
                                let mut off = 0usize;
                                while let Some((m_base, m_size, m_step)) =
                                    read_cell_pair(val, off, plen, root_ac, root_sc)
                                {
                                    if m_size > 0 && boot.memmap.cnt < MEMMAP_MAX_RECORDS {
                                        let i = boot.memmap.cnt;
                                        boot.memmap.zones[i] = MemZone {
                                            mem_type: MemType::Available,
                                            start: PhysAddr::new(m_base),
                                            size: m_size,
                                        };
                                        boot.memmap.cnt += 1;
                                        boot.memmap.total = boot.memmap.total.saturating_add(m_size);
                                    }
                                    off += m_step;
                                }
                            }
                        } else if let Some((base, size, step)) = read_cell_pair(val, 0, plen, ac, sc) {
                            cur_reg0 = Some((base, size));
                            cur_reg1 = read_cell_pair(val, step, plen, ac, sc).map(|(b, s, _)| (b, s));
                        }
                    } else if pname == b"interrupts" && plen >= 4 {
                        let irq = if plen >= 12 {
                            let (t, n) = (be32(val), be32(val + 4));
                            if t == 0 { n + 32 } else { n + 16 }
                        } else {
                            be32(val)
                        };
                        pending.irq = irq;
                        if node == Node::Virtio {
                            hw.virtio_irq_base = hw.virtio_irq_base.min(irq);
                        } else if node == Node::Uart {
                            hw.uart_irq = irq;
                        }
                    } else if pname == b"bootargs" {
                        if let Some(ref mut boot) = boot_out {
                            core::ptr::copy_nonoverlapping(
                                val as *const u8,
                                boot.cmdline.as_mut_ptr(),
                                plen.min(boot.cmdline.len()),
                            );
                        }
                    } else if pname == b"linux,initrd-start" && plen >= 4 {
                        initrd_start = Some(if plen >= 8 { be64(val) } else { be32(val) as u64 });
                    } else if pname == b"linux,initrd-end" && plen >= 4 {
                        initrd_end = Some(if plen >= 8 { be64(val) } else { be32(val) as u64 });
                    }
                }
                4 => {}
                9 | _ => break,
            }
        }
        if let Some(ref mut boot) = boot_out {
            if let (Some(s), Some(e)) = (initrd_start, initrd_end) {
                if e > s {
                    boot.initrd_start = PhysAddr::new(s);
                    boot.initrd_size = e - s;
                }
            }
        }
        Some(hw)
    }
}

/// Scans candidate physical RAM addresses (via direct-map offset) for a POSIX USTAR archive.
pub fn probe_initrd_in_ram(phys_candidates: &[u64], phys_to_virt: fn(u64) -> usize) -> Option<(u64, u64)> {
    for &pa in phys_candidates {
        if pa == 0 {
            continue;
        }
        let va = phys_to_virt(pa);
        // SAFETY: Validated candidate QEMU loader direct-mapped RAM regions for USTAR magic.
        unsafe {
            let hdr = core::slice::from_raw_parts(va as *const u8, 512);
            if &hdr[257..262] == b"ustar" {
                let mut offset = 0usize;
                let max_bytes = 64 * 1024 * 1024;
                while offset + 512 <= max_bytes {
                    let block = core::slice::from_raw_parts((va + offset) as *const u8, 512);
                    if block.iter().all(|&b| b == 0) {
                        return Some((pa, (offset + 1024).min(max_bytes) as u64));
                    }
                    if &block[257..262] != b"ustar" {
                        break;
                    }
                    let mut sz = 0usize;
                    for &b in &block[124..136] {
                        if (b'0'..=b'7').contains(&b) {
                            sz = (sz << 3) | ((b - b'0') as usize);
                        } else if sz > 0 {
                            break;
                        }
                    }
                    offset += 512 + ((sz + 511) & !511);
                }
            }
        }
    }
    None
}

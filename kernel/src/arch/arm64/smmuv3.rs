//! ARM SMMUv3 Hardware IOMMU Driver (`arm,smmu-v3`).
//!
//! Safely probes FDT for `"arm,smmu-v3"`, dynamically maps controller MMIO (including `>= 1 GiB`
//! addresses), initializes Linear Stream Table (bypass default for unassigned StreamIDs), Command
//! Queue, and Event Queue with bounded `CR0ACK` / `CMDQ_CONS` timeouts and `GERROR` recovery,
//! attaches/detaches Stage-1 STEs (`Config = 0b101`), tracks per-4KB-page pin refcounts, and
//! falls back cleanly to `PassthroughIommu` whenever hardware is absent or unresponsive.

extern crate alloc;

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use quark_abi::{Errno, PhysAddr};
use crate::hal::{IommuDomainId, IommuHal, Iova};

pub const SMMU_IDR0: usize = 0x000;
pub const SMMU_IDR1: usize = 0x004;
pub const SMMU_IDR5: usize = 0x014;
pub const SMMU_CR0: usize = 0x020;
pub const SMMU_CR0ACK: usize = 0x024;
pub const SMMU_CR1: usize = 0x028;
pub const SMMU_CR2: usize = 0x02C;
pub const SMMU_IRQ_CTRL: usize = 0x050;
pub const SMMU_IRQ_CTRLACK: usize = 0x054;
pub const SMMU_GERROR: usize = 0x060;
pub const SMMU_GERRORN: usize = 0x064;
pub const SMMU_STRTAB_BASE: usize = 0x080;
pub const SMMU_STRTAB_BASE_CFG: usize = 0x088;
pub const SMMU_CMDQ_BASE: usize = 0x090;
pub const SMMU_CMDQ_PROD: usize = 0x098;
pub const SMMU_CMDQ_CONS: usize = 0x09C;
pub const SMMU_EVTQ_BASE: usize = 0x0A0;
pub const SMMU_EVTQ_PROD: usize = 0x0A8;
pub const SMMU_EVTQ_CONS: usize = 0x0AC;

pub const CR0_SMMUEN: u32 = 1 << 0;
pub const CR0_PRIQEN: u32 = 1 << 1;
pub const CR0_EVTQEN: u32 = 1 << 2;
pub const CR0_CMDQEN: u32 = 1 << 3;

#[cfg(target_arch = "aarch64")]
const GERROR_CMDQ_ERR: u32 = 1 << 0;
#[cfg(target_arch = "aarch64")]
const CMD_CFGI_STE: u64 = 0x03;
#[cfg(target_arch = "aarch64")]
const CMD_CFGI_ALL: u64 = 0x04;
#[cfg(target_arch = "aarch64")]
const CMD_TLBI_NH_ALL: u64 = 0x10;
#[cfg(target_arch = "aarch64")]
const CMD_SYNC: u64 = 0x46;

#[cfg(target_arch = "aarch64")]
const SMMU_POLL_LIMIT: usize = 100_000;

static SMMU_ACTIVE: AtomicBool = AtomicBool::new(false);
static ENFORCED_STREAMS: AtomicUsize = AtomicUsize::new(0);

/// Returns `true` when ARM SMMUv3 hardware initialization succeeded on this platform.
#[inline]
pub fn is_active() -> bool {
    SMMU_ACTIVE.load(Ordering::Acquire)
}

#[cfg(target_arch = "aarch64")]
mod hw {
    use alloc::collections::BTreeMap;
    use core::arch::asm;
    use core::sync::atomic::Ordering;
    use quark_abi::mm::AreaFlags;
    use quark_abi::{Errno, PhysAddr, VirtAddr};
    use crate::generic::mm::{FRAME_ALLOCATOR, PAGE_SIZE};
    use crate::generic::synch::IrqSpinLock;
    use crate::hal::{phys_to_virt, CurrentMmu, IommuDomainId, Iova, MmuHal};
    use crate::kprintln;
    use super::*;

    const STE_BYPASS_W0: u64 = (0b100u64 << 1) | 1u64;
    // S1DSS = 0b10 (bits [1:0]), S1CIR = 0b01 ([3:2]), S1COR = 0b01 ([5:4]),
    // S1CSH = 0b11 ([7:6]), STRW = 0b00 (NS-EL1/EL0).
    const STE_STAGE1_W1: u64 = 0b10 | (0b01 << 2) | (0b01 << 4) | (0b11 << 6);

    struct SmmuDomain {
        _device_id: u32,
        root_pt: PhysAddr,
        cd_pa: PhysAddr,
        page_refs: BTreeMap<usize, usize>,
        attached_stream_mask: u64,
    }

    struct SmmuState {
        mmio_base: usize,
        strtab_pa: PhysAddr,
        cmdq_pa: PhysAddr,
        _evtq_pa: PhysAddr,
        num_stes: usize,
        enforced_streams: usize,
        cmdq_log2: u32,
        cmdq_prod: u32,
        next_domain_id: u32,
        domains: BTreeMap<u32, SmmuDomain>,
        active_mapped_pages: usize,
        total_map_calls: usize,
        total_unmap_calls: usize,
    }

    static SMMU_STATE: IrqSpinLock<Option<SmmuState>> = IrqSpinLock::new(None);

    #[inline]
    unsafe fn mmio_read32(addr: usize) -> u32 {
        core::ptr::read_volatile(addr as *const u32)
    }

    #[inline]
    unsafe fn mmio_write32(addr: usize, val: u32) {
        core::ptr::write_volatile(addr as *mut u32, val);
    }

    #[inline]
    unsafe fn mmio_write64(addr: usize, val: u64) {
        core::ptr::write_volatile(addr as *mut u64, val);
    }

    unsafe fn wait_cr0_ack(base: usize, mask: u32, expected: u32) -> bool {
        for _ in 0..SMMU_POLL_LIMIT {
            if (mmio_read32(base + SMMU_CR0ACK) & mask) == expected {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    /// Programs a 64-byte linear STE back to safe hardware Bypass (`V = 1, Config = 0b100`).
    #[inline]
    unsafe fn write_bypass_ste(strtab_va: usize, stream_id: u32) {
        let ste_ptr = (strtab_va + (stream_id as usize) * 64) as *mut u64;
        core::ptr::write_volatile(ste_ptr, STE_BYPASS_W0);
        asm!("dsb ishst", options(nostack));
        for w in 1..8usize {
            core::ptr::write_volatile(ste_ptr.add(w), 0u64);
        }
    }

    fn issue_cmd_and_sync(st: &mut SmmuState, cmd: [u64; 2]) -> bool {
        let q_entries = 1u32 << st.cmdq_log2;
        let idx_mask = q_entries - 1;
        let wrap_mask = (1u32 << (st.cmdq_log2 + 1)) - 1;
        let cmdq_va = phys_to_virt(st.cmdq_pa.as_u64());

        // SAFETY: `st.mmio_base` maps Device-nGnRnE controller MMIO and `st.cmdq_pa` is an owned 4KB frame.
        unsafe {
            let gerr = mmio_read32(st.mmio_base + SMMU_GERROR);
            let gerrn = mmio_read32(st.mmio_base + SMMU_GERRORN);
            if ((gerr ^ gerrn) & GERROR_CMDQ_ERR) != 0 {
                let cons = mmio_read32(st.mmio_base + SMMU_CMDQ_CONS);
                st.cmdq_prod = cons & wrap_mask;
                mmio_write32(st.mmio_base + SMMU_CMDQ_PROD, st.cmdq_prod);
                asm!("dsb sy", options(nostack));
                mmio_write32(st.mmio_base + SMMU_GERRORN, gerr);
            }

            let cons = mmio_read32(st.mmio_base + SMMU_CMDQ_CONS) & wrap_mask;
            let used = st.cmdq_prod.wrapping_sub(cons) & wrap_mask;
            if q_entries.saturating_sub(used) < 2 {
                return false;
            }

            let i0 = (st.cmdq_prod & idx_mask) as usize;
            let p0 = cmdq_va + i0 * 16;
            core::ptr::write_volatile(p0 as *mut u64, cmd[0]);
            core::ptr::write_volatile((p0 + 8) as *mut u64, cmd[1]);
            st.cmdq_prod = (st.cmdq_prod + 1) & wrap_mask;

            let i1 = (st.cmdq_prod & idx_mask) as usize;
            let p1 = cmdq_va + i1 * 16;
            core::ptr::write_volatile(p1 as *mut u64, CMD_SYNC);
            core::ptr::write_volatile((p1 + 8) as *mut u64, 0u64);
            st.cmdq_prod = (st.cmdq_prod + 1) & wrap_mask;

            CurrentMmu::clean_dcache_range(st.cmdq_pa, PAGE_SIZE);
            asm!("dsb sy", options(nostack));
            mmio_write32(st.mmio_base + SMMU_CMDQ_PROD, st.cmdq_prod);

            for _ in 0..SMMU_POLL_LIMIT {
                let cons = mmio_read32(st.mmio_base + SMMU_CMDQ_CONS);
                if ((cons >> 24) & 0x7F) != 0 {
                    st.cmdq_prod = cons & wrap_mask;
                    return false;
                }
                if (cons & wrap_mask) == st.cmdq_prod {
                    return true;
                }
                core::hint::spin_loop();
            }
        }
        false
    }

    fn reset_ste_to_bypass(st: &mut SmmuState, stream_id: u32) {
        if (stream_id as usize) >= st.num_stes {
            return;
        }
        let strtab_va = phys_to_virt(st.strtab_pa.as_u64());
        // SAFETY: `stream_id < st.num_stes <= 64` within owned 4KB linear Stream Table.
        unsafe {
            write_bypass_ste(strtab_va, stream_id);
        }
        CurrentMmu::clean_dcache_range(st.strtab_pa, PAGE_SIZE);
        let _ = issue_cmd_and_sync(st, [CMD_CFGI_STE | ((stream_id as u64) << 32), 1u64]);
    }

    fn alloc_cd_for_domain(domain_id: u32, root_pt: PhysAddr) -> Option<PhysAddr> {
        let cd_pa = FRAME_ALLOCATOR.lock().alloc_zeroed_frame()?;
        let cd_va = phys_to_virt(cd_pa.as_u64());
        // ARMv8 SMMUv3 Stage-1 Context Descriptor (4KB TG0, 48-bit VA/PA, ISH WB, EPD1=1, AA64=1, Valid).
        let t0sz: u64 = 16;
        let tg0: u64 = 0 << 6;
        let ir0: u64 = 1 << 8;
        let or0: u64 = 1 << 10;
        let sh0: u64 = 3 << 12;
        let epd1: u64 = 1 << 30;
        let valid: u64 = 1 << 31;
        let ips_48b: u64 = 5 << 32;
        let aa64: u64 = 1 << 41;
        let asid: u64 = ((domain_id as u64) & 0xFFFF) << 48;
        let w0 = t0sz | tg0 | ir0 | or0 | sh0 | epd1 | valid | ips_48b | aa64 | asid;
        let ttb0 = root_pt.as_u64() & 0x000F_FFFF_FFFF_FFF0;
        let mair0: u64 = 0x0044_FF00;
        // SAFETY: `cd_pa` is a freshly allocated zeroed 4KB frame accessed via HHDM.
        unsafe {
            core::ptr::write_volatile(cd_va as *mut u64, w0);
            core::ptr::write_volatile((cd_va + 8) as *mut u64, ttb0);
            core::ptr::write_volatile((cd_va + 24) as *mut u64, mair0);
        }
        CurrentMmu::clean_dcache_range(cd_pa, PAGE_SIZE);
        Some(cd_pa)
    }

    pub fn init_from_fdt() -> bool {
        let Some((paddr, size)) = crate::generic::fdt::smmuv3_paddr() else {
            return false;
        };
        let Some(end) = paddr.checked_add(size as u64) else {
            return false;
        };
        if size < 0x1000 || size > 0x100_0000 {
            return false;
        }
        let base = if end <= 0x4000_0000 {
            phys_to_virt(paddr)
        } else {
            match crate::arch::arm64::mm::map_kernel_mmio_device(paddr, size) {
                Ok(va) => va,
                Err(_) => return false,
            }
        };

        // SAFETY: Validated `arm,smmu-v3` MMIO span mapped as Device-nGnRnE (HHDM below 1 GiB or KMMIO above).
        unsafe {
            let idr0 = mmio_read32(base + SMMU_IDR0);
            let idr1 = mmio_read32(base + SMMU_IDR1);
            let _idr5 = mmio_read32(base + SMMU_IDR5);

            // Skip if hardware mandates fixed preset tables/queues that cannot use dynamic RAM frames.
            if (idr1 & ((1 << 29) | (1 << 30))) != 0 {
                return false;
            }
            let sid_bits = (idr1 & 0x3F).min(6);
            let cmdq_log2 = ((idr1 >> 21) & 0x1F).min(8);
            let evtq_log2 = ((idr1 >> 16) & 0x1F).min(7);
            if sid_bits == 0 || cmdq_log2 < 1 || evtq_log2 < 1 {
                return false;
            }

            // Disable controller cleanly before touching queue/table bases.
            mmio_write32(base + SMMU_CR0, 0);
            if !wait_cr0_ack(base, 0xF, 0) {
                return false;
            }
            mmio_write32(base + SMMU_IRQ_CTRL, 0);
            for _ in 0..10_000usize {
                if mmio_read32(base + SMMU_IRQ_CTRLACK) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            let gerr = mmio_read32(base + SMMU_GERROR);
            let gerrn = mmio_read32(base + SMMU_GERRORN);
            if gerr != gerrn {
                mmio_write32(base + SMMU_GERRORN, gerr);
            }

            let mut fa = FRAME_ALLOCATOR.lock();
            let strtab_pa = fa.alloc_zeroed_frame();
            let cmdq_pa = fa.alloc_zeroed_frame();
            let evtq_pa = fa.alloc_zeroed_frame();
            let (Some(strtab_pa), Some(cmdq_pa), Some(evtq_pa)) = (strtab_pa, cmdq_pa, evtq_pa) else {
                if let Some(p) = strtab_pa { fa.release_frame(p); }
                if let Some(p) = cmdq_pa { fa.release_frame(p); }
                if let Some(p) = evtq_pa { fa.release_frame(p); }
                return false;
            };
            drop(fa);

            // Initialize linear Stream Table (up to 64 STEs x 64 B) with bypass (`Config = 0b100`, `V = 1`).
            let num_stes = 1usize << sid_bits;
            let strtab_va = phys_to_virt(strtab_pa.as_u64());
            for i in 0..num_stes {
                write_bypass_ste(strtab_va, i as u32);
            }
            CurrentMmu::clean_dcache_range(strtab_pa, PAGE_SIZE);
            CurrentMmu::clean_dcache_range(cmdq_pa, PAGE_SIZE);
            CurrentMmu::clean_dcache_range(evtq_pa, PAGE_SIZE);

            // Inner-Shareable Write-Back cacheable attributes for tables and queues.
            mmio_write32(base + SMMU_CR1, 0x0D75);
            mmio_write32(base + SMMU_CR2, (1 << 2) | (1 << 1));

            mmio_write64(base + SMMU_STRTAB_BASE, (1u64 << 62) | strtab_pa.as_u64());
            mmio_write32(base + SMMU_STRTAB_BASE_CFG, sid_bits);

            mmio_write64(base + SMMU_CMDQ_BASE, (1u64 << 62) | cmdq_pa.as_u64() | (cmdq_log2 as u64));
            mmio_write32(base + SMMU_CMDQ_PROD, 0);
            mmio_write32(base + SMMU_CMDQ_CONS, 0);

            mmio_write64(base + SMMU_EVTQ_BASE, (1u64 << 62) | evtq_pa.as_u64() | (evtq_log2 as u64));
            mmio_write32(base + SMMU_EVTQ_PROD, 0);
            mmio_write32(base + SMMU_EVTQ_CONS, 0);
            asm!("dsb sy", options(nostack));

            let enable_bits = CR0_CMDQEN | CR0_EVTQEN | CR0_SMMUEN;
            mmio_write32(base + SMMU_CR0, enable_bits);
            if !wait_cr0_ack(base, enable_bits, enable_bits) {
                mmio_write32(base + SMMU_CR0, 0);
                let _ = wait_cr0_ack(base, 0xF, 0);
                let mut fa = FRAME_ALLOCATOR.lock();
                fa.release_frame(strtab_pa);
                fa.release_frame(cmdq_pa);
                fa.release_frame(evtq_pa);
                return false;
            }

            let mut state = SmmuState {
                mmio_base: base,
                strtab_pa,
                cmdq_pa,
                _evtq_pa: evtq_pa,
                num_stes,
                enforced_streams: 0,
                cmdq_log2,
                cmdq_prod: 0,
                next_domain_id: 1,
                domains: BTreeMap::new(),
                active_mapped_pages: 0,
                total_map_calls: 0,
                total_unmap_calls: 0,
            };

            // Issue CMD_CFGI_ALL (SIDRANGE = 31) + CMD_SYNC and verify hardware consumes them.
            if !issue_cmd_and_sync(&mut state, [CMD_CFGI_ALL, 31u64]) {
                mmio_write32(base + SMMU_CR0, 0);
                let _ = wait_cr0_ack(base, 0xF, 0);
                let mut fa = FRAME_ALLOCATOR.lock();
                fa.release_frame(strtab_pa);
                fa.release_frame(cmdq_pa);
                fa.release_frame(evtq_pa);
                return false;
            }

            *SMMU_STATE.lock() = Some(state);
            ENFORCED_STREAMS.store(0, Ordering::Release);
            SMMU_ACTIVE.store(true, Ordering::Release);
            kprintln!("[arm64] SMMUv3 enabled (base={:#x}, idr0={:#x})", paddr, idr0);
            true
        }
    }

    pub fn create_domain(device_id: u32) -> Result<IommuDomainId, Errno> {
        let root_pt = CurrentMmu::create_user_pgtable().ok_or(Errno::ENoMem)?;
        let mut st_guard = SMMU_STATE.lock();
        let Some(st) = st_guard.as_mut() else {
            drop(st_guard);
            CurrentMmu::free_user_pgtable(root_pt);
            return Err(Errno::ENoEnt);
        };
        let mut candidate = st.next_domain_id.max(1);
        let mut chosen = None;
        for _ in 0..4096 {
            if !st.domains.contains_key(&candidate) {
                st.next_domain_id = candidate.checked_add(1).unwrap_or(1);
                chosen = Some(candidate);
                break;
            }
            candidate = candidate.checked_add(1).unwrap_or(1);
        }
        let Some(domain_id) = chosen else {
            drop(st_guard);
            CurrentMmu::free_user_pgtable(root_pt);
            return Err(Errno::ENoMem);
        };
        let Some(cd_pa) = alloc_cd_for_domain(domain_id, root_pt) else {
            drop(st_guard);
            CurrentMmu::free_user_pgtable(root_pt);
            return Err(Errno::ENoMem);
        };
        st.domains.insert(
            domain_id,
            SmmuDomain {
                _device_id: device_id,
                root_pt,
                cd_pa,
                page_refs: BTreeMap::new(),
                attached_stream_mask: 0,
            },
        );
        Ok(IommuDomainId(domain_id))
    }

    fn release_domain_frames(dom: SmmuDomain) {
        CurrentMmu::free_user_pgtable(dom.root_pt);
        FRAME_ALLOCATOR.lock().release_frame(dom.cd_pa);
    }

    pub fn destroy_domain(domain: IommuDomainId) {
        let removed = {
            let mut st_guard = SMMU_STATE.lock();
            let Some(st) = st_guard.as_mut() else {
                return;
            };
            let dom = st.domains.remove(&domain.0);
            if let Some(ref d) = dom {
                let mut mask = d.attached_stream_mask;
                while mask != 0 {
                    let stream_id = mask.trailing_zeros();
                    mask &= mask - 1;
                    reset_ste_to_bypass(st, stream_id);
                    st.enforced_streams = st.enforced_streams.saturating_sub(1);
                }
                ENFORCED_STREAMS.store(st.enforced_streams, Ordering::Release);
                let leaked = d.page_refs.len();
                st.active_mapped_pages = st.active_mapped_pages.saturating_sub(leaked);
                if leaked > 0 {
                    let _ = issue_cmd_and_sync(st, [CMD_TLBI_NH_ALL, 0u64]);
                }
            }
            dom
        };
        if let Some(dom) = removed {
            release_domain_frames(dom);
        }
    }

    pub fn attach_stream(domain: IommuDomainId, stream_id: u32) -> Result<(), Errno> {
        let mut st_guard = SMMU_STATE.lock();
        let Some(st) = st_guard.as_mut() else {
            return Err(Errno::ENoEnt);
        };
        if (stream_id as usize) >= st.num_stes || (stream_id as usize) >= 64 {
            return Err(Errno::EInval);
        }
        let bit = 1u64 << stream_id;
        for (&id, d) in st.domains.iter() {
            if (d.attached_stream_mask & bit) != 0 {
                return if id == domain.0 { Ok(()) } else { Err(Errno::EBusy) };
            }
        }
        let cd_pa = st.domains.get(&domain.0).ok_or(Errno::ENoEnt)?.cd_pa;
        let strtab_va = phys_to_virt(st.strtab_pa.as_u64());
        let ste_va = strtab_va + (stream_id as usize) * 64;

        // SAFETY: `stream_id < st.num_stes <= 64`, `strtab_va` maps the owned 4KB linear Stream Table,
        // and `Word 0` currently holds `Bypass` so writing `Word 1..7` + `dsb ishst` before flipping
        // `Config = 0b101` (`Stage-1 translate`) prevents partial STE observation.
        unsafe {
            core::ptr::write_volatile((ste_va + 8) as *mut u64, STE_STAGE1_W1);
            for w in 2..8usize {
                core::ptr::write_volatile((ste_va + w * 8) as *mut u64, 0u64);
            }
            asm!("dsb ishst", options(nostack));
            let w0 = 1u64 | (0b101u64 << 1) | (cd_pa.as_u64() & 0x000F_FFFF_FFFF_FFC0);
            core::ptr::write_volatile(ste_va as *mut u64, w0);
        }
        CurrentMmu::clean_dcache_range(st.strtab_pa, PAGE_SIZE);

        if !issue_cmd_and_sync(st, [CMD_CFGI_STE | ((stream_id as u64) << 32), 1u64]) {
            // SAFETY: Hardware rejected/timed out STE cache invalidation; roll back STE to Bypass.
            unsafe {
                write_bypass_ste(strtab_va, stream_id);
            }
            CurrentMmu::clean_dcache_range(st.strtab_pa, PAGE_SIZE);
            return Err(Errno::EIo);
        }

        if let Some(dom) = st.domains.get_mut(&domain.0) {
            dom.attached_stream_mask |= bit;
            st.enforced_streams = st.enforced_streams.saturating_add(1);
            ENFORCED_STREAMS.store(st.enforced_streams, Ordering::Release);
        }
        Ok(())
    }

    pub fn detach_stream(stream_id: u32) {
        let mut st_guard = SMMU_STATE.lock();
        let Some(st) = st_guard.as_mut() else {
            return;
        };
        if (stream_id as usize) >= st.num_stes || (stream_id as usize) >= 64 {
            return;
        }
        let bit = 1u64 << stream_id;
        reset_ste_to_bypass(st, stream_id);
        for dom in st.domains.values_mut() {
            if (dom.attached_stream_mask & bit) != 0 {
                dom.attached_stream_mask &= !bit;
                st.enforced_streams = st.enforced_streams.saturating_sub(1);
                ENFORCED_STREAMS.store(st.enforced_streams, Ordering::Release);
                break;
            }
        }
    }

    pub fn map_pages(
        domain: IommuDomainId,
        phys: PhysAddr,
        pages: usize,
        writable: bool,
    ) -> Result<Iova, Errno> {
        if pages == 0 || !phys.is_aligned(PAGE_SIZE as u64) {
            return Err(Errno::EInval);
        }
        let span = pages.checked_mul(PAGE_SIZE).ok_or(Errno::EInval)?;
        let _ = phys.as_u64().checked_add(span as u64).ok_or(Errno::EInval)?;
        let iova = usize::try_from(phys.as_u64()).map_err(|_| Errno::EInval)?;
        let flags = if writable {
            AreaFlags::READ | AreaFlags::WRITE
        } else {
            AreaFlags::READ
        };

        let mut st_guard = SMMU_STATE.lock();
        let st = st_guard.as_mut().ok_or(Errno::ENoEnt)?;
        if domain.0 == 0 && !st.domains.contains_key(&0) {
            drop(st_guard);
            let root_pt = CurrentMmu::create_user_pgtable().ok_or(Errno::ENoMem)?;
            let Some(cd_pa) = alloc_cd_for_domain(0, root_pt) else {
                CurrentMmu::free_user_pgtable(root_pt);
                return Err(Errno::ENoMem);
            };
            st_guard = SMMU_STATE.lock();
            if let Some(st_ref) = st_guard.as_mut() {
                if !st_ref.domains.contains_key(&0) {
                    st_ref.domains.insert(
                        0,
                        SmmuDomain {
                            _device_id: 0,
                            root_pt,
                            cd_pa,
                            page_refs: BTreeMap::new(),
                            attached_stream_mask: 0,
                        },
                    );
                } else {
                    CurrentMmu::free_user_pgtable(root_pt);
                    FRAME_ALLOCATOR.lock().release_frame(cd_pa);
                }
            } else {
                CurrentMmu::free_user_pgtable(root_pt);
                FRAME_ALLOCATOR.lock().release_frame(cd_pa);
                return Err(Errno::ENoEnt);
            }
        }

        let st = st_guard.as_mut().ok_or(Errno::ENoEnt)?;
        let mut added_unique = 0usize;
        let map_res: Result<(), Errno> = {
            let dom = st.domains.get_mut(&domain.0).ok_or(Errno::ENoEnt)?;
            let mut err_res: Result<(), Errno> = Ok(());
            for p in 0..pages {
                let off = p * PAGE_SIZE;
                let page_va = iova + off;
                let page_pa = phys.offset(off as u64);
                if let Some(cnt) = dom.page_refs.get_mut(&page_va) {
                    *cnt = cnt.saturating_add(1);
                } else {
                    match CurrentMmu::map_user_page(
                        dom.root_pt,
                        VirtAddr::new(page_va),
                        page_pa,
                        flags,
                    ) {
                        Ok(()) => {
                            dom.page_refs.insert(page_va, 1);
                            added_unique += 1;
                        }
                        Err(err) => {
                            for q in 0..p {
                                let q_va = iova + q * PAGE_SIZE;
                                if let Some(q_cnt) = dom.page_refs.get_mut(&q_va) {
                                    if *q_cnt > 1 {
                                        *q_cnt -= 1;
                                    } else {
                                        dom.page_refs.remove(&q_va);
                                        let _ = CurrentMmu::unmap_user_page(
                                            dom.root_pt,
                                            VirtAddr::new(q_va),
                                        );
                                    }
                                }
                            }
                            err_res = Err(err);
                            break;
                        }
                    }
                }
            }
            err_res
        };

        if let Err(err) = map_res {
            let retired = if domain.0 == 0
                && st
                    .domains
                    .get(&0)
                    .map_or(false, |d| d.page_refs.is_empty() && d.attached_stream_mask == 0)
            {
                st.domains.remove(&0)
            } else {
                None
            };
            drop(st_guard);
            if let Some(d) = retired {
                release_domain_frames(d);
            }
            return Err(err);
        }

        st.active_mapped_pages = st.active_mapped_pages.saturating_add(added_unique);
        st.total_map_calls = st.total_map_calls.saturating_add(1);
        Ok(Iova(iova))
    }

    pub fn unmap_pages(domain: IommuDomainId, iova: Iova, pages: usize) {
        if pages == 0 {
            return;
        }
        let retired_default = {
            let mut st_guard = SMMU_STATE.lock();
            let Some(st) = st_guard.as_mut() else {
                return;
            };
            let mut need_tlbi = false;
            let mut any_unpinned = false;
            let dom_empty;
            let mut removed_unique = 0usize;
            if let Some(dom) = st.domains.get_mut(&domain.0) {
                for p in 0..pages {
                    let Some(page_va) = iova.0.checked_add(p * PAGE_SIZE) else {
                        break;
                    };
                    if let Some(cnt) = dom.page_refs.get_mut(&page_va) {
                        any_unpinned = true;
                        if *cnt > 1 {
                            *cnt -= 1;
                        } else {
                            dom.page_refs.remove(&page_va);
                            let _ = CurrentMmu::unmap_user_page(
                                dom.root_pt,
                                VirtAddr::new(page_va),
                            );
                            removed_unique += 1;
                            need_tlbi = true;
                        }
                    }
                }
                dom_empty = dom.page_refs.is_empty() && dom.attached_stream_mask == 0;
            } else {
                return;
            }
            st.active_mapped_pages = st.active_mapped_pages.saturating_sub(removed_unique);
            if any_unpinned {
                st.total_unmap_calls = st.total_unmap_calls.saturating_add(1);
            }
            if need_tlbi {
                let _ = issue_cmd_and_sync(st, [CMD_TLBI_NH_ALL, 0u64]);
            }
            if domain.0 == 0 && dom_empty {
                st.domains.remove(&0)
            } else {
                None
            }
        };
        if let Some(dom) = retired_default {
            release_domain_frames(dom);
        }
    }

    pub fn domain_iova_mapped(domain: IommuDomainId, iova: Iova) -> bool {
        let st_guard = SMMU_STATE.lock();
        let Some(st) = st_guard.as_ref() else {
            return false;
        };
        let Some(dom) = st.domains.get(&domain.0) else {
            return false;
        };
        dom.page_refs.get(&iova.0).copied().unwrap_or(0) > 0
            && CurrentMmu::translate_user_page(dom.root_pt, VirtAddr::new(iova.0)).is_some()
    }

    pub fn stats() -> (usize, usize, usize, usize) {
        let st_guard = SMMU_STATE.lock();
        let Some(st) = st_guard.as_ref() else {
            return (0, 0, 0, 0);
        };
        let explicit_domains = st.domains.keys().filter(|&&id| id != 0).count();
        (
            explicit_domains,
            st.active_mapped_pages,
            st.total_map_calls,
            st.total_unmap_calls,
        )
    }
}

/// Initializes the ARM SMMUv3 hardware IOMMU when present in FDT; returns `false` on absence or timeout.
pub fn init_from_fdt() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        hw::init_from_fdt()
    }
    #[cfg(not(target_arch = "aarch64"))]
    false
}

/// Attaches a PCIe/platform `stream_id` to `domain` using a live Stage-1 STE (`Config = 0b101`).
pub fn attach_stream(domain: IommuDomainId, stream_id: u32) -> Result<(), Errno> {
    #[cfg(target_arch = "aarch64")]
    {
        hw::attach_stream(domain, stream_id)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (domain, stream_id);
        Err(Errno::ENotSup)
    }
}

/// Detaches `stream_id`, restoring its STE to Bypass and invalidating the STE cache.
pub fn detach_stream(stream_id: u32) {
    #[cfg(target_arch = "aarch64")]
    hw::detach_stream(stream_id);
    #[cfg(not(target_arch = "aarch64"))]
    let _ = stream_id;
}

/// Diagnostic helper checking whether `iova` is currently mapped in `domain`'s Stage-1 table.
pub fn domain_iova_mapped(domain: IommuDomainId, iova: Iova) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        hw::domain_iova_mapped(domain, iova)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = (domain, iova);
        false
    }
}

/// Diagnostic snapshot matching `iommu_stats()` when ARM SMMUv3 is active.
pub fn smmu_stats() -> (usize, usize, usize, usize) {
    #[cfg(target_arch = "aarch64")]
    {
        hw::stats()
    }
    #[cfg(not(target_arch = "aarch64"))]
    (0, 0, 0, 0)
}

/// ARM SMMUv3 hardware IOMMU backend implementing `IommuHal`.
pub struct Arm64SmmuV3;

impl IommuHal for Arm64SmmuV3 {
    #[inline]
    fn is_hardware_enforced() -> bool {
        is_active() && ENFORCED_STREAMS.load(Ordering::Acquire) > 0
    }

    fn create_domain(device_id: u32) -> Result<IommuDomainId, Errno> {
        #[cfg(target_arch = "aarch64")]
        {
            hw::create_domain(device_id)
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let _ = device_id;
            Err(Errno::ENotSup)
        }
    }

    fn destroy_domain(domain: IommuDomainId) {
        #[cfg(target_arch = "aarch64")]
        hw::destroy_domain(domain);
        #[cfg(not(target_arch = "aarch64"))]
        let _ = domain;
    }

    fn map_pages(
        domain: IommuDomainId,
        phys: PhysAddr,
        pages: usize,
        writable: bool,
    ) -> Result<Iova, Errno> {
        #[cfg(target_arch = "aarch64")]
        {
            hw::map_pages(domain, phys, pages, writable)
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let _ = (domain, phys, pages, writable);
            Err(Errno::ENotSup)
        }
    }

    fn unmap_pages(domain: IommuDomainId, iova: Iova, pages: usize) {
        #[cfg(target_arch = "aarch64")]
        hw::unmap_pages(domain, iova, pages);
        #[cfg(not(target_arch = "aarch64"))]
        let _ = (domain, iova, pages);
    }

    fn attach_stream(domain: IommuDomainId, stream_id: u32) -> Result<(), Errno> {
        attach_stream(domain, stream_id)
    }

    fn detach_stream(stream_id: u32) {
        detach_stream(stream_id);
    }
}

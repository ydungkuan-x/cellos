//! RISC-V 64-bit Sv39 3-Level Paging (Size4K / Size2M / Size1G, S/U Isolated).

#[cfg(target_arch = "riscv64")]
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};
use quark_abi::mm::AreaFlags;
use quark_abi::{Asid, Errno, MemMap, PhysAddr, VirtAddr};
use crate::generic::mm::FRAME_ALLOCATOR;
use crate::hal::{phys_to_virt, virt_to_phys, MmuHal, PageSize};
use crate::kprintln;

#[repr(align(4096))]
pub struct PageTable([u64; 512]);

#[no_mangle]
static mut RISCV64_L2: PageTable = PageTable([0; 512]);
#[no_mangle]
pub static mut RISCV64_AP_L2: PageTable = PageTable([0; 512]);
#[cfg(target_arch = "riscv64")]
const EMPTY_SV39_PT: PageTable = PageTable([0; 512]);
#[cfg(target_arch = "riscv64")]
static mut RISCV64_RAM0_L1: PageTable = PageTable([0; 512]);
#[cfg(target_arch = "riscv64")]
static mut RISCV64_KERN_L0: [PageTable; 8] = [EMPTY_SV39_PT; 8];
#[cfg(target_arch = "riscv64")]
static mut RISCV64_KSTACK_L1: PageTable = PageTable([0; 512]);

#[inline]
unsafe fn read_pte(slot: *const u64) -> u64 {
    // SAFETY: Caller supplies valid 8-byte aligned Sv39 PTE pointer within a mapped page table.
    unsafe { (*(slot as *const AtomicU64)).load(Ordering::Acquire) }
}

#[inline]
unsafe fn write_pte(slot: *mut u64, val: u64) {
    // SAFETY: Caller supplies valid 8-byte aligned Sv39 PTE pointer within a mapped page table.
    unsafe { (*(slot as *const AtomicU64)).store(val, Ordering::Release) }
}

#[cfg(target_arch = "riscv64")]
#[inline]
unsafe fn is_sv39_table_empty(table_pa: u64) -> bool {
    let base = phys_to_virt(table_pa) as *const u64;
    for i in 0..512 {
        if unsafe { read_pte(base.add(i)) } != 0 {
            return false;
        }
    }
    true
}

pub static HW_MAX_ASID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Probes actual hardware `ASIDLEN` supported by Sv39 `satp` at boot.
pub fn probe_max_asid() -> u32 {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: Writes all-1s ASID field to `satp` temporarily while `PTE_G` keeps kernel map valid.
    let max_asid = unsafe {
        let orig_satp: u64;
        asm!("csrr {0}, satp", out(reg) orig_satp, options(nostack));
        let test_satp = (orig_satp & !(0xFFFFu64 << 44)) | (0xFFFFu64 << 44);
        asm!(
            "csrw satp, {0}",
            "sfence.vma zero, zero",
            in(reg) test_satp,
            options(nostack)
        );
        let readback: u64;
        asm!("csrr {0}, satp", out(reg) readback, options(nostack));
        asm!(
            "csrw satp, {0}",
            "sfence.vma zero, zero",
            in(reg) orig_satp,
            options(nostack)
        );
        ((readback >> 44) & 0xFFFF) as u32
    };
    #[cfg(not(target_arch = "riscv64"))]
    let max_asid = 0u32;
    HW_MAX_ASID.store(max_asid, core::sync::atomic::Ordering::Release);
    max_asid
}

/// Masks a software `Asid` against probed hardware ASID width (`None` when `HW_MAX_ASID == 0`).
#[inline]
fn effective_asid(asid: Asid) -> Option<usize> {
    let hw_max = HW_MAX_ASID.load(core::sync::atomic::Ordering::Acquire) as usize;
    if hw_max == 0 {
        None
    } else {
        Some((asid.0 as usize) & hw_max)
    }
}

impl Riscv64Mmu {
    pub fn prepare_ap_pgtable() {
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Populating dedicated AP bootstrap L2 table before releasing secondary harts.
        unsafe {
            let boot_l2 = &*(&raw const RISCV64_L2.0);
            let ap_l2 = &mut *(&raw mut RISCV64_AP_L2.0);
            for i in 256..512 {
                ap_l2[i] = boot_l2[i];
            }
            ap_l2[2] = (0x80000 << 10) | 0xCF; // Temporary 1GB identity map for AP .text.boot entry
            asm!("fence rw, rw", options(nostack));
        }
    }
}

pub const PTE_V: u64 = 1 << 0;
pub const PTE_R: u64 = 1 << 1;
pub const PTE_W: u64 = 1 << 2;
pub const PTE_X: u64 = 1 << 3;
pub const PTE_U: u64 = 1 << 4;
pub const PTE_G: u64 = 1 << 5;
pub const PTE_A: u64 = 1 << 6;
pub const PTE_D: u64 = 1 << 7;
/// Svpbmt Non-Cacheable, idempotent memory attribute (`PBMT = 0b01`).
pub const PTE_PBMT_NC: u64 = 1 << 61;
/// Svpbmt Strongly-Ordered I/O memory attribute (`PBMT = 0b10`).
pub const PTE_PBMT_IO: u64 = 2 << 61;

#[inline]
fn pa_to_pte(pa: u64, flags: u64) -> u64 {
    ((pa >> 12) << 10) | flags
}

#[inline]
fn pte_to_pa(pte: u64) -> u64 {
    ((pte >> 10) & 0x0FFF_FFFF_FFFF) << 12
}

#[inline]
fn is_leaf(pte: u64) -> bool {
    (pte & (PTE_R | PTE_W | PTE_X)) != 0
}

#[inline]
pub fn encode_sv39_flags(flags: AreaFlags) -> u64 {
    let mut pte_flags = PTE_V | PTE_A | PTE_D;
    if flags.contains(AreaFlags::READ) { pte_flags |= PTE_R; }
    if flags.contains(AreaFlags::WRITE) { pte_flags |= PTE_R | PTE_W; }
    if flags.contains(AreaFlags::EXEC) { pte_flags |= PTE_X; }
    if flags.contains(AreaFlags::USER) { pte_flags |= PTE_U; } else { pte_flags |= PTE_G; }
    if crate::generic::fdt::riscv_has_svpbmt() {
        if flags.contains(AreaFlags::DEVICE) {
            pte_flags |= PTE_PBMT_IO;
        } else if flags.contains(AreaFlags::WRITE_COMBINE) {
            pte_flags |= PTE_PBMT_NC;
        }
    }
    pte_flags
}

/// Invokes OpenSBI RFENCE `remote_fence_i` (`EID=0x52464E43`, `FID=0`) for SMP instruction cache coherency.
#[inline]
pub fn sbi_remote_fence_i(hart_mask: u64) {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: Standard OpenSBI v0.2+ RFENCE remote_fence_i ecall.
    unsafe {
        asm!(
            "ecall",
            in("a7") 0x52464E43usize,
            in("a6") 0usize,
            inout("a0") (hart_mask as usize) => _,
            inout("a1") 0usize => _,
            options(nostack)
        );
    }
    #[cfg(not(target_arch = "riscv64"))]
    let _ = hart_mask;
}

/// Invokes OpenSBI RFENCE `remote_sfence_vma` (`EID=0x52464E43`, `FID=1`) across `hart_mask`.
#[inline]
pub fn sbi_remote_sfence_vma(hart_mask: u64, start: usize, size: usize) {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: Standard OpenSBI v0.2+ RFENCE remote_sfence_vma ecall.
    unsafe {
        asm!(
            "ecall",
            in("a7") 0x52464E43usize,
            in("a6") 1usize,
            inout("a0") (hart_mask as usize) => _,
            inout("a1") 0usize => _,
            in("a2") start,
            in("a3") size,
            options(nostack)
        );
    }
    #[cfg(not(target_arch = "riscv64"))]
    let _ = (hart_mask, start, size);
}

/// Invokes OpenSBI RFENCE `remote_sfence_vma_asid` (`EID=0x52464E43`, `FID=2`) across `hart_mask`.
#[inline]
pub fn sbi_remote_sfence_vma_asid(hart_mask: u64, start: usize, size: usize, asid: usize) {
    #[cfg(target_arch = "riscv64")]
    // SAFETY: Standard OpenSBI v0.2+ RFENCE remote_sfence_vma_asid ecall.
    unsafe {
        asm!(
            "ecall",
            in("a7") 0x52464E43usize,
            in("a6") 2usize,
            inout("a0") (hart_mask as usize) => _,
            inout("a1") 0usize => _,
            in("a2") start,
            in("a3") size,
            in("a4") asid,
            options(nostack)
        );
    }
    #[cfg(not(target_arch = "riscv64"))]
    let _ = (hart_mask, start, size, asid);
}

pub struct Riscv64Mmu;

impl MmuHal for Riscv64Mmu {
    fn init_paging(memmap: &MemMap) {
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Boot already enabled Sv39 Higher-Half on `RISCV64_L2`; map any extra 1GB RAM gigapages
        // non-exec, enforce Kernel W^X on L2[258] (RX .text/.rodata, RW+NX .data/.bss/RAM), and probe ASIDLEN.
        unsafe {
            extern "C" {
                static __kernel_start: u8;
                static __kernel_rx_end: u8;
                static __boot_stack_guard: u8;
                static __kernel_end: u8;
            }
            let l2 = &mut *(&raw mut RISCV64_L2.0);
            let rx_start = virt_to_phys((&raw const __kernel_start) as usize);
            let rx_end = virt_to_phys((&raw const __kernel_rx_end) as usize);
            let guard_pa = virt_to_phys((&raw const __boot_stack_guard) as usize);
            let k_end = virt_to_phys((&raw const __kernel_end) as usize);

            if k_end <= 0x8120_0000 {
                let ram_l1 = &mut *(&raw mut RISCV64_RAM0_L1.0);
                for (i, slot) in ram_l1.iter_mut().enumerate() {
                    let pa = 0x8000_0000u64 + (i as u64) * 0x20_0000;
                    *slot = pa_to_pte(pa, PTE_V | PTE_R | PTE_W | PTE_G | PTE_A | PTE_D);
                }
                let kern_l0_arr = &mut *(&raw mut RISCV64_KERN_L0);
                for (tbl_idx, kern_l0) in kern_l0_arr.iter_mut().enumerate() {
                    let base_pa = 0x8020_0000u64 + (tbl_idx as u64) * 0x20_0000;
                    for (i, slot) in kern_l0.0.iter_mut().enumerate() {
                        let pa = base_pa + (i as u64) * 4096;
                        if pa == guard_pa {
                            *slot = 0;
                            continue;
                        }
                        let flags = if pa >= rx_start && pa < rx_end {
                            PTE_V | PTE_R | PTE_X | PTE_G | PTE_A | PTE_D
                        } else {
                            PTE_V | PTE_R | PTE_W | PTE_G | PTE_A | PTE_D
                        };
                        *slot = pa_to_pte(pa, flags);
                    }
                    ram_l1[1 + tbl_idx] =
                        pa_to_pte(virt_to_phys((&raw const kern_l0.0) as usize), PTE_V);
                }
                l2[258] = pa_to_pte(virt_to_phys((&raw const RISCV64_RAM0_L1.0) as usize), PTE_V);
            } else {
                crate::kprintln!(
                    "[riscv64] WARN: kernel end {:#x} exceeds 16 MiB W^X L0 limit (0x8120_0000); skipping fine-grained W^X",
                    k_end
                );
            }

            let kstack_vpn2 = (crate::hal::KSTACK_REGION_BASE >> 30) & 0x1FF;
            l2[kstack_vpn2] = pa_to_pte(virt_to_phys((&raw const RISCV64_KSTACK_L1.0) as usize), PTE_V);

            for i in 0..memmap.cnt.min(quark_abi::boot::MEMMAP_MAX_RECORDS) {
                let z = &memmap.zones[i];
                let mut pa = z.start.as_u64() & !0x3FFF_FFFF;
                let end = z.start.as_u64().saturating_add(z.size);
                while pa < end && (pa >> 30) < 256 {
                    let idx = 256 + ((pa >> 30) as usize);
                    if l2[idx] == 0 {
                        l2[idx] = pa_to_pte(pa, PTE_V | PTE_R | PTE_W | PTE_G | PTE_A | PTE_D);
                    }
                    pa = pa.saturating_add(0x4000_0000);
                }
            }
            asm!("sfence.vma zero, zero", options(nostack));
        }
        let max_asid = probe_max_asid();
        let _ = memmap;
        kprintln!(
            "[riscv64] Higher-Half Sv39 MMU active (Kernel=0xFFFFFFC0+, User=0..256GB, HW_MAX_ASID={}).",
            max_asid
        );
    }

    fn kernel_pgtable() -> PhysAddr {
        // SAFETY: Physical address of static Sv39 L2 root table.
        PhysAddr::new(virt_to_phys(unsafe { (&raw const RISCV64_L2.0) as usize }))
    }

    fn create_user_pgtable() -> Option<PhysAddr> {
        let l2_pa = FRAME_ALLOCATOR.lock().alloc_zeroed_frame()?;

        // SAFETY: Leave `L2[0..256]` zeroed (pure user space) and share ONLY `L2[256..512]` supervisor mappings.
        unsafe {
            let l2 = &mut *(phys_to_virt(l2_pa.as_u64()) as *mut [u64; 512]);
            let k_l2 = &*(phys_to_virt(Self::kernel_pgtable().as_u64()) as *const [u64; 512]);
            l2[256..512].copy_from_slice(&k_l2[256..512]);
        }
        Some(l2_pa)
    }

    fn free_user_pgtable(root_pt: PhysAddr) {
        if root_pt == Self::kernel_pgtable() || root_pt.as_u64() == 0 {
            return;
        }
        // SAFETY: Walking user half `L2[0..256]` ONLY so supervisor Higher-Half entries `256..512` remain intact.
        unsafe {
            let l2 = &*(phys_to_virt(root_pt.as_u64()) as *const [u64; 512]);
            let mut fa = FRAME_ALLOCATOR.lock();
            for &e2 in l2[..256].iter() {
                if (e2 & PTE_V) != 0 && !is_leaf(e2) {
                    let l1_pa = pte_to_pa(e2);
                    let l1 = &*(phys_to_virt(l1_pa) as *const [u64; 512]);
                    for &e1 in l1.iter() {
                        if (e1 & PTE_V) != 0 && !is_leaf(e1) {
                            fa.release_frame(PhysAddr::new(pte_to_pa(e1)));
                        }
                    }
                    fa.release_frame(PhysAddr::new(l1_pa));
                }
            }
            fa.release_frame(root_pt);
        }
    }

    fn map_user_page(root_pt: PhysAddr, vaddr: VirtAddr, paddr: PhysAddr, flags: AreaFlags) -> Result<(), Errno> {
        Self::map_user_page_sized(root_pt, vaddr, paddr, PageSize::Size4K, flags)
    }

    fn map_user_page_sized(
        root_pt: PhysAddr,
        vaddr: VirtAddr,
        paddr: PhysAddr,
        size: PageSize,
        flags: AreaFlags,
    ) -> Result<(), Errno> {
        let mask = size.align_mask();
        if (vaddr.as_usize() & mask) != 0 || ((paddr.as_u64() as usize) & mask) != 0 {
            return Err(Errno::EInval);
        }

        let va = vaddr.as_usize();
        let vpn2 = (va >> 30) & 0x1FF;
        let vpn1 = (va >> 21) & 0x1FF;
        let vpn0 = (va >> 12) & 0x1FF;
        if root_pt != Self::kernel_pgtable() && vpn2 >= 256 {
            return Err(Errno::EInval);
        }

        unsafe fn ensure_sv39_table(entry: *mut u64) -> Result<u64, Errno> {
            let cur = read_pte(entry);
            if (cur & PTE_V) != 0 {
                if is_leaf(cur) {
                    return Err(Errno::EExist);
                }
                Ok(pte_to_pa(cur))
            } else {
                let pa = FRAME_ALLOCATOR.lock().alloc_zeroed_frame().ok_or(Errno::ENoMem)?.as_u64();
                #[cfg(target_arch = "riscv64")]
                asm!("fence rw, rw", options(nostack));
                write_pte(entry, pa_to_pte(pa, PTE_V));
                Ok(pa)
            }
        }

        let pte_flags = encode_sv39_flags(flags);
        // SAFETY: Walking Sv39 page table for Size1G (L2), Size2M (L1), or Size4K (L0) via higher-half direct map.
        unsafe {
            let l2 = phys_to_virt(root_pt.as_u64()) as *mut u64;
            match size {
                PageSize::Size1G => {
                    write_pte(l2.add(vpn2), pa_to_pte(paddr.as_u64() & !0x3FFF_FFFF, pte_flags));
                }
                PageSize::Size2M => {
                    let l1 = phys_to_virt(ensure_sv39_table(l2.add(vpn2))?) as *mut u64;
                    write_pte(l1.add(vpn1), pa_to_pte(paddr.as_u64() & !0x1F_FFFF, pte_flags));
                }
                PageSize::Size4K => {
                    let l1 = phys_to_virt(ensure_sv39_table(l2.add(vpn2))?) as *mut u64;
                    let l0 = phys_to_virt(ensure_sv39_table(l1.add(vpn1))?) as *mut u64;
                    write_pte(l0.add(vpn0), pa_to_pte(paddr.as_u64() & !0xFFF, pte_flags));
                }
            }
            #[cfg(target_arch = "riscv64")]
            asm!("fence rw, rw", options(nostack));
        }
        Ok(())
    }

    fn unmap_user_page(root_pt: PhysAddr, vaddr: VirtAddr) -> Result<(), Errno> {
        let va = vaddr.as_usize();
        // SAFETY: Walking Sv39 page table to clear 1GB, 2MB, or 4KB leaf PTE via higher-half direct map.
        unsafe {
            let l2 = phys_to_virt(root_pt.as_u64()) as *mut u64;
            let s2 = l2.add((va >> 30) & 0x1FF);
            let e2 = read_pte(s2);
            if (e2 & PTE_V) == 0 {
                return Ok(());
            }
            if is_leaf(e2) {
                write_pte(s2, 0);
                return Ok(());
            }
            let l1 = phys_to_virt(pte_to_pa(e2)) as *mut u64;
            let s1 = l1.add((va >> 21) & 0x1FF);
            let e1 = read_pte(s1);
            if (e1 & PTE_V) == 0 {
                return Ok(());
            }
            if is_leaf(e1) {
                write_pte(s1, 0);
                return Ok(());
            }
            let l0 = phys_to_virt(pte_to_pa(e1)) as *mut u64;
            write_pte(l0.add((va >> 12) & 0x1FF), 0);
        }
        Ok(())
    }

    fn prune_empty_tables(root_pt: PhysAddr, asid: Asid, vaddr: VirtAddr) {
        #[cfg(target_arch = "riscv64")]
        {
            if root_pt == Self::kernel_pgtable() || root_pt.as_u64() == 0 {
                return;
            }
            let va = vaddr.as_usize();
            let vpn2 = (va >> 30) & 0x1FF;
            if vpn2 >= 256 {
                return;
            }
            let vpn1 = (va >> 21) & 0x1FF;
            let mut free_list = [0u64; 2];
            let mut free_cnt = 0usize;

            // SAFETY: Inspects user half `L2[0..256]` -> L1 -> L0 and detaches empty tables before TLB flush.
            unsafe {
                let l2 = phys_to_virt(root_pt.as_u64()) as *mut u64;
                let e2 = read_pte(l2.add(vpn2));
                if (e2 & PTE_V) == 0 || is_leaf(e2) {
                    return;
                }
                let l1_pa = pte_to_pa(e2);
                let l1 = phys_to_virt(l1_pa) as *mut u64;
                let e1 = read_pte(l1.add(vpn1));
                if (e1 & PTE_V) != 0 && !is_leaf(e1) {
                    let l0_pa = pte_to_pa(e1);
                    if is_sv39_table_empty(l0_pa) {
                        write_pte(l1.add(vpn1), 0);
                        free_list[free_cnt] = l0_pa;
                        free_cnt += 1;
                    }
                }
                if free_cnt > 0 && is_sv39_table_empty(l1_pa) {
                    write_pte(l2.add(vpn2), 0);
                    free_list[free_cnt] = l1_pa;
                    free_cnt += 1;
                }
            }

            if free_cnt > 0 {
                Self::flush_tlb_asid(asid);
                let mut fa = FRAME_ALLOCATOR.lock();
                for &pa in &free_list[..free_cnt] {
                    fa.release_frame(PhysAddr::new(pa));
                }
            }
        }
        #[cfg(not(target_arch = "riscv64"))]
        let _ = (root_pt, asid, vaddr);
    }

    fn map_kernel_stack_page(vaddr: VirtAddr, paddr: PhysAddr) -> Result<(), Errno> {
        #[cfg(target_arch = "riscv64")]
        {
            let va = vaddr.as_usize();
            if va < crate::hal::KSTACK_REGION_BASE
                || (va & 0xFFF) != 0
                || ((paddr.as_u64() as usize) & 0xFFF) != 0
            {
                return Err(Errno::EInval);
            }
            let vpn2 = (va >> 30) & 0x1FF;
            if vpn2 != ((crate::hal::KSTACK_REGION_BASE >> 30) & 0x1FF) {
                return Err(Errno::EInval);
            }
            let vpn1 = (va >> 21) & 0x1FF;
            let vpn0 = (va >> 12) & 0x1FF;

            unsafe fn ensure_sv39_kstack_l0(entry: *mut u64) -> Result<u64, Errno> {
                let cur = read_pte(entry);
                if (cur & PTE_V) != 0 {
                    if is_leaf(cur) {
                        return Err(Errno::EExist);
                    }
                    Ok(pte_to_pa(cur))
                } else {
                    let pa = FRAME_ALLOCATOR.lock().alloc_zeroed_frame().ok_or(Errno::ENoMem)?.as_u64();
                    asm!("fence rw, rw", options(nostack));
                    write_pte(entry, pa_to_pte(pa, PTE_V));
                    Ok(pa)
                }
            }

            let pte = pa_to_pte(
                paddr.as_u64() & !0xFFF,
                PTE_V | PTE_R | PTE_W | PTE_G | PTE_A | PTE_D,
            );
            // SAFETY: Populates shared `RISCV64_KSTACK_L1` -> L0 kernel stack PTE under `KSTACK_ALLOC`.
            unsafe {
                let l1 = (&raw mut RISCV64_KSTACK_L1.0) as *mut u64;
                let l0 = phys_to_virt(ensure_sv39_kstack_l0(l1.add(vpn1))?) as *mut u64;
                write_pte(l0.add(vpn0), pte);
                asm!("fence rw, rw", "sfence.vma {0}, zero", in(reg) va, options(nostack));
            }
            Ok(())
        }
        #[cfg(not(target_arch = "riscv64"))]
        {
            let _ = (vaddr, paddr);
            Ok(())
        }
    }

    fn unmap_kernel_stack_page(vaddr: VirtAddr) {
        #[cfg(target_arch = "riscv64")]
        {
            let va = vaddr.as_usize();
            if va < crate::hal::KSTACK_REGION_BASE
                || ((va >> 30) & 0x1FF) != ((crate::hal::KSTACK_REGION_BASE >> 30) & 0x1FF)
            {
                return;
            }
            let vpn1 = (va >> 21) & 0x1FF;
            let vpn0 = (va >> 12) & 0x1FF;
            let mut free_l0 = 0u64;

            // SAFETY: Clears kernel stack PTE and prunes empty L0 table under `KSTACK_ALLOC`.
            unsafe {
                let l1 = (&raw mut RISCV64_KSTACK_L1.0) as *mut u64;
                let e1 = read_pte(l1.add(vpn1));
                if (e1 & PTE_V) == 0 || is_leaf(e1) {
                    return;
                }
                let l0_pa = pte_to_pa(e1);
                let l0 = phys_to_virt(l0_pa) as *mut u64;
                write_pte(l0.add(vpn0), 0);
                asm!("fence rw, rw", "sfence.vma {0}, zero", in(reg) va, options(nostack));
                if is_sv39_table_empty(l0_pa) {
                    write_pte(l1.add(vpn1), 0);
                    free_l0 = l0_pa;
                }
            }

            if crate::generic::proc::percpu::online_cpu_count() > 1 {
                let mask = crate::generic::proc::percpu::other_online_hart_mask();
                if mask != 0 {
                    sbi_remote_sfence_vma(mask, va, 4096);
                }
            }
            if free_l0 != 0 {
                Self::flush_tlb();
                FRAME_ALLOCATOR.lock().release_frame(PhysAddr::new(free_l0));
            }
        }
        #[cfg(not(target_arch = "riscv64"))]
        let _ = vaddr;
    }

    fn translate_user_page(root_pt: PhysAddr, vaddr: VirtAddr) -> Option<PhysAddr> {
        let va = vaddr.as_usize();
        // SAFETY: Read-only Sv39 walk supporting 1G/2M/4K descriptors via higher-half direct map.
        unsafe {
            let l2 = &*(phys_to_virt(root_pt.as_u64()) as *const [u64; 512]);
            let e2 = l2[(va >> 30) & 0x1FF];
            if (e2 & PTE_V) == 0 {
                return None;
            }
            if is_leaf(e2) {
                return Some(PhysAddr::new(pte_to_pa(e2) | (va as u64 & 0x3FFF_FFFF)));
            }
            let l1 = &*(phys_to_virt(pte_to_pa(e2)) as *const [u64; 512]);
            let e1 = l1[(va >> 21) & 0x1FF];
            if (e1 & PTE_V) == 0 {
                return None;
            }
            if is_leaf(e1) {
                return Some(PhysAddr::new(pte_to_pa(e1) | (va as u64 & 0x1F_FFFF)));
            }
            let l0 = &*(phys_to_virt(pte_to_pa(e1)) as *const [u64; 512]);
            let e0 = l0[(va >> 12) & 0x1FF];
            if (e0 & PTE_V) != 0 && is_leaf(e0) {
                return Some(PhysAddr::new(pte_to_pa(e0) | (va as u64 & 0xFFF)));
            }
        }
        None
    }

    fn switch_address_space(root_pt: PhysAddr, asid: Asid) {
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Updating Sv39 `satp` CSR with hardware ASID (forces sfence.vma when HW_MAX_ASID == 0).
        unsafe {
            let hw_max = HW_MAX_ASID.load(core::sync::atomic::Ordering::Acquire);
            let eff_asid = if hw_max == 0 {
                0
            } else {
                (asid.0 as u64) & (hw_max as u64)
            };
            crate::generic::proc::percpu::set_active_asid(Asid(eff_asid as u16));
            let ppn = (root_pt.as_u64() >> 12) & 0x0FFF_FFFF_FFFF;
            let satp = (8u64 << 60) | (eff_asid << 44) | ppn;
            asm!("csrw satp, {0}", in(reg) satp, options(nostack));
            if hw_max == 0 {
                asm!("sfence.vma zero, zero", options(nostack));
            }
        }
        #[cfg(not(target_arch = "riscv64"))]
        crate::generic::proc::percpu::set_active_asid(asid);
        #[cfg(not(target_arch = "riscv64"))]
        let _ = root_pt;
    }

    fn map_page(vaddr: VirtAddr, paddr: PhysAddr, flags: usize) -> Result<(), Errno> {
        Self::map_user_page(Self::kernel_pgtable(), vaddr, paddr, AreaFlags::from_bits_truncate(flags as u32))
    }

    fn unmap_page(vaddr: VirtAddr) -> Result<(), Errno> {
        Self::unmap_user_page(Self::kernel_pgtable(), vaddr)
    }

    fn flush_tlb() {
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Full Sv39 TLB invalidation locally + remote harts via OpenSBI RFENCE.
        unsafe {
            asm!("sfence.vma zero, zero", options(nostack));
        }
        if crate::generic::proc::percpu::online_cpu_count() > 1 {
            let mask = crate::generic::proc::percpu::other_online_hart_mask();
            if mask != 0 {
                sbi_remote_sfence_vma(mask, 0, usize::MAX);
            }
        }
    }

    fn flush_tlb_asid(asid: Asid) {
        let hw_asid = effective_asid(asid);
        #[cfg(target_arch = "riscv64")]
        // SAFETY: ASID-scoped (or full when hw_max == 0) Sv39 TLB invalidation locally + remote harts.
        unsafe {
            match hw_asid {
                Some(h) => asm!("sfence.vma zero, {0}", in(reg) h, options(nostack)),
                None => asm!("sfence.vma zero, zero", options(nostack)),
            }
        }
        if crate::generic::proc::percpu::online_cpu_count() > 1 {
            let mask = crate::generic::proc::percpu::other_online_hart_mask();
            if mask != 0 {
                match hw_asid {
                    Some(h) => sbi_remote_sfence_vma_asid(mask, 0, usize::MAX, h),
                    None => sbi_remote_sfence_vma(mask, 0, usize::MAX),
                }
            }
        }
    }

    fn flush_tlb_page(asid: Asid, vaddr: VirtAddr) {
        let hw_asid = effective_asid(asid);
        #[cfg(target_arch = "riscv64")]
        // SAFETY: VA+ASID-scoped (or VA-all when hw_max == 0) Sv39 TLB invalidation locally + remote harts.
        unsafe {
            match hw_asid {
                Some(h) => {
                    asm!("sfence.vma {0}, {1}", in(reg) vaddr.as_usize(), in(reg) h, options(nostack))
                }
                None => asm!("sfence.vma {0}, zero", in(reg) vaddr.as_usize(), options(nostack)),
            }
        }
        if crate::generic::proc::percpu::online_cpu_count() > 1 {
            let mask = crate::generic::proc::percpu::other_online_hart_mask();
            if mask != 0 {
                match hw_asid {
                    Some(h) => sbi_remote_sfence_vma_asid(mask, vaddr.as_usize(), 4096, h),
                    None => sbi_remote_sfence_vma(mask, vaddr.as_usize(), 4096),
                }
            }
        }
        #[cfg(not(target_arch = "riscv64"))]
        let _ = (hw_asid, vaddr);
    }

    fn flush_icache_range(_paddr: PhysAddr, _len: usize) {
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Synchronizes instruction fetch stream with newly written code pages across harts.
        unsafe {
            asm!("fence rw, rw", "fence.i", options(nostack));
        }
        if crate::generic::proc::percpu::online_cpu_count() > 1 {
            let mask = crate::generic::proc::percpu::other_online_hart_mask();
            if mask != 0 {
                sbi_remote_fence_i(mask);
            }
        }
    }

    fn clean_dcache_range(_paddr: PhysAddr, _len: usize) {
        #[cfg(target_arch = "riscv64")]
        // SAFETY: Orders prior CPU memory stores before external device DMA reads.
        unsafe {
            asm!("fence rw, rw", options(nostack));
        }
    }
}

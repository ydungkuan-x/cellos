//! ARM64 (AArch64) MMU 4-Level Paging (Size4K / Size2M / Size1G, TTBR0_EL1 User / TTBR1_EL1 Kernel).

#[cfg(target_arch = "aarch64")]
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};
use quark_abi::mm::AreaFlags;
use quark_abi::{Asid, Errno, MemMap, PhysAddr, VirtAddr};
use crate::generic::mm::FRAME_ALLOCATOR;
use crate::hal::{phys_to_virt, virt_to_phys, MmuHal, PageSize};
#[cfg(target_arch = "aarch64")]
use crate::hal::KSTACK_REGION_BASE;
use crate::kprintln;

#[repr(align(4096))]
pub struct PageTable([u64; 512]);

const EMPTY_ARM64_PT: PageTable = PageTable([0; 512]);

#[no_mangle]
static mut ARM64_ZERO_L0: PageTable = PageTable([0; 512]);
#[no_mangle]
static mut ARM64_BOOT_L0: PageTable = PageTable([0; 512]);
#[no_mangle]
static mut ARM64_BOOT_L1: PageTable = PageTable([0; 512]);
#[no_mangle]
static mut ARM64_TTBR1_L0: PageTable = PageTable([0; 512]);
#[no_mangle]
static mut ARM64_TTBR1_L1: PageTable = PageTable([0; 512]);
#[no_mangle]
static mut ARM64_TTBR1_RAM0_L2: PageTable = PageTable([0; 512]);
#[no_mangle]
static mut ARM64_TTBR1_KERN_L3: [PageTable; 4] = [EMPTY_ARM64_PT; 4];
#[cfg(target_arch = "aarch64")]
static mut ARM64_KSTACK_L1: PageTable = PageTable([0; 512]);
#[cfg(target_arch = "aarch64")]
const KMMIO_REGION_BASE: usize = 0xFFFF_0100_0000_0000;
#[cfg(target_arch = "aarch64")]
static mut ARM64_KMMIO_L1: PageTable = PageTable([0; 512]);
#[cfg(target_arch = "aarch64")]
static KMMIO_NEXT_OFFSET: crate::generic::synch::IrqSpinLock<usize> =
    crate::generic::synch::IrqSpinLock::new(0);

#[inline]
unsafe fn read_pte(slot: *const u64) -> u64 {
    // SAFETY: Caller supplies valid 8-byte aligned PTE pointer within a mapped page table.
    unsafe { (*(slot as *const AtomicU64)).load(Ordering::Acquire) }
}

#[inline]
unsafe fn write_pte(slot: *mut u64, val: u64) {
    // SAFETY: Caller supplies valid 8-byte aligned PTE pointer within a mapped page table.
    unsafe { (*(slot as *const AtomicU64)).store(val, Ordering::Release) }
}

#[inline]
unsafe fn write_leaf_pte_bbm(slot: *mut u64, vaddr: VirtAddr, new_val: u64) {
    // SAFETY: Caller holds owning table lock; performs ARMv8 Break-Before-Make if replacing a valid leaf PTE.
    let old = unsafe { read_pte(slot) };
    if (old & DESC_VALID) != 0 {
        unsafe { write_pte(slot, 0) };
        #[cfg(target_arch = "aarch64")]
        unsafe {
            let op = ((vaddr.as_usize() as u64) >> 12) & 0x0000_0FFF_FFFF_FFFF;
            asm!(
                "dsb ishst",
                "tlbi vaae1is, {0}",
                "dsb ish",
                in(reg) op,
                options(nostack)
            );
        }
        #[cfg(not(target_arch = "aarch64"))]
        let _ = vaddr;
    }
    unsafe { write_pte(slot, new_val) };
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!("dsb ishst", options(nostack));
    }
}

#[inline]
unsafe fn is_table_empty(table_pa: u64) -> bool {
    let base = phys_to_virt(table_pa) as *const u64;
    for i in 0..512 {
        if unsafe { read_pte(base.add(i)) } != 0 {
            return false;
        }
    }
    true
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn flush_tlb_va_global(vaddr: VirtAddr) {
    // SAFETY: VA-scoped EL1&0 invalidation across all ASIDs for Higher-Half kernel stack unmap.
    unsafe {
        let op = ((vaddr.as_usize() as u64) >> 12) & 0x0000_0FFF_FFFF_FFFF;
        asm!("dsb ishst", "tlbi vaae1is, {0}", "dsb ish", "isb", in(reg) op, options(nostack));
    }
}

const DESC_VALID: u64 = 1 << 0;
const DESC_TABLE_OR_PAGE: u64 = 1 << 1;
const AF: u64 = 1 << 10;
const AP_EL0_RW: u64 = 0b01 << 6;
const AP_EL0_RO: u64 = 0b11 << 6;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

unsafe fn ensure_pt_table(entry: *mut u64) -> Result<u64, Errno> {
    let cur = unsafe { read_pte(entry) };
    if (cur & 0b11) == 0b11 {
        Ok(cur & 0x0000_FFFF_FFFF_F000)
    } else if (cur & 0b11) == 0 {
        let pa = FRAME_ALLOCATOR.lock().alloc_zeroed_frame().ok_or(Errno::ENoMem)?.as_u64();
        #[cfg(target_arch = "aarch64")]
        unsafe {
            asm!("dsb ishst", options(nostack));
        }
        unsafe { write_pte(entry, pa | DESC_VALID | DESC_TABLE_OR_PAGE) };
        Ok(pa)
    } else {
        Err(Errno::EExist)
    }
}

pub struct Arm64Mmu;

#[inline]
fn encode_leaf_attrs(flags: AreaFlags) -> u64 {
    let ap = if flags.contains(AreaFlags::USER) {
        if flags.contains(AreaFlags::WRITE) { AP_EL0_RW } else { AP_EL0_RO }
    } else {
        0
    };
    let attr = if flags.contains(AreaFlags::DEVICE) {
        (2 << 8) | (0 << 2)
    } else if flags.contains(AreaFlags::WRITE_COMBINE) {
        (3 << 8) | (2 << 2)
    } else {
        (3 << 8) | (1 << 2)
    };
    let xn = if flags.contains(AreaFlags::EXEC) { PXN } else { PXN | UXN };
    AF | attr | ap | xn | DESC_VALID
}

impl MmuHal for Arm64Mmu {
    fn init_paging(memmap: &MemMap) {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Boot already enabled TTBR1 Higher-Half; extend TTBR1_L1 for any extra RAM zones above 2 GiB
        // while keeping TTBR0_EL1 bound to zeroed ARM64_ZERO_L0 (no low kernel mapping).
        unsafe {
            let l1_hi = &mut *(&raw mut ARM64_TTBR1_L1.0);
            for i in 0..memmap.cnt.min(quark_abi::boot::MEMMAP_MAX_RECORDS) {
                let z = &memmap.zones[i];
                let mut pa = z.start.as_u64() & !0x3FFF_FFFF;
                let end = z.start.as_u64().saturating_add(z.size);
                while pa < end && (pa >> 30) < 512 {
                    let idx = (pa >> 30) as usize;
                    if idx >= 1 && l1_hi[idx] == 0 {
                        l1_hi[idx] = pa | AF | (3 << 8) | (1 << 2) | PXN | UXN | DESC_VALID;
                    }
                    pa = pa.saturating_add(0x4000_0000);
                }
            }
            let kstack_l1_pa = virt_to_phys((&raw const ARM64_KSTACK_L1.0) as usize);
            let kmmio_l1_pa = virt_to_phys((&raw const ARM64_KMMIO_L1.0) as usize);
            let l0_hi = &mut *(&raw mut ARM64_TTBR1_L0.0);
            l0_hi[1] = kstack_l1_pa | DESC_VALID | DESC_TABLE_OR_PAGE;
            l0_hi[2] = kmmio_l1_pa | DESC_VALID | DESC_TABLE_OR_PAGE;
            asm!("dsb ishst", "tlbi vmalle1is", "dsb ish", "isb", options(nostack));
        }
        let _ = memmap;
        kprintln!("[arm64] Higher-Half MMU active (TTBR1=0xFFFF_0000_+, TTBR0=pure user 0..256GB).");
    }

    fn kernel_pgtable() -> PhysAddr {
        // SAFETY: Static empty TTBR0 table used when no user AddressSpace is active.
        PhysAddr::new(virt_to_phys(unsafe { (&raw const ARM64_ZERO_L0.0) as usize }))
    }

    fn create_user_pgtable() -> Option<PhysAddr> {
        // Pure zeroed L0 for TTBR0_EL1: ZERO kernel RAM/MMIO entries ever appear in user space.
        FRAME_ALLOCATOR.lock().alloc_zeroed_frame()
    }

    fn free_user_pgtable(root_pt: PhysAddr) {
        if root_pt == Self::kernel_pgtable() || root_pt.as_u64() == 0 {
            return;
        }
        // SAFETY: Walking owned user page tables via kernel higher-half direct map to release L3/L2/L1/L0 frames.
        unsafe {
            let l0 = &*(phys_to_virt(root_pt.as_u64()) as *const [u64; 512]);
            let mut fa = FRAME_ALLOCATOR.lock();
            for &e0 in l0.iter() {
                if (e0 & 0b11) == 0b11 {
                    let l1_pa = e0 & 0x0000_FFFF_FFFF_F000;
                    let l1 = &*(phys_to_virt(l1_pa) as *const [u64; 512]);
                    for &e1 in l1.iter() {
                        if (e1 & 0b11) == 0b11 {
                            let l2_pa = e1 & 0x0000_FFFF_FFFF_F000;
                            let l2 = &*(phys_to_virt(l2_pa) as *const [u64; 512]);
                            for &e2 in l2.iter() {
                                if (e2 & 0b11) == 0b11 {
                                    fa.release_frame(PhysAddr::new(e2 & 0x0000_FFFF_FFFF_F000));
                                }
                            }
                            fa.release_frame(PhysAddr::new(l2_pa));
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

        let va = vaddr.as_usize() as u64;
        let i0 = ((va >> 39) & 0x1FF) as usize;
        let i1 = ((va >> 30) & 0x1FF) as usize;
        let i2 = ((va >> 21) & 0x1FF) as usize;
        let i3 = ((va >> 12) & 0x1FF) as usize;

        let leaf_attrs = encode_leaf_attrs(flags);
        // SAFETY: Populating L1 (1G block), L2 (2M block), or L3 (4K page) inside `root_pt`.
        unsafe {
            let l0 = phys_to_virt(root_pt.as_u64()) as *mut u64;
            let l1 = phys_to_virt(ensure_pt_table(l0.add(i0))?) as *mut u64;
            match size {
                PageSize::Size1G => {
                    write_leaf_pte_bbm(
                        l1.add(i1),
                        vaddr,
                        (paddr.as_u64() & !0x3FFF_FFFF) | leaf_attrs,
                    );
                }
                PageSize::Size2M => {
                    let l2 = phys_to_virt(ensure_pt_table(l1.add(i1))?) as *mut u64;
                    write_leaf_pte_bbm(
                        l2.add(i2),
                        vaddr,
                        (paddr.as_u64() & !0x1F_FFFF) | leaf_attrs,
                    );
                }
                PageSize::Size4K => {
                    let l2 = phys_to_virt(ensure_pt_table(l1.add(i1))?) as *mut u64;
                    let l3 = phys_to_virt(ensure_pt_table(l2.add(i2))?) as *mut u64;
                    write_leaf_pte_bbm(
                        l3.add(i3),
                        vaddr,
                        (paddr.as_u64() & !0xFFF) | leaf_attrs | DESC_TABLE_OR_PAGE,
                    );
                }
            }
        }
        Ok(())
    }

    fn unmap_user_page(root_pt: PhysAddr, vaddr: VirtAddr) -> Result<(), Errno> {
        let va = vaddr.as_usize() as u64;
        // SAFETY: Valid 4-level walk handling 1GB/2MB block or 4KB page entries.
        unsafe {
            let l0 = phys_to_virt(root_pt.as_u64()) as *const u64;
            let e0 = read_pte(l0.add(((va >> 39) & 0x1FF) as usize));
            if (e0 & 0b11) != 0b11 {
                return Ok(());
            }
            let l1 = phys_to_virt(e0 & 0x0000_FFFF_FFFF_F000) as *mut u64;
            let s1 = l1.add(((va >> 30) & 0x1FF) as usize);
            let e1 = read_pte(s1);
            if (e1 & 0b11) == 0b01 {
                write_pte(s1, 0);
                return Ok(());
            }
            if (e1 & 0b11) != 0b11 {
                return Ok(());
            }
            let l2 = phys_to_virt(e1 & 0x0000_FFFF_FFFF_F000) as *mut u64;
            let s2 = l2.add(((va >> 21) & 0x1FF) as usize);
            let e2 = read_pte(s2);
            if (e2 & 0b11) == 0b01 {
                write_pte(s2, 0);
                return Ok(());
            }
            if (e2 & 0b11) != 0b11 {
                return Ok(());
            }
            let l3 = phys_to_virt(e2 & 0x0000_FFFF_FFFF_F000) as *mut u64;
            write_pte(l3.add(((va >> 12) & 0x1FF) as usize), 0);
        }
        Ok(())
    }

    fn prune_empty_tables(root_pt: PhysAddr, asid: Asid, vaddr: VirtAddr) {
        if root_pt == Self::kernel_pgtable() || root_pt.as_u64() == 0 {
            return;
        }
        let va = vaddr.as_usize() as u64;
        let i0 = ((va >> 39) & 0x1FF) as usize;
        let i1 = ((va >> 30) & 0x1FF) as usize;
        let i2 = ((va >> 21) & 0x1FF) as usize;

        let mut free_list = [0u64; 3];
        let mut free_cnt = 0usize;

        // SAFETY: Inspects owned user page table levels under caller's AddressSpace lock and clears empty parent links.
        unsafe {
            let l0 = phys_to_virt(root_pt.as_u64()) as *mut u64;
            let e0 = read_pte(l0.add(i0));
            if (e0 & 0b11) != 0b11 {
                return;
            }
            let l1_pa = e0 & 0x0000_FFFF_FFFF_F000;
            let l1 = phys_to_virt(l1_pa) as *mut u64;
            let e1 = read_pte(l1.add(i1));
            if (e1 & 0b11) != 0b11 {
                return;
            }
            let l2_pa = e1 & 0x0000_FFFF_FFFF_F000;
            let l2 = phys_to_virt(l2_pa) as *mut u64;
            let e2 = read_pte(l2.add(i2));
            if (e2 & 0b11) == 0b11 {
                let l3_pa = e2 & 0x0000_FFFF_FFFF_F000;
                if is_table_empty(l3_pa) {
                    write_pte(l2.add(i2), 0);
                    free_list[free_cnt] = l3_pa;
                    free_cnt += 1;
                }
            }
            if free_cnt > 0 && is_table_empty(l2_pa) {
                write_pte(l1.add(i1), 0);
                free_list[free_cnt] = l2_pa;
                free_cnt += 1;
            }
            if free_cnt > 0 && is_table_empty(l1_pa) {
                write_pte(l0.add(i0), 0);
                free_list[free_cnt] = l1_pa;
                free_cnt += 1;
            }
        }

        if free_cnt > 0 {
            if asid.0 != 0 {
                Self::flush_tlb_asid(asid);
            } else {
                Self::flush_tlb();
            }
            let mut fa = FRAME_ALLOCATOR.lock();
            for &pa in &free_list[..free_cnt] {
                fa.release_frame(PhysAddr::new(pa));
            }
        }
    }

    fn map_kernel_stack_page(vaddr: VirtAddr, paddr: PhysAddr) -> Result<(), Errno> {
        #[cfg(target_arch = "aarch64")]
        {
            let va = vaddr.as_usize();
            if va < KSTACK_REGION_BASE
                || (va & 0xFFF) != 0
                || ((paddr.as_u64() as usize) & 0xFFF) != 0
            {
                return Err(Errno::EInval);
            }
            let i0 = ((va as u64 >> 39) & 0x1FF) as usize;
            if i0 != 1 {
                return Err(Errno::EInval);
            }
            let i1 = ((va as u64 >> 30) & 0x1FF) as usize;
            let i2 = ((va as u64 >> 21) & 0x1FF) as usize;
            let i3 = ((va as u64 >> 12) & 0x1FF) as usize;

            let leaf_attrs = encode_leaf_attrs(AreaFlags::READ | AreaFlags::WRITE);
            // SAFETY: Populates TTBR1 kernel stack page tables under caller `KSTACK_ALLOC` lock.
            unsafe {
                let l1 = (&raw mut ARM64_KSTACK_L1.0) as *mut u64;
                let l2 = phys_to_virt(ensure_pt_table(l1.add(i1))?) as *mut u64;
                let l3 = phys_to_virt(ensure_pt_table(l2.add(i2))?) as *mut u64;
                write_pte(l3.add(i3), (paddr.as_u64() & !0xFFF) | leaf_attrs | DESC_TABLE_OR_PAGE);
                asm!("dsb ishst", "isb", options(nostack));
            }
            Ok(())
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let _ = (vaddr, paddr);
            Ok(())
        }
    }

    fn unmap_kernel_stack_page(vaddr: VirtAddr) {
        #[cfg(target_arch = "aarch64")]
        {
            let va = vaddr.as_usize();
            if va < KSTACK_REGION_BASE || ((va as u64 >> 39) & 0x1FF) != 1 {
                return;
            }
            let i1 = ((va as u64 >> 30) & 0x1FF) as usize;
            let i2 = ((va as u64 >> 21) & 0x1FF) as usize;
            let i3 = ((va as u64 >> 12) & 0x1FF) as usize;
            let mut free_list = [0u64; 2];
            let mut free_cnt = 0usize;

            // SAFETY: Clears kernel stack leaf PTE and prunes empty intermediate L3/L2 tables under `KSTACK_ALLOC`.
            unsafe {
                let l1 = (&raw mut ARM64_KSTACK_L1.0) as *mut u64;
                let e1 = read_pte(l1.add(i1));
                if (e1 & 0b11) != 0b11 {
                    return;
                }
                let l2_pa = e1 & 0x0000_FFFF_FFFF_F000;
                let l2 = phys_to_virt(l2_pa) as *mut u64;
                let e2 = read_pte(l2.add(i2));
                if (e2 & 0b11) != 0b11 {
                    return;
                }
                let l3_pa = e2 & 0x0000_FFFF_FFFF_F000;
                let l3 = phys_to_virt(l3_pa) as *mut u64;
                write_pte(l3.add(i3), 0);
                flush_tlb_va_global(vaddr);

                if is_table_empty(l3_pa) {
                    write_pte(l2.add(i2), 0);
                    free_list[free_cnt] = l3_pa;
                    free_cnt += 1;
                    if is_table_empty(l2_pa) {
                        write_pte(l1.add(i1), 0);
                        free_list[free_cnt] = l2_pa;
                        free_cnt += 1;
                    }
                }
            }

            if free_cnt > 0 {
                flush_tlb_va_global(vaddr);
                let mut fa = FRAME_ALLOCATOR.lock();
                for &pa in &free_list[..free_cnt] {
                    fa.release_frame(PhysAddr::new(pa));
                }
            }
        }
        #[cfg(not(target_arch = "aarch64"))]
        let _ = vaddr;
    }

    fn translate_user_page(root_pt: PhysAddr, vaddr: VirtAddr) -> Option<PhysAddr> {
        let va = vaddr.as_usize() as u64;
        // SAFETY: Read-only 4-level walk supporting 1G/2M/4K descriptors.
        unsafe {
            let l0 = &*(phys_to_virt(root_pt.as_u64()) as *const [u64; 512]);
            let e0 = l0[((va >> 39) & 0x1FF) as usize];
            if (e0 & 0b11) != 0b11 {
                return None;
            }
            let l1 = &*(phys_to_virt(e0 & 0x0000_FFFF_FFFF_F000) as *const [u64; 512]);
            let e1 = l1[((va >> 30) & 0x1FF) as usize];
            if (e1 & 0b11) == 0b01 {
                return Some(PhysAddr::new((e1 & 0x0000_FFFF_C000_0000) | (va & 0x3FFF_FFFF)));
            }
            if (e1 & 0b11) != 0b11 {
                return None;
            }
            let l2 = &*(phys_to_virt(e1 & 0x0000_FFFF_FFFF_F000) as *const [u64; 512]);
            let e2 = l2[((va >> 21) & 0x1FF) as usize];
            if (e2 & 0b11) == 0b01 {
                return Some(PhysAddr::new((e2 & 0x0000_FFFF_FFE0_0000) | (va & 0x1F_FFFF)));
            }
            if (e2 & 0b11) != 0b11 {
                return None;
            }
            let l3 = &*(phys_to_virt(e2 & 0x0000_FFFF_FFFF_F000) as *const [u64; 512]);
            let e3 = l3[((va >> 12) & 0x1FF) as usize];
            if (e3 & 0b11) == 0b11 {
                return Some(PhysAddr::new((e3 & 0x0000_FFFF_FFFF_F000) | (va & 0xFFF)));
            }
        }
        None
    }

    fn switch_address_space(root_pt: PhysAddr, asid: Asid) {
        crate::generic::proc::percpu::set_active_asid(asid);
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Switching TTBR0_EL1 with tagged hardware ASID (no global TLB flush needed).
        unsafe {
            let val = ((asid.0 as u64) << 48) | (root_pt.as_u64() & 0x0000_FFFF_FFFF_FFFF);
            asm!("dsb ish", "msr ttbr0_el1, {0}", "isb", in(reg) val, options(nostack));
        }
        #[cfg(not(target_arch = "aarch64"))]
        let _ = (root_pt, asid);
    }

    fn map_page(vaddr: VirtAddr, paddr: PhysAddr, flags: usize) -> Result<(), Errno> {
        Self::map_user_page(Self::kernel_pgtable(), vaddr, paddr, AreaFlags::from_bits_truncate(flags as u32))
    }

    fn unmap_page(vaddr: VirtAddr) -> Result<(), Errno> {
        Self::unmap_user_page(Self::kernel_pgtable(), vaddr)
    }

    fn flush_tlb() {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Full EL1 TLB invalidation (boot / ASID generation rollover).
        unsafe {
            asm!("tlbi vmalle1is", "dsb ish", "isb", options(nostack));
        }
    }

    fn flush_tlb_asid(asid: Asid) {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: ASID-scoped TLB invalidation across inner-shareable domain.
        unsafe {
            let op = (asid.0 as u64) << 48;
            asm!("dsb ishst", "tlbi aside1is, {0}", "dsb ish", "isb", in(reg) op, options(nostack));
        }
        #[cfg(not(target_arch = "aarch64"))]
        let _ = asid;
    }

    fn flush_tlb_page(asid: Asid, vaddr: VirtAddr) {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: VA+ASID-scoped TLB invalidation across inner-shareable domain.
        unsafe {
            let op = ((asid.0 as u64) << 48) | (((vaddr.as_usize() as u64) >> 12) & 0x0000_0FFF_FFFF_FFFF);
            asm!("dsb ishst", "tlbi vae1is, {0}", "dsb ish", "isb", in(reg) op, options(nostack));
        }
        #[cfg(not(target_arch = "aarch64"))]
        let _ = (asid, vaddr);
    }

    fn flush_icache_range(paddr: PhysAddr, len: usize) {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Clean D-cache to PoU (via Higher-Half VA) and invalidate I-cache for loaded ELF code.
        unsafe {
            let va_base = phys_to_virt(paddr.as_u64()) as u64;
            let start = va_base & !63;
            let end = va_base.saturating_add(len as u64);
            let mut a = start;
            while a < end {
                asm!("dc cvau, {0}", in(reg) a, options(nostack));
                a += 64;
            }
            asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack));
        }
        #[cfg(not(target_arch = "aarch64"))]
        let _ = (paddr, len);
    }

    fn clean_dcache_range(paddr: PhysAddr, len: usize) {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: Clean D-cache to Point of Coherency (`dc cvac` + `dsb ish`) before DMA/Write-Combining access.
        unsafe {
            if len == 0 {
                asm!("dsb ish", options(nostack));
                return;
            }
            let va_base = phys_to_virt(paddr.as_u64()) as u64;
            let start = va_base & !63;
            let end = va_base.saturating_add(len as u64);
            let mut a = start;
            while a < end {
                asm!("dc cvac, {0}", in(reg) a, options(nostack));
                a += 64;
            }
            asm!("dsb ish", options(nostack));
        }
        #[cfg(not(target_arch = "aarch64"))]
        let _ = (paddr, len);
    }
}

/// Dynamically maps an arbitrary physical MMIO device span (including addresses `>= 0x4000_0000`)
/// into TTBR1's dedicated `L0[2]` Device-nGnRnE window and returns the mapped kernel virtual base.
#[cfg(target_arch = "aarch64")]
pub fn map_kernel_mmio_device(paddr: u64, size: usize) -> Result<usize, Errno> {
    if size < 0x1000 || size > 0x100_0000 {
        return Err(Errno::EInval);
    }
    let start_pa = paddr & !0xFFF;
    let page_off = (paddr as usize) & 0xFFF;
    let end_pa = paddr.checked_add(size as u64).ok_or(Errno::EInval)?;
    let aligned_end = end_pa.checked_add(0xFFF).ok_or(Errno::EInval)? & !0xFFF;
    let map_bytes = usize::try_from(aligned_end - start_pa).map_err(|_| Errno::EInval)?;
    let pages = map_bytes / 4096;

    let mut next_off = KMMIO_NEXT_OFFSET.lock();
    let region_off = *next_off;
    let new_off = region_off.checked_add(map_bytes).ok_or(Errno::ENoMem)?;
    if new_off > 0x80_0000_0000 {
        return Err(Errno::ENoMem);
    }
    let va_base = KMMIO_REGION_BASE.checked_add(region_off).ok_or(Errno::ENoMem)?;
    let leaf_attrs = encode_leaf_attrs(AreaFlags::DEVICE | AreaFlags::READ | AreaFlags::WRITE);

    unsafe fn rollback_kmmio(l1: *mut u64, va_base: usize, count: usize) {
        for q in 0..count {
            let qva = va_base + q * 4096;
            let qi1 = ((qva as u64 >> 30) & 0x1FF) as usize;
            let qi2 = ((qva as u64 >> 21) & 0x1FF) as usize;
            let qi3 = ((qva as u64 >> 12) & 0x1FF) as usize;
            let e1 = read_pte(l1.add(qi1));
            if (e1 & 0b11) == 0b11 {
                let ql2 = phys_to_virt(e1 & 0x0000_FFFF_FFFF_F000) as *mut u64;
                let e2 = read_pte(ql2.add(qi2));
                if (e2 & 0b11) == 0b11 {
                    let ql3 = phys_to_virt(e2 & 0x0000_FFFF_FFFF_F000) as *mut u64;
                    write_pte(ql3.add(qi3), 0);
                }
            }
        }
        asm!("dsb ishst", "tlbi vmalle1is", "dsb ish", "isb", options(nostack));
    }

    // SAFETY: `KMMIO_NEXT_OFFSET` serializes page table allocation under `ARM64_KMMIO_L1` (`L0[2]`).
    unsafe {
        let l0_hi = &mut *(&raw mut ARM64_TTBR1_L0.0);
        if (l0_hi[2] & 0b11) == 0 {
            let kmmio_l1_pa = virt_to_phys((&raw const ARM64_KMMIO_L1.0) as usize);
            asm!("dsb ishst", options(nostack));
            write_pte(&mut l0_hi[2], kmmio_l1_pa | DESC_VALID | DESC_TABLE_OR_PAGE);
        }
        let l1 = (&raw mut ARM64_KMMIO_L1.0) as *mut u64;
        for p in 0..pages {
            let va = va_base + p * 4096;
            let pa = start_pa + (p as u64) * 4096;
            let i1 = ((va as u64 >> 30) & 0x1FF) as usize;
            let i2 = ((va as u64 >> 21) & 0x1FF) as usize;
            let i3 = ((va as u64 >> 12) & 0x1FF) as usize;
            let l2 = match ensure_pt_table(l1.add(i1)) {
                Ok(t) => phys_to_virt(t) as *mut u64,
                Err(e) => {
                    rollback_kmmio(l1, va_base, p);
                    return Err(e);
                }
            };
            let l3 = match ensure_pt_table(l2.add(i2)) {
                Ok(t) => phys_to_virt(t) as *mut u64,
                Err(e) => {
                    rollback_kmmio(l1, va_base, p);
                    return Err(e);
                }
            };
            write_pte(l3.add(i3), pa | leaf_attrs | DESC_TABLE_OR_PAGE);
        }
        asm!("dsb ishst", "tlbi vmalle1is", "dsb ish", "isb", options(nostack));
    }
    *next_off = new_off;
    Ok(va_base + page_off)
}

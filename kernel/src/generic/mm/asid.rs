//! Hardware Address Space Identifier (ASID) allocator with generation rollover.

use core::sync::atomic::{AtomicU64, Ordering};
use quark_abi::Asid;
use crate::generic::synch::IrqSpinLock;
use crate::hal::{CurrentMmu, MmuHal};

#[cfg(target_arch = "aarch64")]
pub const MAX_USER_ASID: u32 = 255; // TCR_EL1.AS=0 (8-bit hardware ASID, 0 reserved for kernel)
#[cfg(not(target_arch = "aarch64"))]
pub const MAX_USER_ASID: u32 = 65535; // Fallback upper bound (actual Sv39 probed into HW_MAX_ASID)

/// Returns the active hardware maximum user ASID (`255` for ARM64 TCR_EL1.AS=0, probed for RV64).
#[inline]
pub fn max_user_asid() -> u32 {
    #[cfg(target_arch = "aarch64")]
    {
        255
    }
    #[cfg(target_arch = "riscv64")]
    {
        crate::arch::riscv64::mm::HW_MAX_ASID.load(Ordering::Acquire)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    {
        MAX_USER_ASID
    }
}

static CURRENT_GENERATION: AtomicU64 = AtomicU64::new(1);

struct AsidState {
    next_asid: u32,
    generation: u64,
}

static ASID_ALLOCATOR: IrqSpinLock<AsidState> = IrqSpinLock::new(AsidState {
    next_asid: 1,
    generation: 1,
});

#[inline]
pub fn pack_asid_epoch(asid: Asid, generation: u64) -> u64 {
    (generation << 16) | (asid.0 as u64)
}

#[inline]
pub fn unpack_asid(packed: u64) -> Asid {
    Asid((packed & 0xFFFF) as u16)
}

#[inline]
pub fn unpack_generation(packed: u64) -> u64 {
    packed >> 16
}

#[inline]
pub fn current_asid_generation() -> u64 {
    CURRENT_GENERATION.load(Ordering::Acquire)
}

/// Allocates a user hardware ASID `(1..=max_user_asid())` in the active generation.
/// Holds `ASID_ALLOCATOR` lock across TLB flush on generation rollover and avoids reusing any
/// stale ASID still loaded in a peer CPU's `TTBR0`/`satp` before that peer synchronizes.
pub fn alloc_asid_epoch() -> u64 {
    let limit = max_user_asid();
    let (epoch, rolled_over) = {
        let mut state = ASID_ALLOCATOR.lock();
        if limit == 0 {
            return pack_asid_epoch(Asid(0), state.generation);
        }
        let mut rolled = false;
        let mut rounds = 0u32;
        let chosen = loop {
            if state.next_asid > limit || state.next_asid == 0 {
                state.generation = state.generation.saturating_add(1);
                state.next_asid = 1;
                CURRENT_GENERATION.store(state.generation, Ordering::Release);
                CurrentMmu::flush_tlb();
                rolled = true;
                rounds = rounds.saturating_add(1);
            }
            let mut found = None;
            while state.next_asid <= limit {
                let cand = state.next_asid;
                state.next_asid += 1;
                if !crate::generic::proc::percpu::is_stale_asid_active_on_other_cpu(
                    cand as u16,
                    state.generation,
                ) {
                    found = Some(cand);
                    break;
                }
            }
            if let Some(c) = found {
                break c;
            }
            // Only fall back to ASID 0 if hardware ASID range is smaller than active CPU count
            // (pigeonhole impossibility), never bypassing stale ASID checks for usable ranges.
            if rounds >= 2 && (limit as usize) < crate::generic::proc::percpu::online_cpu_count() {
                break 0;
            }
        };
        (pack_asid_epoch(Asid(chosen as u16), state.generation), rolled)
    };
    if rolled_over {
        crate::generic::proc::percpu::broadcast_resched_ipi_others();
    }
    epoch
}

/// Resolves an active hardware ASID from a lock-free packed `AtomicU64`, renewing atomically on rollover.
#[inline]
pub fn resolve_asid(epoch_cell: &AtomicU64) -> Asid {
    if max_user_asid() == 0 {
        return Asid(0);
    }
    loop {
        let packed = epoch_cell.load(Ordering::Acquire);
        let asid = unpack_asid(packed);
        if asid.0 == 0 {
            return Asid(0);
        }
        if unpack_generation(packed) == CURRENT_GENERATION.load(Ordering::Acquire) {
            return asid;
        }
        let fresh = alloc_asid_epoch();
        match epoch_cell.compare_exchange(packed, fresh, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return unpack_asid(fresh),
            Err(actual) => {
                if unpack_generation(actual) == CURRENT_GENERATION.load(Ordering::Acquire) {
                    return unpack_asid(actual);
                }
            }
        }
    }
}

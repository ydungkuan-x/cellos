//! Generic IOMMU / DMA Remapping Layer (`IommuHal` passthrough backend for QEMU `virt`).
//!
//! Structured identically for drop-in ARM SMMUv3 and RISC-V IOMMU hardware drivers:
//! physical DMA segments are translated into bus `Iova` ranges under an `IommuDomainId`
//! on `sys_dma_pin` and automatically unmapped when `DmaPinObject` is dropped.

extern crate alloc;

use alloc::collections::BTreeMap;
use quark_abi::{Errno, PhysAddr};
use crate::generic::mm::PAGE_SIZE;
use crate::generic::synch::IrqSpinLock;
pub use crate::hal::{IommuDomainId, IommuHal, Iova};

struct PassthroughDomain {
    _device_id: u32,
    mappings: BTreeMap<(usize, usize), usize>,
}

struct PassthroughState {
    next_domain_id: u32,
    domains: BTreeMap<u32, PassthroughDomain>,
    active_mapped_pages: usize,
    total_map_calls: usize,
    total_unmap_calls: usize,
}

impl PassthroughState {
    const fn new() -> Self {
        Self {
            next_domain_id: 1,
            domains: BTreeMap::new(),
            active_mapped_pages: 0,
            total_map_calls: 0,
            total_unmap_calls: 0,
        }
    }
}

static PASSTHROUGH_STATE: IrqSpinLock<PassthroughState> =
    IrqSpinLock::new(PassthroughState::new());

/// Identity IOMMU backend used on platforms without hardware DMA remapping (e.g. QEMU `virt`),
/// while strictly tracking domain lifecycles and `(Iova, pages)` leak invariants.
pub struct PassthroughIommu;

impl IommuHal for PassthroughIommu {
    #[inline]
    fn is_hardware_enforced() -> bool {
        false
    }

    fn create_domain(device_id: u32) -> Result<IommuDomainId, Errno> {
        let mut st = PASSTHROUGH_STATE.lock();
        let mut candidate = st.next_domain_id.max(1);
        for _ in 0..4096 {
            if !st.domains.contains_key(&candidate) {
                st.next_domain_id = candidate.checked_add(1).unwrap_or(1);
                st.domains.insert(
                    candidate,
                    PassthroughDomain {
                        _device_id: device_id,
                        mappings: BTreeMap::new(),
                    },
                );
                return Ok(IommuDomainId(candidate));
            }
            candidate = candidate.checked_add(1).unwrap_or(1);
        }
        Err(Errno::ENoMem)
    }

    fn destroy_domain(domain: IommuDomainId) {
        let mut st = PASSTHROUGH_STATE.lock();
        if let Some(dom) = st.domains.remove(&domain.0) {
            let mut leaked_pages = 0usize;
            for ((_, pages), cnt) in dom.mappings {
                leaked_pages = leaked_pages.saturating_add(pages.saturating_mul(cnt));
            }
            st.active_mapped_pages = st.active_mapped_pages.saturating_sub(leaked_pages);
        }
    }

    fn map_pages(
        domain: IommuDomainId,
        phys: PhysAddr,
        pages: usize,
        _writable: bool,
    ) -> Result<Iova, Errno> {
        if pages == 0 || !phys.is_aligned(PAGE_SIZE as u64) {
            return Err(Errno::EInval);
        }
        let span = pages.checked_mul(PAGE_SIZE).ok_or(Errno::EInval)?;
        let _ = phys.as_u64().checked_add(span as u64).ok_or(Errno::EInval)?;

        let mut st = PASSTHROUGH_STATE.lock();
        if domain.0 == 0 && !st.domains.contains_key(&0) {
            st.domains.insert(
                0,
                PassthroughDomain {
                    _device_id: 0,
                    mappings: BTreeMap::new(),
                },
            );
        }
        let dom = st.domains.get_mut(&domain.0).ok_or(Errno::ENoEnt)?;
        let iova = usize::try_from(phys.as_u64()).map_err(|_| Errno::EInval)?;
        *dom.mappings.entry((iova, pages)).or_insert(0) += 1;
        st.active_mapped_pages = st.active_mapped_pages.saturating_add(pages);
        st.total_map_calls = st.total_map_calls.saturating_add(1);
        Ok(Iova(iova))
    }

    fn unmap_pages(domain: IommuDomainId, iova: Iova, pages: usize) {
        if pages == 0 {
            return;
        }
        let mut st = PASSTHROUGH_STATE.lock();
        let Some(dom) = st.domains.get_mut(&domain.0) else {
            return;
        };
        let key = (iova.0, pages);
        if let Some(cnt) = dom.mappings.get_mut(&key) {
            if *cnt > 1 {
                *cnt -= 1;
            } else {
                dom.mappings.remove(&key);
            }
            st.active_mapped_pages = st.active_mapped_pages.saturating_sub(pages);
            st.total_unmap_calls = st.total_unmap_calls.saturating_add(1);
        }
    }
}

/// Runtime IOMMU dispatcher: routes to `Arm64SmmuV3` when hardware SMMUv3 is active,
/// otherwise falls back transparently to `PassthroughIommu`.
pub struct RuntimeIommu;

impl IommuHal for RuntimeIommu {
    #[inline]
    fn is_hardware_enforced() -> bool {
        #[cfg(target_arch = "aarch64")]
        if crate::arch::arm64::smmuv3::is_active() {
            return crate::arch::arm64::smmuv3::Arm64SmmuV3::is_hardware_enforced();
        }
        PassthroughIommu::is_hardware_enforced()
    }

    fn create_domain(device_id: u32) -> Result<IommuDomainId, Errno> {
        #[cfg(target_arch = "aarch64")]
        if crate::arch::arm64::smmuv3::is_active() {
            return crate::arch::arm64::smmuv3::Arm64SmmuV3::create_domain(device_id);
        }
        PassthroughIommu::create_domain(device_id)
    }

    fn destroy_domain(domain: IommuDomainId) {
        #[cfg(target_arch = "aarch64")]
        if crate::arch::arm64::smmuv3::is_active() {
            crate::arch::arm64::smmuv3::Arm64SmmuV3::destroy_domain(domain);
            return;
        }
        PassthroughIommu::destroy_domain(domain);
    }

    fn map_pages(
        domain: IommuDomainId,
        phys: PhysAddr,
        pages: usize,
        writable: bool,
    ) -> Result<Iova, Errno> {
        #[cfg(target_arch = "aarch64")]
        if crate::arch::arm64::smmuv3::is_active() {
            return crate::arch::arm64::smmuv3::Arm64SmmuV3::map_pages(
                domain, phys, pages, writable,
            );
        }
        PassthroughIommu::map_pages(domain, phys, pages, writable)
    }

    fn unmap_pages(domain: IommuDomainId, iova: Iova, pages: usize) {
        #[cfg(target_arch = "aarch64")]
        if crate::arch::arm64::smmuv3::is_active() {
            crate::arch::arm64::smmuv3::Arm64SmmuV3::unmap_pages(domain, iova, pages);
            return;
        }
        PassthroughIommu::unmap_pages(domain, iova, pages);
    }

    fn attach_stream(domain: IommuDomainId, stream_id: u32) -> Result<(), Errno> {
        #[cfg(target_arch = "aarch64")]
        if crate::arch::arm64::smmuv3::is_active() {
            return crate::arch::arm64::smmuv3::Arm64SmmuV3::attach_stream(domain, stream_id);
        }
        PassthroughIommu::attach_stream(domain, stream_id)
    }

    fn detach_stream(stream_id: u32) {
        #[cfg(target_arch = "aarch64")]
        if crate::arch::arm64::smmuv3::is_active() {
            crate::arch::arm64::smmuv3::Arm64SmmuV3::detach_stream(stream_id);
            return;
        }
        PassthroughIommu::detach_stream(stream_id);
    }
}

/// Diagnostic snapshot `(active_non_default_domains, active_mapped_pages, map_calls, unmap_calls)`
/// for IOMMU leak verification in `selftest`.
pub fn iommu_stats() -> (usize, usize, usize, usize) {
    #[cfg(target_arch = "aarch64")]
    if crate::arch::arm64::smmuv3::is_active() {
        return crate::arch::arm64::smmuv3::smmu_stats();
    }
    let st = PASSTHROUGH_STATE.lock();
    let explicit_domains = st.domains.keys().filter(|&&id| id != 0).count();
    (
        explicit_domains,
        st.active_mapped_pages,
        st.total_map_calls,
        st.total_unmap_calls,
    )
}

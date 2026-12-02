//! Task-local Capability Table with typed access verification and scoped delegation.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use quark_abi::{CapDesc, CapHandle, CapRights, CapType, Errno, PhysAddr, CAP_NIL};
use crate::generic::ipc::{Answerbox, Phone};
use crate::generic::synch::IrqSpinLock;
use super::kobject::{CapObject, DmaCap, MmioCap};

pub const MAX_CAPS_PER_TASK: usize = 1024;

#[derive(Clone)]
pub struct CapEntry {
    pub object: CapObject,
    pub rights: CapRights,
    pub published: bool,
}

pub struct CapTable {
    entries: BTreeMap<u32, CapEntry>,
    next_handle: u32,
}

impl CapTable {
    pub fn new() -> Self {
        Self { entries: BTreeMap::new(), next_handle: 64 }
    }

    pub fn alloc_handle(&mut self) -> CapHandle {
        self.alloc_handle_checked().unwrap_or(CapHandle(u32::MAX))
    }

    pub fn alloc_handle_checked(&mut self) -> Result<CapHandle, Errno> {
        let mut h = self.next_handle.max(1);
        for _ in 0..=MAX_CAPS_PER_TASK {
            if !self.entries.contains_key(&h) {
                self.next_handle = h.checked_add(1).unwrap_or(64);
                return Ok(CapHandle(h));
            }
            h = h.checked_add(1).unwrap_or(64);
        }
        Err(Errno::ENoMem)
    }

    pub fn publish(&mut self, handle: CapHandle, object: CapObject, rights: CapRights) -> Result<(), Errno> {
        if handle.0 == 0 {
            return Err(Errno::EInval);
        }
        if self.entries.contains_key(&handle.0) {
            return Err(Errno::EExist);
        }
        if self.entries.len() >= MAX_CAPS_PER_TASK {
            return Err(Errno::ENoMem);
        }
        self.next_handle = self.next_handle.max(handle.0.checked_add(1).unwrap_or(handle.0));
        self.entries.insert(handle.0, CapEntry { object, rights, published: true });
        Ok(())
    }

    pub fn publish_new(&mut self, object: CapObject, rights: CapRights) -> Result<CapHandle, Errno> {
        if self.entries.len() >= MAX_CAPS_PER_TASK {
            return Err(Errno::ENoMem);
        }
        let h = self.alloc_handle_checked()?;
        self.publish(h, object, rights)?;
        Ok(h)
    }

    pub fn revoke(&mut self, handle: CapHandle) -> bool {
        self.entries.remove(&handle.0).is_some()
    }

    pub fn get(&self, handle: CapHandle, required: CapRights) -> Result<CapObject, Errno> {
        let entry = self.entries.get(&handle.0).ok_or(Errno::EBadF)?;
        if entry.published && entry.rights.contains(required) {
            Ok(entry.object.clone())
        } else {
            Err(Errno::EPerm)
        }
    }

    /// Retrieves a capability verifying both expected `CapType` and `CapRights`.
    pub fn get_typed(
        &self,
        handle: CapHandle,
        expected_type: CapType,
        required: CapRights,
    ) -> Result<CapObject, Errno> {
        let entry = self.entries.get(&handle.0).ok_or(Errno::EPerm)?;
        if !entry.published || entry.object.cap_type() != expected_type || !entry.rights.contains(required) {
            return Err(Errno::EPerm);
        }
        Ok(entry.object.clone())
    }

    /// Finds any published capability handle matching `expected_type` and `required` rights.
    pub fn get_typed_any(&self, expected_type: CapType, required: CapRights) -> Result<CapHandle, Errno> {
        for (&h, entry) in self.entries.iter() {
            if entry.published
                && entry.object.cap_type() == expected_type
                && entry.rights.contains(required)
            {
                return Ok(CapHandle(h));
            }
        }
        Err(Errno::EPerm)
    }

    /// Validates delegation authority and clones the capability object with narrowed rights.
    pub fn authorize_grant_clone(
        &self,
        src_handle: CapHandle,
        requested_rights: CapRights,
    ) -> Result<(CapObject, CapRights), Errno> {
        let entry = self.entries.get(&src_handle.0).ok_or(Errno::EPerm)?;
        if !entry.published
            || (!entry.rights.contains(CapRights::DELEGATE) && !entry.rights.contains(CapRights::GRANT))
        {
            return Err(Errno::EPerm);
        }
        let granted = CapRights::from_bits_truncate(entry.rights.bits() & requested_rights.bits());
        Ok((entry.object.clone(), granted))
    }

    /// Delegates an owned capability from `self` into `target` with narrowed rights (`DELEGATE` required).
    pub fn grant_to(
        &self,
        target: &mut CapTable,
        src_handle: CapHandle,
        requested_rights: CapRights,
    ) -> Result<CapHandle, Errno> {
        let (obj, granted) = self.authorize_grant_clone(src_handle, requested_rights)?;
        target.publish_new(obj, granted)
    }

    /// Re-publishes a narrowed capability handle within the caller's own `CapTable`.
    pub fn grant_self(
        &mut self,
        src_handle: CapHandle,
        requested_rights: CapRights,
    ) -> Result<CapHandle, Errno> {
        let (obj, granted) = self.authorize_grant_clone(src_handle, requested_rights)?;
        self.publish_new(obj, granted)
    }

    pub fn get_phone(&self, handle: CapHandle) -> Result<Arc<IrqSpinLock<Phone>>, Errno> {
        match self.get(handle, CapRights::WRITE)? {
            CapObject::Phone(p) => Ok(p),
            _ => Err(Errno::EInval),
        }
    }

    /// Verifies MMIO physical address range `[paddr, paddr + size)` against explicit or table capabilities.
    pub fn authorize_mmio(&self, cap: CapHandle, paddr: PhysAddr, size: usize) -> Result<MmioCap, Errno> {
        let req_end = paddr.as_u64().checked_add(size as u64).ok_or(Errno::EInval)?;
        let covers = |m: &MmioCap| {
            let cap_end = m.paddr.as_u64().saturating_add(m.size as u64);
            paddr.as_u64() >= m.paddr.as_u64() && req_end <= cap_end
        };

        if cap != CAP_NIL {
            let obj = self.get_typed(cap, CapType::Mmio, CapRights::MAP)?;
            if let CapObject::Mmio(m) = obj {
                if covers(&m) {
                    return Ok(m);
                }
            }
            return Err(Errno::EPerm);
        }

        for entry in self.entries.values() {
            if entry.published && entry.rights.contains(CapRights::MAP) {
                if let CapObject::Mmio(m) = &entry.object {
                    if covers(m) {
                        return Ok(*m);
                    }
                }
            }
        }
        Err(Errno::EPerm)
    }

    /// Verifies DMA allocation capability and cumulative byte quota.
    pub fn authorize_dma(
        &self,
        cap: CapHandle,
        size: usize,
        already_allocated: usize,
    ) -> Result<DmaCap, Errno> {
        let total = already_allocated.checked_add(size).ok_or(Errno::EInval)?;
        if cap != CAP_NIL {
            let obj = self.get_typed(cap, CapType::Dma, CapRights::MAP)?;
            if let CapObject::Dma(d) = obj {
                if d.max_bytes == 0 || total <= d.max_bytes {
                    return Ok(d);
                }
            }
            return Err(Errno::EPerm);
        }

        for entry in self.entries.values() {
            if entry.published && entry.rights.contains(CapRights::MAP) {
                if let CapObject::Dma(d) = &entry.object {
                    if d.max_bytes == 0 || total <= d.max_bytes {
                        return Ok(d.clone());
                    }
                }
            }
        }
        Err(Errno::EPerm)
    }

    /// Verifies caller holds an `Irq` capability with `CapRights::IRQ` matching `irq`.
    pub fn authorize_irq(&self, cap: CapHandle, irq: u32) -> Result<CapHandle, Errno> {
        if cap != CAP_NIL {
            let obj = self.get_typed(cap, CapType::Irq, CapRights::IRQ)?;
            if let CapObject::Irq(iobj) = obj {
                if iobj.lock().irq == irq {
                    return Ok(cap);
                }
            }
            return Err(Errno::EPerm);
        }

        for (&h, entry) in self.entries.iter() {
            if entry.published && entry.rights.contains(CapRights::IRQ) {
                if let CapObject::Irq(iobj) = &entry.object {
                    if iobj.lock().irq == irq {
                        return Ok(CapHandle(h));
                    }
                }
            }
        }
        Err(Errno::EPerm)
    }

    /// Verifies `CapType::Spawn` capability with `CapRights::SPAWN`.
    pub fn authorize_spawn(&self, cap: CapHandle) -> Result<(), Errno> {
        if cap != CAP_NIL {
            let _ = self.get_typed(cap, CapType::Spawn, CapRights::SPAWN)?;
            return Ok(());
        }

        for entry in self.entries.values() {
            if entry.published && entry.rights.contains(CapRights::SPAWN) {
                if matches!(entry.object, CapObject::Spawn) {
                    return Ok(());
                }
            }
        }
        Err(Errno::EPerm)
    }

    /// Verifies caller may grant capabilities to `dst_task_id` (`Task(GRANT)` or `Spawn(SPAWN)`).
    pub fn authorize_grant_to_task(&self, dst_task_id: quark_abi::TaskId) -> Result<(), Errno> {
        for entry in self.entries.values() {
            if !entry.published {
                continue;
            }
            match &entry.object {
                CapObject::Task(t)
                    if t.id == dst_task_id && entry.rights.contains(CapRights::GRANT) =>
                {
                    return Ok(());
                }
                CapObject::Spawn if entry.rights.contains(CapRights::SPAWN) => return Ok(()),
                _ => {}
            }
        }
        Err(Errno::EPerm)
    }

    /// Verifies caller holds `CapType::Spawn(SPAWN)` or `CapType::Dma(MAP)` for `ThreadPriority::Realtime`.
    pub fn authorize_realtime(&self) -> Result<(), Errno> {
        for entry in self.entries.values() {
            if !entry.published {
                continue;
            }
            let allowed = match entry.object {
                CapObject::Spawn => entry.rights.contains(CapRights::SPAWN),
                CapObject::Dma(_) => entry.rights.contains(CapRights::MAP),
                CapObject::Profile(crate::generic::proc::thread::ThreadPriority::Realtime) => {
                    entry.rights.contains(CapRights::WRITE)
                }
                _ => false,
            };
            if allowed {
                return Ok(());
            }
        }
        Err(Errno::EPerm)
    }

    pub fn describe_all(&self) -> alloc::vec::Vec<CapDesc> {
        let mut out = alloc::vec::Vec::new();
        for (&h, entry) in self.entries.iter() {
            if !entry.published {
                continue;
            }
            let (irq, base_addr, size) = match &entry.object {
                CapObject::Mmio(m) => (0, m.paddr.as_u64(), m.size),
                CapObject::Dma(d) => (0, 0, d.max_bytes),
                CapObject::DmaPin(pin) => (
                    0,
                    pin.frames.first().map(|p| p.as_u64()).unwrap_or(0),
                    pin.frames.len() * crate::generic::mm::PAGE_SIZE,
                ),
                CapObject::Irq(iobj) => (iobj.lock().irq, 0, 0),
                CapObject::Profile(prio) => (0, *prio as u64, 0),
                _ => (0, 0, 0),
            };
            out.push(CapDesc {
                handle: CapHandle(h),
                cap_type: entry.object.cap_type(),
                _pad: [0; 3],
                rights: entry.rights,
                irq,
                base_addr,
                size,
            });
        }
        out
    }

    pub fn cleanup(&mut self, caller_box: Option<Arc<IrqSpinLock<Answerbox>>>) {
        for entry in self.entries.values_mut() {
            if entry.published {
                entry.published = false;
                if let CapObject::Phone(p) = &entry.object {
                    let _ = p.lock().hangup(caller_box.clone());
                }
            }
        }
        self.entries.clear();
    }
}

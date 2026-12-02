//! ELF64 Binary Loader for QuarkOS User Tasks.

extern crate alloc;

use core::sync::atomic::{AtomicU64, Ordering};
use quark_abi::mm::AreaFlags;
use quark_abi::{Errno, TaskId, VirtAddr};
use crate::generic::mm::{AddressSpace, PAGE_SIZE};
use crate::hal::{CpuHal, CurrentCpu, CurrentMmu, MmuHal};

/// Base of the 1 MiB ASLR window for primary ELF user stacks (leaves 0x400000..ELF and >=0x1000000 free).
pub const USER_STACK_WINDOW_BASE: usize = 0x00EE_0000;
pub const USER_STACK_ASLR_PAGES: usize = 256;
pub const USER_STACK_SIZE: usize = 64 * 1024;

static ASLR_ENTROPY_SEQ: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);

/// Computes a randomized page-aligned `(guard_base, stack_base, stack_top)` layout using
/// `monotonic_ns ^ task_id` mixed with a monotonic sequence counter via xorshift64.
pub fn compute_user_stack_layout(task_id: TaskId) -> (usize, usize, usize) {
    let hw = CurrentCpu::hw_random_u64().unwrap_or(0);
    let uptime = CurrentCpu::monotonic_ns();
    let seq = ASLR_ENTROPY_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut x = hw ^ uptime ^ task_id.as_u64().rotate_left(17) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    if x == 0 {
        x = 0x517C_C1B7_2722_0A95;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    let page_off = ((x >> 16) as usize) % USER_STACK_ASLR_PAGES;
    let guard_base = USER_STACK_WINDOW_BASE + page_off * PAGE_SIZE;
    let stack_base = guard_base + PAGE_SIZE;
    let stack_top = stack_base + USER_STACK_SIZE - 16;
    (guard_base, stack_base, stack_top)
}

pub struct ElfBinary<'a> {
    pub data: &'a [u8],
    pub entry: VirtAddr,
}

#[inline]
fn read_u16_le(data: &[u8], offset: usize) -> Result<u16, Errno> {
    let end = offset.checked_add(2).ok_or(Errno::EInval)?;
    let s = data.get(offset..end).ok_or(Errno::EInval)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn read_u32_le(data: &[u8], offset: usize) -> Result<u32, Errno> {
    let end = offset.checked_add(4).ok_or(Errno::EInval)?;
    let s = data.get(offset..end).ok_or(Errno::EInval)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_u64_le(data: &[u8], offset: usize) -> Result<u64, Errno> {
    let end = offset.checked_add(8).ok_or(Errno::EInval)?;
    let s = data.get(offset..end).ok_or(Errno::EInval)?;
    Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

impl<'a> ElfBinary<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, Errno> {
        if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[4] != 2 || data[5] != 1 {
            return Err(Errno::EInval);
        }
        let e_machine = read_u16_le(data, 18)?;
        #[cfg(target_arch = "aarch64")]
        let expected_machine = quark_abi::arch::arm64::ELF_MACHINE;
        #[cfg(target_arch = "riscv64")]
        let expected_machine = quark_abi::arch::riscv64::ELF_MACHINE;
        #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
        let expected_machine = 0u16;
        if e_machine != expected_machine {
            return Err(Errno::EInval);
        }

        let phoff = read_u64_le(data, 32)? as usize;
        let phentsize = read_u16_le(data, 54)? as usize;
        let phnum = read_u16_le(data, 56)? as usize;
        if phnum > 64 || (phnum > 0 && phentsize < 56) {
            return Err(Errno::EInval);
        }
        let ph_bytes = phnum.checked_mul(phentsize).ok_or(Errno::EInval)?;
        let ph_end = phoff.checked_add(ph_bytes).ok_or(Errno::EInval)?;
        if ph_end > data.len() {
            return Err(Errno::EInval);
        }

        let entry = read_u64_le(data, 24)? as usize;
        Ok(Self {
            data,
            entry: VirtAddr::new(entry),
        })
    }

    /// Maps all `PT_LOAD` segments and a randomized 64KB user stack, copies ELF bytes, and flushes I-cache.
    pub fn load_elf(&self, as_space: &mut AddressSpace, task_id: TaskId) -> Result<(VirtAddr, VirtAddr), Errno> {
        let phoff = read_u64_le(self.data, 32)? as usize;
        let phentsize = read_u16_le(self.data, 54)? as usize;
        let phnum = read_u16_le(self.data, 56)? as usize;
        if phnum > 64 || (phnum > 0 && phentsize < 56) {
            return Err(Errno::EInval);
        }

        for i in 0..phnum {
            let off = i
                .checked_mul(phentsize)
                .and_then(|d| phoff.checked_add(d))
                .ok_or(Errno::EInval)?;
            let off_end = off.checked_add(56).ok_or(Errno::EInval)?;
            if off_end > self.data.len() {
                return Err(Errno::EInval);
            }
            let p_type = read_u32_le(self.data, off)?;
            if p_type != 1 {
                continue;
            }
            let p_flags = read_u32_le(self.data, off + 4)?;
            let p_offset = read_u64_le(self.data, off + 8)? as usize;
            let p_vaddr = read_u64_le(self.data, off + 16)? as usize;
            let p_filesz = read_u64_le(self.data, off + 32)? as usize;
            let p_memsz = read_u64_le(self.data, off + 40)? as usize;

            if p_filesz > p_memsz {
                return Err(Errno::EInval);
            }
            if p_memsz == 0 {
                continue;
            }
            let file_end = p_offset.checked_add(p_filesz).ok_or(Errno::EInval)?;
            if file_end > self.data.len() {
                return Err(Errno::EInval);
            }
            let _ = p_vaddr.checked_add(p_memsz).ok_or(Errno::EInval)?;

            if (p_flags & 2) != 0 && (p_flags & 1) != 0 {
                return Err(Errno::EInval);
            }
            let mut flags = AreaFlags::USER | AreaFlags::READ;
            if (p_flags & 2) != 0 { flags |= AreaFlags::WRITE; }
            if (p_flags & 1) != 0 { flags |= AreaFlags::EXEC; }
            as_space.map_segment_range(VirtAddr::new(p_vaddr), p_memsz, flags)?;

            let mut copied = 0usize;
            while copied < p_filesz {
                let va = p_vaddr + copied;
                let page_off = va & (PAGE_SIZE - 1);
                let chunk = (p_filesz - copied).min(PAGE_SIZE - page_off);
                let pa = CurrentMmu::translate_user_page(as_space.root_pt, VirtAddr::new(va & !(PAGE_SIZE - 1)))
                    .ok_or(Errno::EBadMem)?;
                // SAFETY: `pa` is a newly allocated 4KB RAM frame accessed via kernel direct map
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.data.as_ptr().add(p_offset + copied),
                        (crate::hal::phys_to_virt(pa.as_u64()) + page_off) as *mut u8,
                        chunk,
                    );
                }
                if flags.contains(AreaFlags::EXEC) {
                    CurrentMmu::flush_icache_range(pa.offset(page_off as u64), chunk);
                }
                copied += chunk;
            }
        }

        let (guard_base, stack_base, stack_top) = compute_user_stack_layout(task_id);
        as_space.map_user_stack(
            VirtAddr::new(guard_base),
            VirtAddr::new(stack_base),
            USER_STACK_SIZE,
        )?;
        as_space.validate_range(self.entry.as_usize(), 4, AreaFlags::EXEC | AreaFlags::USER)?;

        Ok((self.entry, VirtAddr::new(stack_top)))
    }

    #[inline]
    pub fn load_into_as(&self, as_space: &mut AddressSpace) -> Result<(VirtAddr, VirtAddr), Errno> {
        self.load_elf(as_space, TaskId::new(0))
    }
}

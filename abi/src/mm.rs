//! QuarkOS Address Space Area and Page permission flags.

use crate::types::VirtAddr;

pub const PAGE_SIZE_4K: usize = 4096;
pub const PAGE_SIZE_2M: usize = 2 * 1024 * 1024;
pub const PAGE_SIZE_1G: usize = 1024 * 1024 * 1024;

/// Address Space Area Permission Flags.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct AreaFlags(pub u32);

impl AreaFlags {
    pub const READ: Self = Self(0x01);
    pub const WRITE: Self = Self(0x02);
    pub const EXEC: Self = Self(0x04);
    pub const CACHEABLE: Self = Self(0x08);
    pub const GUARD: Self = Self(0x10);
    pub const LATE_RESERVE: Self = Self(0x20);
    pub const USER: Self = Self(0x40);
    pub const DEVICE: Self = Self(0x80);
    pub const HUGE_2M: Self = Self(0x100);
    pub const DMA_CONTIGUOUS: Self = Self(0x200);
    pub const WRITE_COMBINE: Self = Self(1 << 10);
    pub const EMPTY: Self = Self(0);

    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & 0x7FF)
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }
}

impl core::ops::BitOr for AreaFlags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl core::ops::BitOrAssign for AreaFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl core::ops::BitAnd for AreaFlags {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

/// Information about an address space area exported to uspace.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct AsAreaInfo {
    pub start_addr: VirtAddr,
    pub size: usize,
    pub flags: AreaFlags,
    pub _pad0: u32,
}

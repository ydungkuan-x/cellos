//! Capability primitives and access rights (`QuarkOS` ABI).

pub use crate::types::CapHandle;

/// Type of kernel object managed via capabilities.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CapType {
    #[default]
    Nil = 0,
    Phone = 1,
    Irq = 2,
    Frame = 3,
    Task = 4,
    Thread = 5,
    AsArea = 6,
    Mmio = 7,
    Dma = 8,
    Spawn = 9,
    Sysinfo = 10,
    DmaPin = 11,
    Profile = 12,
}

/// Bitflags representing permissions on capabilities.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct CapRights(pub u32);

impl CapRights {
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);
    pub const TRANSFER: Self = Self(1 << 3);
    pub const GRANT: Self = Self(1 << 4);
    pub const MAP: Self = Self(1 << 5);
    pub const IRQ: Self = Self(1 << 6);
    pub const SPAWN: Self = Self(1 << 7);
    pub const DELEGATE: Self = Self(1 << 8);
    pub const ALL: Self = Self(0x1FF);

    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & 0x1FF)
    }

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl core::ops::BitOr for CapRights {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl core::ops::BitOrAssign for CapRights {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl core::ops::BitAnd for CapRights {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

pub const CAP_NIL: CapHandle = CapHandle(0);
pub const PHONE_NS: CapHandle = CapHandle(1);

/// Structured capability descriptor returned by `SyscallId::CapList`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct CapDesc {
    pub handle: CapHandle,
    pub cap_type: CapType,
    pub _pad: [u8; 3],
    pub rights: CapRights,
    pub irq: u32,
    pub base_addr: u64,
    pub size: usize,
}

/// Capability transfer entry passed in `TaskSpawnReq::grants_ptr`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct CapTransfer {
    pub src_handle: CapHandle,
    pub rights: CapRights,
}

/// Structured request passed by `init` (holding `CapType::Spawn`) to `SYS_TASK_SPAWN`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct TaskSpawnReq {
    pub name_ptr: usize,
    pub name_len: usize,
    pub grants_ptr: usize,
    pub grants_count: usize,
    pub spawn_cap: CapHandle,
    pub _pad: u32,
}

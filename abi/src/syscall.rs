//! QuarkOS System Call numbers and structured arguments.
//!
//! Compact, zero-stub ABI containing strictly implemented syscalls (`0..=38`).

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[repr(usize)]
pub enum SyscallId {
    #[default]
    Kio = 0,
    Reboot = 1,

    ThreadCreate = 2,
    ThreadExit = 3,
    ThreadGetId = 4,
    ThreadUsleep = 5,

    TaskGetId = 6,
    TaskSetName = 7,
    TaskKill = 8,
    TaskExit = 9,
    TaskSpawn = 10,

    AsAreaCreate = 11,
    AsAreaChangeFlags = 12,
    AsAreaDestroy = 13,

    IpcCall = 14,
    IpcAnswer = 15,
    IpcForward = 16,
    IpcWait = 17,
    IpcHangup = 18,
    IrqAck = 19,

    CapGrant = 20,
    CapRevoke = 21,

    MmioMap = 22,
    MmioUnmap = 23,
    DmaAlloc = 24,
    DmaFree = 25,

    IrqSubscribe = 26,
    IrqUnsubscribe = 27,

    InitrdModName = 28,
    SysinfoGetValue = 29,
    CapList = 30,
    SysinfoGetData = 31,

    ClockMonotonic = 32,
    FutexWait = 33,
    FutexWake = 34,
    ThreadSetPriority = 35,
    DmaPin = 36,
    DmaUnpin = 37,
    ThreadSetProfile = 38,

    Unknown = usize::MAX,
}

pub const SYS_THREAD_SET_PROFILE: usize = SyscallId::ThreadSetProfile as usize;

impl SyscallId {
    pub const fn from_usize(num: usize) -> Option<Self> {
        match num {
            0 => Some(Self::Kio),
            1 => Some(Self::Reboot),
            2 => Some(Self::ThreadCreate),
            3 => Some(Self::ThreadExit),
            4 => Some(Self::ThreadGetId),
            5 => Some(Self::ThreadUsleep),
            6 => Some(Self::TaskGetId),
            7 => Some(Self::TaskSetName),
            8 => Some(Self::TaskKill),
            9 => Some(Self::TaskExit),
            10 => Some(Self::TaskSpawn),
            11 => Some(Self::AsAreaCreate),
            12 => Some(Self::AsAreaChangeFlags),
            13 => Some(Self::AsAreaDestroy),
            14 => Some(Self::IpcCall),
            15 => Some(Self::IpcAnswer),
            16 => Some(Self::IpcForward),
            17 => Some(Self::IpcWait),
            18 => Some(Self::IpcHangup),
            19 => Some(Self::IrqAck),
            20 => Some(Self::CapGrant),
            21 => Some(Self::CapRevoke),
            22 => Some(Self::MmioMap),
            23 => Some(Self::MmioUnmap),
            24 => Some(Self::DmaAlloc),
            25 => Some(Self::DmaFree),
            26 => Some(Self::IrqSubscribe),
            27 => Some(Self::IrqUnsubscribe),
            28 => Some(Self::InitrdModName),
            29 => Some(Self::SysinfoGetValue),
            30 => Some(Self::CapList),
            31 => Some(Self::SysinfoGetData),
            32 => Some(Self::ClockMonotonic),
            33 => Some(Self::FutexWait),
            34 => Some(Self::FutexWake),
            35 => Some(Self::ThreadSetPriority),
            36 => Some(Self::DmaPin),
            37 => Some(Self::DmaUnpin),
            38 => Some(Self::ThreadSetProfile),
            _ => None,
        }
    }
}

/// Architecture-independent structure for storing syscall arguments (up to 6 words).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct SyscallArgs {
    pub id: SyscallId,
    pub args: [usize; 6],
}

impl SyscallArgs {
    pub const fn new(id: SyscallId) -> Self {
        Self {
            id,
            args: [0; 6],
        }
    }
}

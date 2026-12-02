//! Integration and Unit Tests for QuarkOS ABI.

use quark_abi::arch::{arm64, riscv64};
use quark_abi::boot::{BootInfo, FramebufferInfo, MemMap, MemType, MemZone, TaskMap, UTask, BOOTINFO_MAGIC};
use quark_abi::cap::{CapDesc, CapRights, CapTransfer, CapType, TaskSpawnReq, CAP_NIL, PHONE_NS};
use quark_abi::ddi::{
    DeviceKind, DmaAllocReq, DmaAllocResp, DmaPinReq, DmaSgEntry, IrqCmd, IrqCmdType, IrqCode,
    IrqRegisterReq, MmioRange, PhysMapReq, SysinfoDevice,
};
use quark_abi::errno::Errno;
use quark_abi::ipc::{
    IpcAnswer, IpcCall, IpcData, DATA_XFER_LIMIT, IPC_CALL_ANSWERED, IPC_CALL_ATTACH_CAP,
    IPC_CALL_AUTO_REPLY, IPC_CALL_DISCARD_ANSWER, IPC_CALL_FORWARDED, IPC_CALL_LEN,
    IPC_CALL_NOTIF, IPC_M_CONNECT_ME_TO, IPC_M_CONNECT_TO_ME, IPC_M_DATA_READ, IPC_M_DATA_WRITE,
    IPC_M_PHONE_HUNGUP, IPC_M_SHARE_IN, IPC_M_SHARE_OUT, IPC_M_TASK_CRASHED,
};
use quark_abi::mm::{AreaFlags, AsAreaInfo, PAGE_SIZE_1G, PAGE_SIZE_2M, PAGE_SIZE_4K};
use quark_abi::syscall::{SyscallArgs, SyscallId, SYS_THREAD_SET_PROFILE};
use quark_abi::types::{Asid, CapHandle, PhysAddr, TaskId, ThreadId, VirtAddr};

#[test]
fn test_newtype_sizes_and_alignments() {
    assert_eq!(core::mem::size_of::<PhysAddr>(), 8);
    assert_eq!(core::mem::align_of::<PhysAddr>(), 8);

    assert_eq!(core::mem::size_of::<VirtAddr>(), core::mem::size_of::<usize>());
    assert_eq!(core::mem::align_of::<VirtAddr>(), core::mem::align_of::<usize>());

    assert_eq!(core::mem::size_of::<CapHandle>(), 4);
    assert_eq!(core::mem::align_of::<CapHandle>(), 4);

    assert_eq!(core::mem::size_of::<TaskId>(), 8);
    assert_eq!(core::mem::align_of::<TaskId>(), 8);

    assert_eq!(core::mem::size_of::<ThreadId>(), 8);
    assert_eq!(core::mem::align_of::<ThreadId>(), 8);

    assert_eq!(core::mem::size_of::<Asid>(), 2);
    assert_eq!(core::mem::align_of::<Asid>(), 2);
}

#[test]
fn test_errno_conversions_and_strings() {
    assert_eq!(Errno::EOk.as_i32(), 0);
    assert_eq!(Errno::ENoEnt.as_i32(), 1);
    assert_eq!(Errno::ENoMem.as_i32(), 2);
    assert_eq!(Errno::EAgain.as_i32(), 36);
    assert_eq!(Errno::EConnReset.as_i32(), 115);

    assert_eq!(Errno::from_i32(0), Errno::EOk);
    assert_eq!(Errno::from_i32(1), Errno::ENoEnt);
    assert_eq!(Errno::from_i32(2), Errno::ENoMem);
    assert_eq!(Errno::from_i32(36), Errno::EAgain);
    assert_eq!(Errno::from_i32(115), Errno::EConnReset);
    assert_eq!(Errno::from_i32(-999), Errno::Unknown);

    assert_eq!(Errno::EOk.as_str(), "No error");
    assert_eq!(Errno::ENoEnt.as_str(), "No such entry");
    assert_eq!(Errno::ENoMem.as_str(), "Not enough memory");
}

#[test]
fn test_syscall_id_mapping() {
    let expected = [
        (0usize, SyscallId::Kio),
        (1, SyscallId::Reboot),
        (2, SyscallId::ThreadCreate),
        (3, SyscallId::ThreadExit),
        (4, SyscallId::ThreadGetId),
        (5, SyscallId::ThreadUsleep),
        (6, SyscallId::TaskGetId),
        (7, SyscallId::TaskSetName),
        (8, SyscallId::TaskKill),
        (9, SyscallId::TaskExit),
        (10, SyscallId::TaskSpawn),
        (11, SyscallId::AsAreaCreate),
        (12, SyscallId::AsAreaChangeFlags),
        (13, SyscallId::AsAreaDestroy),
        (14, SyscallId::IpcCall),
        (15, SyscallId::IpcAnswer),
        (16, SyscallId::IpcForward),
        (17, SyscallId::IpcWait),
        (18, SyscallId::IpcHangup),
        (19, SyscallId::IrqAck),
        (20, SyscallId::CapGrant),
        (21, SyscallId::CapRevoke),
        (22, SyscallId::MmioMap),
        (23, SyscallId::MmioUnmap),
        (24, SyscallId::DmaAlloc),
        (25, SyscallId::DmaFree),
        (26, SyscallId::IrqSubscribe),
        (27, SyscallId::IrqUnsubscribe),
        (28, SyscallId::InitrdModName),
        (29, SyscallId::SysinfoGetValue),
        (30, SyscallId::CapList),
        (31, SyscallId::SysinfoGetData),
        (32, SyscallId::ClockMonotonic),
        (33, SyscallId::FutexWait),
        (34, SyscallId::FutexWake),
        (35, SyscallId::ThreadSetPriority),
        (36, SyscallId::DmaPin),
        (37, SyscallId::DmaUnpin),
        (38, SyscallId::ThreadSetProfile),
    ];
    for (num, id) in expected {
        assert_eq!(id as usize, num);
        assert_eq!(SyscallId::from_usize(num), Some(id));
    }
    assert_eq!(SYS_THREAD_SET_PROFILE, 38);
    assert_eq!(SyscallId::from_usize(39), None);
    assert_eq!(SyscallId::from_usize(60), None);

    let mut args = SyscallArgs::new(SyscallId::Kio);
    args.args[0] = 65; // 'A'
    assert_eq!(args.id, SyscallId::Kio);
    assert_eq!(args.args[0], 65);
}

#[test]
fn test_address_alignment_and_helpers() {
    let p = PhysAddr::new(0x1005);
    assert!(!p.is_aligned(4096));
    assert_eq!(p.align_down(4096), PhysAddr::new(0x1000));
    assert_eq!(p.align_up(4096), PhysAddr::new(0x2000));
    assert_eq!(p.offset(0x10), PhysAddr::new(0x1015));

    let v = VirtAddr::new(0x8000_1000);
    assert!(v.is_aligned(4096));
    assert_eq!(v.as_usize(), 0x8000_1000);
}

#[test]
fn test_ipc_structures_and_methods() {
    assert_eq!(IPC_CALL_LEN, 6);
    assert_eq!(IPC_M_PHONE_HUNGUP, 0);
    assert_eq!(IPC_M_CONNECT_ME_TO, 2);
    assert_eq!(IPC_M_TASK_CRASHED, 0x0009);

    let mut data = IpcData::new();
    data.set_imethod(1234);
    data.set_arg1(42);
    data.set_arg2(84);
    assert_eq!(data.imethod(), 1234);
    assert_eq!(data.arg1(), 42);
    assert_eq!(data.arg2(), 84);

    data.set_retval(Errno::ENoMem);
    assert_eq!(data.retval(), Errno::ENoMem);

    let call = IpcCall::new(IPC_M_CONNECT_ME_TO);
    assert_eq!(call.method, 2);

    let answer = IpcAnswer {
        retval: Errno::EOk,
        _pad0: 0,
        args: [1, 2, 3, 4, 5],
    };
    assert_eq!(answer.retval, Errno::EOk);
}

#[test]
fn test_cap_and_area_flags() {
    assert_eq!(CAP_NIL, CapHandle(0));
    assert_eq!(PHONE_NS, CapHandle(1));
    assert_eq!(CapType::Phone as u8, 1);
    assert_eq!(CapType::Irq as u8, 2);
    assert_eq!(CapType::Mmio as u8, 7);
    assert_eq!(CapType::Dma as u8, 8);
    assert_eq!(CapType::Spawn as u8, 9);
    assert_eq!(CapType::Sysinfo as u8, 10);
    assert_eq!(CapType::DmaPin as u8, 11);
    assert_eq!(CapType::Profile as u8, 12);

    let rights = CapRights::READ | CapRights::WRITE | CapRights::MAP | CapRights::IRQ | CapRights::DELEGATE;
    assert!(rights.contains(CapRights::READ));
    assert!(rights.contains(CapRights::MAP));
    assert!(rights.contains(CapRights::IRQ));
    assert!(rights.contains(CapRights::DELEGATE));
    assert!(!rights.contains(CapRights::EXEC));
    assert!(!rights.contains(CapRights::SPAWN));

    assert_eq!(core::mem::align_of::<CapDesc>(), 8);
    assert_eq!(core::mem::size_of::<CapDesc>(), 32);
    assert_eq!(core::mem::size_of::<CapTransfer>(), 8);
    assert_eq!(core::mem::align_of::<TaskSpawnReq>(), 8);
    assert_eq!(core::mem::size_of::<TaskSpawnReq>(), 40);

    let desc = CapDesc {
        handle: CapHandle(7),
        cap_type: CapType::Mmio,
        _pad: [0; 3],
        rights: CapRights::MAP | CapRights::DELEGATE,
        irq: 0,
        base_addr: 0x0900_0000,
        size: 4096,
    };
    assert_eq!(desc.cap_type, CapType::Mmio);

    assert_eq!(PAGE_SIZE_4K, 4096);
    assert_eq!(PAGE_SIZE_2M, 2 * 1024 * 1024);
    assert_eq!(PAGE_SIZE_1G, 1024 * 1024 * 1024);

    let flags = AreaFlags::READ | AreaFlags::HUGE_2M | AreaFlags::DMA_CONTIGUOUS | AreaFlags::WRITE_COMBINE;
    assert!(flags.contains(AreaFlags::READ));
    assert!(flags.contains(AreaFlags::HUGE_2M));
    assert!(flags.contains(AreaFlags::DMA_CONTIGUOUS));
    assert!(flags.contains(AreaFlags::WRITE_COMBINE));
    assert_eq!(AreaFlags::WRITE_COMBINE.bits(), 1 << 10);
    assert!(AreaFlags::from_bits_truncate(flags.bits()).contains(AreaFlags::WRITE_COMBINE));
    assert_eq!((flags & AreaFlags::READ).bits(), 0x01);

    let area = AsAreaInfo {
        start_addr: VirtAddr::new(0x1000),
        size: 0x2000,
        flags: AreaFlags::READ,
        _pad0: 0,
    };
    assert_eq!(area.size, 0x2000);
}

#[test]
fn test_ddi_structures() {
    assert_eq!(IrqCmdType::CmdPioRead8 as u32, 1);
    assert_eq!(IrqCmdType::CmdDecline as u32, 14);
    assert_eq!(DeviceKind::Uart as u32, 1);
    assert_eq!(DeviceKind::FwCfg as u32, 2);
    assert_eq!(DeviceKind::VirtioInput as u32, 3);

    let cmd = IrqCmd {
        cmd: IrqCmdType::CmdPioRead32 as u32,
        _pad0: 0,
        addr: PhysAddr::new(0x1000),
        value: 0,
        _pad1: 0,
        srcarg: 0,
        dstarg: 1,
    };
    assert_eq!(cmd.cmd, 3);

    let code = IrqCode {
        rangecount: 1,
        cmdcount: 2,
    };
    assert_eq!(code.cmdcount, 2);

    let mmio = MmioRange {
        paddr: PhysAddr::new(0x1000_0000),
        vaddr: VirtAddr::new(0x2000_0000),
        size: 0x1000,
        flags: 0,
        _pad0: 0,
    };
    assert_eq!(mmio.size, 0x1000);

    // Structured ABI layout & alignment checks
    assert_eq!(core::mem::align_of::<SysinfoDevice>(), 8);
    assert_eq!(core::mem::size_of::<SysinfoDevice>(), 80);
    assert_eq!(core::mem::align_of::<PhysMapReq>(), 8);
    assert_eq!(core::mem::size_of::<PhysMapReq>(), 24);
    assert_eq!(core::mem::align_of::<DmaAllocReq>(), core::mem::align_of::<usize>());
    assert_eq!(core::mem::size_of::<DmaAllocReq>(), 24);
    assert_eq!(core::mem::align_of::<DmaAllocResp>(), 8);
    assert_eq!(core::mem::size_of::<DmaAllocResp>(), 24);
    assert_eq!(core::mem::align_of::<DmaSgEntry>(), 8);
    assert_eq!(core::mem::size_of::<DmaSgEntry>(), 16);
    assert_eq!(core::mem::align_of::<DmaPinReq>(), 8);
    assert_eq!(core::mem::size_of::<DmaPinReq>(), 40);
    assert_eq!(core::mem::align_of::<IrqRegisterReq>(), core::mem::align_of::<usize>());
    assert_eq!(core::mem::size_of::<IrqRegisterReq>(), 24);

    let mut dev = SysinfoDevice {
        kind: DeviceKind::Uart,
        irq: 33,
        mmio_base: 0x0900_0000,
        mmio_size: 0x1000,
        flags: 1,
        _pad0: 0,
        compatible: [0; 48],
    };
    dev.compatible[..9].copy_from_slice(b"arm,pl011");
    assert_eq!(dev.compatible_str(), "arm,pl011");

    let phys_req = PhysMapReq {
        phys_addr: 0x0900_0000,
        size: PAGE_SIZE_4K,
        flags: AreaFlags::DEVICE.bits(),
        cap_handle: CapHandle(3),
    };
    assert_eq!(phys_req.cap_handle, CapHandle(3));

    let dma_req = DmaAllocReq {
        size: PAGE_SIZE_2M,
        align: PAGE_SIZE_2M,
        cap_handle: CapHandle(4),
        _pad0: 0,
    };
    let dma_resp = DmaAllocResp {
        virt_addr: 0x0400_0000,
        phys_addr: 0x5fa0_0000,
        size: dma_req.size,
    };
    assert_eq!(dma_resp.size, PAGE_SIZE_2M);

    let irq_req = IrqRegisterReq {
        irq: 33,
        _pad0: 0,
        badge: 0x10,
        cap_handle: CapHandle(5),
        _pad1: 0,
    };
    assert_eq!(irq_req.irq, 33);
}

#[test]
fn test_zero_implicit_padding_syscall_structs() {
    use core::mem::size_of;

    assert_eq!(
        size_of::<[usize; IPC_CALL_LEN]>()
            + size_of::<TaskId>()
            + size_of::<u32>()
            + size_of::<u32>()
            + size_of::<usize>()
            + size_of::<usize>()
            + size_of::<CapHandle>()
            + size_of::<u32>(),
        size_of::<IpcData>()
    );
    assert_eq!(
        size_of::<Errno>() + size_of::<u32>() + size_of::<[usize; 5]>(),
        size_of::<IpcAnswer>()
    );
    assert_eq!(
        size_of::<usize>() + size_of::<[usize; 5]>() + size_of::<usize>(),
        size_of::<IpcCall>()
    );
    assert_eq!(
        size_of::<DeviceKind>()
            + size_of::<u32>()
            + size_of::<u64>()
            + size_of::<u64>()
            + size_of::<u32>()
            + size_of::<u32>()
            + size_of::<[u8; 48]>(),
        size_of::<SysinfoDevice>()
    );
    assert_eq!(
        size_of::<u64>() + size_of::<usize>() + size_of::<u32>() + size_of::<CapHandle>(),
        size_of::<PhysMapReq>()
    );
    assert_eq!(
        size_of::<usize>() + size_of::<usize>() + size_of::<CapHandle>() + size_of::<u32>(),
        size_of::<DmaAllocReq>()
    );
    assert_eq!(
        size_of::<usize>() + size_of::<u64>() + size_of::<usize>(),
        size_of::<DmaAllocResp>()
    );
    assert_eq!(size_of::<u64>() + size_of::<usize>(), size_of::<DmaSgEntry>());
    assert_eq!(
        size_of::<usize>() * 4 + size_of::<CapHandle>() * 2,
        size_of::<DmaPinReq>()
    );
    assert_eq!(
        size_of::<u32>() * 2 + size_of::<usize>() + size_of::<CapHandle>() + size_of::<u32>(),
        size_of::<IrqRegisterReq>()
    );
    assert_eq!(
        size_of::<u32>() * 2 + size_of::<PhysAddr>() + size_of::<u32>() * 2 + size_of::<usize>() * 2,
        size_of::<IrqCmd>()
    );
    assert_eq!(size_of::<usize>() * 2, size_of::<IrqCode>());
    assert_eq!(
        size_of::<PhysAddr>() + size_of::<VirtAddr>() + size_of::<usize>() + size_of::<u32>() * 2,
        size_of::<MmioRange>()
    );
    assert_eq!(
        size_of::<VirtAddr>() + size_of::<usize>() + size_of::<AreaFlags>() + size_of::<u32>(),
        size_of::<AsAreaInfo>()
    );
    assert_eq!(
        size_of::<CapHandle>()
            + size_of::<CapType>()
            + size_of::<[u8; 3]>()
            + size_of::<CapRights>()
            + size_of::<u32>()
            + size_of::<u64>()
            + size_of::<usize>(),
        size_of::<CapDesc>()
    );
    assert_eq!(size_of::<CapHandle>() + size_of::<CapRights>(), size_of::<CapTransfer>());
    assert_eq!(
        size_of::<usize>() * 4 + size_of::<CapHandle>() + size_of::<u32>(),
        size_of::<TaskSpawnReq>()
    );
}

#[test]
fn test_bootinfo_layout_and_magic() {
    assert!(core::mem::size_of::<MemMap>() > 0);
    assert!(core::mem::size_of::<TaskMap>() > 0);
    let mut boot = BootInfo::default();
    assert_eq!(boot.magic, BOOTINFO_MAGIC);
    assert_eq!(boot.taskmap.cnt, 0);
    assert_eq!(boot.memmap.cnt, 0);

    boot.memmap.cnt = 1;
    boot.memmap.zones[0] = MemZone {
        mem_type: MemType::Available,
        start: PhysAddr::new(0x4000_0000),
        size: 0x1000_0000,
    };
    assert_eq!(boot.memmap.zones[0].mem_type, MemType::Available);

    boot.taskmap.cnt = 1;
    boot.taskmap.tasks[0] = UTask {
        addr: PhysAddr::new(0x4100_0000),
        size: 0x20000,
        name: [0; 32],
    };
    assert_eq!(boot.taskmap.tasks[0].size, 0x20000);

    boot.framebuffer = FramebufferInfo {
        paddr: PhysAddr::new(0x5000_0000),
        width: 1024,
        height: 768,
        pitch: 4096,
        bpp: 32,
    };
    assert_eq!(boot.framebuffer.width, 1024);
}

#[test]
fn test_arch_constants() {
    assert_eq!(quark_abi::QUARK_ABI_VERSION, 0x0001_0000);
    assert_eq!(arm64::PAGE_SIZE, 4096);
    assert_eq!(arm64::ELF_MACHINE, 183);

    assert_eq!(riscv64::PAGE_SIZE, 4096);
    assert_eq!(riscv64::ELF_MACHINE, 243);
}

#[test]
fn test_phase3_ipc_flags_and_repr_c_layouts() {
    use core::mem::{align_of, size_of};

    let flags = [
        IPC_CALL_ANSWERED,
        IPC_CALL_DISCARD_ANSWER,
        IPC_CALL_FORWARDED,
        IPC_CALL_NOTIF,
        IPC_CALL_AUTO_REPLY,
        IPC_CALL_ATTACH_CAP,
    ];
    let mut seen = 0u32;
    for f in flags {
        assert!(f.is_power_of_two(), "IPC_CALL_* flag {:#x} must be single bit", f);
        assert_eq!(seen & f, 0, "duplicate bit in IPC_CALL_* flags");
        seen |= f;
    }
    assert_eq!(IPC_CALL_ATTACH_CAP, 1 << 5);
    assert_eq!(DATA_XFER_LIMIT, 64 * 1024);
    assert_eq!(IPC_M_CONNECT_TO_ME, 1);
    assert_eq!(IPC_M_DATA_READ, 3);
    assert_eq!(IPC_M_DATA_WRITE, 4);
    assert_eq!(IPC_M_SHARE_IN, 5);
    assert_eq!(IPC_M_SHARE_OUT, 6);
    assert_eq!(SyscallId::ThreadGetId as usize, 4);

    assert_eq!(align_of::<IpcCall>(), align_of::<usize>());
    assert_eq!(size_of::<IpcCall>(), size_of::<usize>() * 7);
    assert_eq!(align_of::<IpcAnswer>(), align_of::<usize>());
    assert_eq!(
        size_of::<Errno>() + size_of::<u32>() + size_of::<usize>() * 5,
        size_of::<IpcAnswer>()
    );
    assert_eq!(align_of::<IpcData>(), 8);
    assert_eq!(
        size_of::<[usize; IPC_CALL_LEN]>()
            + size_of::<TaskId>()
            + size_of::<u32>() * 2
            + size_of::<usize>() * 2
            + size_of::<CapHandle>()
            + size_of::<u32>(),
        size_of::<IpcData>()
    );
}

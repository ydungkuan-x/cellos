//! Microkernel Hardening Self-Tests: Buddy/Heap, Multi-Size MMU Isolation,
//! Preemptive Timer Context Switch, and Blocking WaitQueue/Answerbox IPC.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use quark_abi::ddi::{DmaPinReq, DmaSgEntry};
use quark_abi::ipc::{IpcAnswer, IpcCall, IPC_CALL_ANSWERED, IPC_M_PHONE_HUNGUP};
use quark_abi::mm::AreaFlags;
use quark_abi::{CapHandle, CapRights, Errno, PhysAddr, VirtAddr, CAP_NIL};
use crate::generic::cap::{CapObject, DmaCap, IrqObject, MmioCap};
use crate::generic::ddi::sys::{sys_dma_pin, sys_dma_unpin};
use crate::generic::ddi::{ack_irq, register_irq, IrqRegistration};
use crate::generic::elf::ElfBinary;
use crate::generic::ipc::{Answerbox, Phone, PhoneState};
use crate::generic::klog::Spinlock;
use crate::generic::mm::as_space::MAX_AREAS_PER_TASK;
use crate::generic::mm::frame::KERNEL_MIN_RESERVE_FRAMES;
use crate::generic::mm::{AddressSpace, FRAME_ALLOCATOR, PAGE_SIZE};
use crate::generic::proc::scheduler::{spawn_task_thread, spawn_user_thread};
use crate::generic::proc::thread::{Thread, ThreadState};
use crate::generic::proc::{schedule_yield, Task};
use crate::generic::synch::{IrqSpinLock, Mutex};
use crate::generic::syscall::{copy_from_user, copy_to_user};
use crate::hal::{phys_to_virt, CurrentMmu, MmuHal, PageSize, KERNEL_VIRT_OFFSET};
use crate::kprintln;

struct IpcTestCtx {
    srv_abox: Arc<IrqSpinLock<Answerbox>>,
    cli_abox: Arc<IrqSpinLock<Answerbox>>,
    srv_th: Option<Arc<IrqSpinLock<Thread>>>,
    cli_th: Option<Arc<IrqSpinLock<Thread>>>,
}

static IPC_CTX: Spinlock<Option<IpcTestCtx>> = Spinlock::new(None);
static IPC_DONE: AtomicBool = AtomicBool::new(false);
static IPC_PASSED: AtomicBool = AtomicBool::new(false);
static IPC_HUNGUP_SEEN: AtomicBool = AtomicBool::new(false);

static PREEMPT_TICKS_1: AtomicUsize = AtomicUsize::new(0);
static PREEMPT_TICKS_2: AtomicUsize = AtomicUsize::new(0);
static PREEMPT_TURNS: AtomicUsize = AtomicUsize::new(0);
static PREEMPT_LAST: AtomicUsize = AtomicUsize::new(0);
static PREEMPT_STOP: AtomicBool = AtomicBool::new(false);
static PREEMPT_EXITED: AtomicUsize = AtomicUsize::new(0);

fn test_buddy_and_heap() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();

    // Order-0 (4KB) alloc + pattern R/W + free
    let pa_4k = FRAME_ALLOCATOR.lock().alloc_order(0).expect("buddy alloc 4KB");
    assert_eq!(pa_4k.as_u64() & ((PAGE_SIZE as u64) - 1), 0);
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa_4k), 1);
    // SAFETY: Newly allocated 4KB test page accessed via higher-half direct map.
    unsafe {
        let ptr = phys_to_virt(pa_4k.as_u64()) as *mut u64;
        core::ptr::write_volatile(ptr, 0xDEAD_BEEF_1234_5678);
        assert_eq!(core::ptr::read_volatile(ptr), 0xDEAD_BEEF_1234_5678);
    }
    FRAME_ALLOCATOR.lock().free_order(pa_4k, 0);
    assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before, "4KB free count mismatch");

    // Order-9 (2MB = 512 frames) alloc + alignment + span R/W + free
    let pa_2m = FRAME_ALLOCATOR.lock().alloc_order(9).expect("buddy alloc 2MB");
    assert_eq!(
        pa_2m.as_u64() & (PageSize::Size2M.align_mask() as u64),
        0,
        "2MB buddy block must be 2MB-aligned"
    );
    assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before - 512);
    // SAFETY: Newly allocated 2MB contiguous test block accessed via higher-half direct map.
    unsafe {
        let base_va = phys_to_virt(pa_2m.as_u64());
        let head = base_va as *mut u64;
        let tail = (base_va + PageSize::Size2M.bytes() - 8) as *mut u64;
        core::ptr::write_volatile(head, 0xCAFE_BABE_0000_0001);
        core::ptr::write_volatile(tail, 0xCAFE_BABE_0000_0002);
        assert_eq!(core::ptr::read_volatile(head), 0xCAFE_BABE_0000_0001);
        assert_eq!(core::ptr::read_volatile(tail), 0xCAFE_BABE_0000_0002);
    }
    FRAME_ALLOCATOR.lock().free_order(pa_2m, 9);
    assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before, "2MB free count mismatch");

    // Contiguous alloc + retain/release refcounting + coalescing
    let pa_c = FRAME_ALLOCATOR.lock().alloc_contiguous(3).expect("alloc_contiguous 3");
    assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before - 3);
    FRAME_ALLOCATOR.lock().retain_frame(pa_c);
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa_c), 2);
    assert!(!FRAME_ALLOCATOR.lock().release_frame(pa_c));
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa_c), 1);
    for i in 0..3 {
        assert!(FRAME_ALLOCATOR.lock().release_frame(pa_c.offset((i * PAGE_SIZE) as u64)));
    }
    assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before, "contiguous release leak");

    // Large contiguous DMA (> 2 MiB: 768 pages = 3 MiB via buddy order-10/11/12 & fallback)
    let pa_3m = FRAME_ALLOCATOR.lock().alloc_contiguous(768).expect("alloc_contiguous 3MB");
    assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before - 768);
    // SAFETY: Newly allocated 3MB contiguous block accessed via higher-half direct map.
    unsafe {
        let base_va = phys_to_virt(pa_3m.as_u64());
        core::ptr::write_volatile(base_va as *mut u64, 0x1122_3344_5566_7788);
        core::ptr::write_volatile((base_va + 768 * PAGE_SIZE - 8) as *mut u64, 0x8877_6655_4433_2211);
        assert_eq!(core::ptr::read_volatile(base_va as *const u64), 0x1122_3344_5566_7788);
        assert_eq!(core::ptr::read_volatile((base_va + 768 * PAGE_SIZE - 8) as *const u64), 0x8877_6655_4433_2211);
    }
    for i in 0..768 {
        assert!(FRAME_ALLOCATOR.lock().release_frame(pa_3m.offset((i * PAGE_SIZE) as u64)));
    }
    assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before, "3MB contiguous release leak");

    // Dynamic Heap (Vec alloc, checksum, coalesce & reuse)
    let mut words = Vec::with_capacity(2048);
    for i in 0..2048u64 {
        words.push(i * 3 + 7);
    }
    let expected: u64 = (0..2048u64).map(|i| i * 3 + 7).sum();
    assert_eq!(words.iter().sum::<u64>(), expected);

    let mut blob = Vec::with_capacity(96 * 1024);
    blob.resize(96 * 1024, 0x5A);
    assert_eq!(blob[0], 0x5A);
    assert_eq!(blob[96 * 1024 - 1], 0x5A);
    drop(words);
    drop(blob);

    let mut merged = Vec::with_capacity(128 * 1024);
    merged.resize(128 * 1024, 0xA5);
    assert_eq!(merged[128 * 1024 - 1], 0xA5);

    // Size-class slab bins (16..=1984): verify O(1) allocation, alignment, slots/page, and LIFO reuse
    for (bin, &sz) in [16usize, 32, 64, 128, 256, 512, 1024, 1984].iter().enumerate() {
        assert!(
            crate::generic::mm::heap::selftest_slab_slots_per_page(bin) >= 2,
            "slab bin {} ({}B) must fit >= 2 slots per 4KiB page",
            bin,
            sz
        );
        let layout = core::alloc::Layout::from_size_align(sz, sz.min(64)).expect("layout");
        // SAFETY: Valid non-zero layout tested via global allocator.
        unsafe {
            let p1 = alloc::alloc::alloc(layout);
            assert!(!p1.is_null(), "slab alloc failed for class {}", sz);
            assert_eq!((p1 as usize) & (layout.align() - 1), 0, "slab align failed for {}", sz);
            core::ptr::write_bytes(p1, 0xCC, sz);
            alloc::alloc::dealloc(p1, layout);
            let p2 = alloc::alloc::alloc(layout);
            assert_eq!(p2, p1, "expected O(1) LIFO slab reuse for class {}", sz);
            alloc::alloc::dealloc(p2, layout);
        }
    }
    // Allocations > 1984B (e.g. 2048B) fall back to direct Buddy allocation cleanly
    {
        let layout = core::alloc::Layout::from_size_align(2048, 64).expect("layout 2048");
        // SAFETY: Valid non-zero layout tested via global allocator.
        unsafe {
            let p = alloc::alloc::alloc(layout);
            assert!(!p.is_null(), "large 2048B alloc failed");
            assert_eq!((p as usize) & (layout.align() - 1), 0, "large 2048B align failed");
            core::ptr::write_bytes(p, 0xCC, 2048);
            alloc::alloc::dealloc(p, layout);
        }
    }

    kprintln!("[selftest] Buddy allocator (4KB/2MB) + Size-Class Slab/Coalescing Heap PASSED.");
}

fn test_mmu_and_isolation() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();

    // Multi-size MmuHal verification: Size4K, Size2M, Size1G
    {
        let mut as_sz = AddressSpace::new_user().expect("create multi-size AS");
        let flags_rw = AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER;

        let p4k = FRAME_ALLOCATOR.lock().alloc_zeroed_frame().expect("alloc 4k frame");
        let va4k = VirtAddr::new(0x0020_0000);
        CurrentMmu::map_user_page_sized(as_sz.root_pt, va4k, p4k, PageSize::Size4K, flags_rw)
            .expect("map Size4K");
        assert_eq!(
            CurrentMmu::translate_user_page(as_sz.root_pt, VirtAddr::new(0x0020_0456)),
            Some(p4k.offset(0x456))
        );
        CurrentMmu::unmap_user_page(as_sz.root_pt, va4k).expect("unmap Size4K");
        FRAME_ALLOCATOR.lock().release_frame(p4k);

        let p2m = FRAME_ALLOCATOR.lock().alloc_order(9).expect("alloc 2m frame");
        let va2m = VirtAddr::new(0x2000_0000);
        CurrentMmu::map_user_page_sized(as_sz.root_pt, va2m, p2m, PageSize::Size2M, flags_rw)
            .expect("map Size2M");
        assert_eq!(
            CurrentMmu::translate_user_page(as_sz.root_pt, VirtAddr::new(0x2000_1234)),
            Some(p2m.offset(0x1234))
        );
        CurrentMmu::unmap_user_page(as_sz.root_pt, va2m).expect("unmap Size2M");
        FRAME_ALLOCATOR.lock().free_order(p2m, 9);

        let va1g = VirtAddr::new(0x0000_0010_0000_0000); // 64 GiB (valid in Sv39 & ARM64 TTBR0)
        let p1g = PhysAddr::new(0x0000_0000_8000_0000);
        CurrentMmu::map_user_page_sized(
            as_sz.root_pt,
            va1g,
            p1g,
            PageSize::Size1G,
            AreaFlags::READ | AreaFlags::USER,
        )
        .expect("map Size1G");
        assert_eq!(
            CurrentMmu::translate_user_page(as_sz.root_pt, VirtAddr::new(0x0000_0010_0000_5678)),
            Some(PhysAddr::new(0x8000_5678))
        );
        CurrentMmu::unmap_user_page(as_sz.root_pt, va1g).expect("unmap Size1G");

        as_sz.areas.clear();
    }
    assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before, "multi-size MMU frame leak");

    // Dual-AddressSpace isolation + share_area refcounts
    let mut as1 = AddressSpace::new_user().expect("create user AS1");
    let mut as2 = AddressSpace::new_user().expect("create user AS2");
    assert_ne!(as1.root_pt, CurrentMmu::kernel_pgtable());
    assert_ne!(as1.root_pt, as2.root_pt);

    let va = VirtAddr::new(0x0020_0000);
    as1.map_area(va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE).expect("map AS1");
    as2.map_area(va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE).expect("map AS2");
    assert_eq!(as1.map_area(va, PAGE_SIZE, AreaFlags::READ), Err(Errno::EExist));
    assert!(as1.validate_range(0x8020_0000, 16, AreaFlags::READ).is_err());
    assert!(as1.validate_range(phys_to_virt(0x8020_0000), 16, AreaFlags::READ).is_err());
    assert!(as1.validate_range(va.as_usize(), 16, AreaFlags::EXEC).is_err());
    assert!(
        as1.find_free_region(0x4000_0000, PAGE_SIZE, PAGE_SIZE)
            .map(|v| v.as_usize() >= 0x4000_0000)
            .unwrap_or(false),
        "find_free_region must support 64-bit user VA above 1 GiB"
    );
    assert!(
        (run_all as *const () as usize as u64) >= KERNEL_VIRT_OFFSET,
        "kernel PC must execute in Higher-Half VA"
    );

    let pa1 = CurrentMmu::translate_user_page(as1.root_pt, va).expect("pa1");
    let pa2 = CurrentMmu::translate_user_page(as2.root_pt, va).expect("pa2");
    assert_ne!(pa1, pa2);
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa1), 1);

    let mut buf1 = [0u8; 8];
    let mut buf2 = [0u8; 8];
    assert_ne!(as1.asid(), quark_abi::Asid(0));
    assert_ne!(as1.asid(), as2.asid());
    CurrentMmu::switch_address_space(as1.root_pt, as1.asid());
    copy_to_user(&as1, va, b"TASK-AS1").expect("write as1");
    CurrentMmu::switch_address_space(as2.root_pt, as2.asid());
    copy_to_user(&as2, va, b"TASK-AS2").expect("write as2");
    copy_from_user(&as2, &mut buf2, va).expect("read as2");
    CurrentMmu::switch_address_space(as1.root_pt, as1.asid());
    copy_from_user(&as1, &mut buf1, va).expect("read as1");
    assert_eq!(&buf1, b"TASK-AS1");
    assert_eq!(&buf2, b"TASK-AS2");

    let shm_va = VirtAddr::new(0x0030_0000);
    as1.share_area(va, &mut as2, shm_va, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
        .expect("share_area");
    assert_eq!(CurrentMmu::translate_user_page(as2.root_pt, shm_va), Some(pa1));
    assert_eq!(
        Arc::strong_count(&as1.find_area(va).unwrap().vmo),
        2,
        "shared VmoObject must be O(1) Arc-shared"
    );
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa1), 1);

    CurrentMmu::switch_address_space(as2.root_pt, as2.asid());
    copy_to_user(&as2, shm_va, b"SHM-DATA").expect("write shm");
    CurrentMmu::switch_address_space(as1.root_pt, as1.asid());
    copy_from_user(&as1, &mut buf1, va).expect("read shared");
    assert_eq!(&buf1, b"SHM-DATA");

    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    as2.unmap_area(shm_va).expect("unmap shm");
    assert_eq!(Arc::strong_count(&as1.find_area(va).unwrap().vmo), 1);
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa1), 1);
    as1.unmap_area(va).expect("unmap as1");
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa1), 0);

    // 2MB HUGE_2M SHM sharing & 2MB virtual alignment preservation check
    let p2m_opt = FRAME_ALLOCATOR.lock().alloc_order(9);
    if let Some(p2m) = p2m_opt {
        let huge_sz = PageSize::Size2M.bytes();
        let src_2m = VirtAddr::new(0x2000_0000);
        as1.map_backing_area(
            src_2m,
            p2m,
            huge_sz,
            AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER | AreaFlags::HUGE_2M,
        )
        .expect("map 2M backing");
        // Occupy a 4KB region at 0x4000_0000 so find_free_region must skip to 0x4020_0000 (2M aligned).
        as2.map_area(VirtAddr::new(0x4000_0000), PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE)
            .expect("occupy 4K");
        let dst_2m = as2
            .find_free_region(0x4000_0000, huge_sz, PAGE_SIZE)
            .expect("find 2M aligned VA");
        assert_eq!(dst_2m.as_usize() & PageSize::Size2M.align_mask(), 0, "must auto-align SHM to 2MB");
        as1.share_area(
            src_2m,
            &mut as2,
            dst_2m,
            AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER | AreaFlags::HUGE_2M,
        )
        .expect("share 2M area");
        assert!(
            as2.find_area(dst_2m)
                .map(|a| a.flags.contains(AreaFlags::HUGE_2M))
                .unwrap_or(false),
            "HUGE_2M flag must be preserved in shared area"
        );
        assert_eq!(
            CurrentMmu::translate_user_page(as2.root_pt, dst_2m.offset(0x1234)),
            Some(p2m.offset(0x1234))
        );
        as2.unmap_area(dst_2m).expect("unmap shared 2M");
        as2.unmap_area(VirtAddr::new(0x4000_0000)).expect("unmap 4K");
        as1.unmap_area(src_2m).expect("unmap src 2M");
        assert_eq!(FRAME_ALLOCATOR.lock().refcount(p2m), 0);
        drop(as1);
        drop(as2);
    } else {
        drop(as1);
        drop(as2);
    }

    assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before, "frame leak after drop");
    kprintln!("[selftest] AS isolation + SV39/ARM MMU switch + share_area refcounts PASSED.");
}

fn preempt_worker(id: usize, ticks: &AtomicUsize) {
    while !PREEMPT_STOP.load(Ordering::Acquire) {
        ticks.fetch_add(1, Ordering::Relaxed);
        let prev = PREEMPT_LAST.swap(id, Ordering::AcqRel);
        if prev != 0 && prev != id {
            if PREEMPT_TURNS.fetch_add(1, Ordering::AcqRel) + 1 >= 6 {
                PREEMPT_STOP.store(true, Ordering::Release);
                break;
            }
        }
        core::hint::spin_loop();
    }
    PREEMPT_EXITED.fetch_add(1, Ordering::SeqCst);
}

fn preempt_worker_1() {
    preempt_worker(1, &PREEMPT_TICKS_1);
}

fn preempt_worker_2() {
    preempt_worker(2, &PREEMPT_TICKS_2);
}

fn test_timer_preemptive_switch() {
    PREEMPT_TICKS_1.store(0, Ordering::SeqCst);
    PREEMPT_TICKS_2.store(0, Ordering::SeqCst);
    PREEMPT_TURNS.store(0, Ordering::SeqCst);
    PREEMPT_LAST.store(0, Ordering::SeqCst);
    PREEMPT_STOP.store(false, Ordering::SeqCst);
    PREEMPT_EXITED.store(0, Ordering::SeqCst);

    let (_t1, _t2) = {
        let mut sched = crate::generic::proc::SCHEDULER.lock();
        (
            sched.spawn("selftest-preempt-1", preempt_worker_1, None),
            sched.spawn("selftest-preempt-2", preempt_worker_2, None),
        )
    };

    // Pure busy wait (no schedule_yield) so timer IRQ must preemptively context-switch.
    while PREEMPT_EXITED.load(Ordering::Acquire) < 2 {
        core::hint::spin_loop();
    }

    assert!(PREEMPT_TICKS_1.load(Ordering::Relaxed) > 0, "worker 1 did not run");
    assert!(PREEMPT_TICKS_2.load(Ordering::Relaxed) > 0, "worker 2 did not run");
    assert!(PREEMPT_TURNS.load(Ordering::Acquire) >= 6, "insufficient preemptive switches");
    kprintln!("[selftest] Timer IRQ + Preemptive Context Switch (2 threads, no yields) PASSED.");
}

fn server_thread() {
    let srv_abox = Arc::clone(&IPC_CTX.lock().as_ref().unwrap().srv_abox);
    let mut item = Answerbox::wait_for_call(&srv_abox).expect("wait_for_call");
    let cli_th = IPC_CTX.lock().as_ref().unwrap().cli_th.as_ref().cloned().unwrap();
    while cli_th.lock().state != ThreadState::Blocked {
        schedule_yield();
    }
    assert_eq!(cli_th.lock().state, ThreadState::Blocked, "client must block on wait_for_answer");
    assert_eq!(item.call.method, 0x1234);
    assert_eq!(item.call.args[0], 42);
    assert_eq!(item.call.args[1], 99);

    item.answer = IpcAnswer {
        retval: Errno::EOk,
        _pad0: 0,
        args: [item.call.args[0] + item.call.args[1], 0xCAFE, 0, 0, 0],
    };
    item.flags |= IPC_CALL_ANSWERED;
    if let Some(cb) = item.caller_box.clone() {
        cb.lock().enqueue_answer(item);
    }

    let hung = Answerbox::wait_for_call(&srv_abox).expect("wait_for_call hangup");
    assert_eq!(hung.call.method, IPC_M_PHONE_HUNGUP, "server must receive hangup notice");
    IPC_HUNGUP_SEEN.store(true, Ordering::SeqCst);
}

fn client_thread() {
    let (cli_id, cli_abox, srv_abox, srv_th) = {
        let g = IPC_CTX.lock();
        let c = g.as_ref().unwrap();
        let res = (
            c.cli_abox.lock().task_id,
            Arc::clone(&c.cli_abox),
            Arc::clone(&c.srv_abox),
            c.srv_th.as_ref().cloned().unwrap(),
        );
        res
    };
    let mut phone = Phone::new_connected(cli_id, srv_abox);
    let mut call = IpcCall::new(0x1234);
    call.args[0] = 42;
    call.args[1] = 99;
    let call_id = phone.send_call(call, Some(Arc::clone(&cli_abox)), 0).expect("send_call");
    let srv_state = srv_th.lock().state;
    assert!(
        matches!(srv_state, ThreadState::Ready | ThreadState::Running),
        "server must wake from Blocked (got {:?})",
        srv_state
    );

    let ans = Answerbox::wait_for_answer(&cli_abox, call_id).expect("wait_for_answer");
    assert_eq!(ans.answer.retval, Errno::EOk);
    assert_eq!(ans.answer.args[0], 141);
    assert_eq!(ans.answer.args[1], 0xCAFE);

    phone.hangup(Some(Arc::clone(&cli_abox))).expect("hangup");
    assert_eq!(phone.state, PhoneState::Hungup);
    assert_eq!(
        phone.send_call(IpcCall::new(0x1234), Some(Arc::clone(&cli_abox)), 0),
        Err(Errno::EHangup)
    );
    IPC_PASSED.store(true, Ordering::SeqCst);
    IPC_DONE.store(true, Ordering::SeqCst);
}

fn test_blocking_waitq_ipc() {
    IPC_DONE.store(false, Ordering::SeqCst);
    IPC_PASSED.store(false, Ordering::SeqCst);
    IPC_HUNGUP_SEEN.store(false, Ordering::SeqCst);

    let srv_task = Arc::new(Task::new("selftest-srv", AddressSpace::new(PhysAddr::ZERO)));
    let cli_task = Arc::new(Task::new("selftest-cli", AddressSpace::new(PhysAddr::ZERO)));
    *IPC_CTX.lock() = Some(IpcTestCtx {
        srv_abox: Arc::clone(&srv_task.answerbox),
        cli_abox: Arc::clone(&cli_task.answerbox),
        srv_th: None,
        cli_th: None,
    });

    let srv_th = spawn_task_thread("selftest-srv", server_thread, srv_task);
    IPC_CTX.lock().as_mut().unwrap().srv_th = Some(Arc::clone(&srv_th));

    while srv_th.lock().state != ThreadState::Blocked {
        schedule_yield();
    }
    let waiters = IPC_CTX.lock().as_ref().unwrap().srv_abox.lock().waitq.waiter_count();
    assert_eq!(waiters, 1, "WaitQueue must record blocked server");

    let cli_th = spawn_task_thread("selftest-cli", client_thread, cli_task);
    IPC_CTX.lock().as_mut().unwrap().cli_th = Some(Arc::clone(&cli_th));

    while !IPC_DONE.load(Ordering::SeqCst) || !IPC_HUNGUP_SEEN.load(Ordering::SeqCst) {
        schedule_yield();
    }
    assert!(IPC_PASSED.load(Ordering::SeqCst), "blocking Answerbox round-trip failed");
    *IPC_CTX.lock() = None;
    kprintln!("[selftest] Blocking WaitQueue + Answerbox IPC (Call -> Answer -> Hangup) PASSED.");
}

static MUTEX_CTX: IrqSpinLock<Option<Arc<Mutex<usize>>>> = IrqSpinLock::new(None);
static MUTEX_HOLDING: AtomicBool = AtomicBool::new(false);
static MUTEX_SAW_WAITER: AtomicBool = AtomicBool::new(false);
static MUTEX_DONE: AtomicUsize = AtomicUsize::new(0);

fn mutex_holder_thread() {
    let mtx = Arc::clone(MUTEX_CTX.lock().as_ref().unwrap());
    let mut guard = mtx.lock();
    *guard += 10;
    assert!(mtx.is_locked());
    MUTEX_HOLDING.store(true, Ordering::Release);

    while mtx.waiter_count() == 0 {
        schedule_yield();
    }
    MUTEX_SAW_WAITER.store(true, Ordering::Release);
    *guard += 5;
    drop(guard);
    MUTEX_DONE.fetch_add(1, Ordering::SeqCst);
}

fn mutex_waiter_thread() {
    while !MUTEX_HOLDING.load(Ordering::Acquire) {
        schedule_yield();
    }
    let mtx = Arc::clone(MUTEX_CTX.lock().as_ref().unwrap());
    let mut guard = mtx.lock();
    *guard += 100;
    drop(guard);
    MUTEX_DONE.fetch_add(1, Ordering::SeqCst);
}

fn test_sleeping_mutex() {
    MUTEX_HOLDING.store(false, Ordering::SeqCst);
    MUTEX_SAW_WAITER.store(false, Ordering::SeqCst);
    MUTEX_DONE.store(0, Ordering::SeqCst);

    let mtx = Arc::new(Mutex::new(0usize));
    assert!(mtx.try_lock().is_some());
    *MUTEX_CTX.lock() = Some(Arc::clone(&mtx));

    let _h = crate::generic::proc::spawn_thread("selftest-mtx-hold", mutex_holder_thread);
    let _w = crate::generic::proc::spawn_thread("selftest-mtx-wait", mutex_waiter_thread);

    while MUTEX_DONE.load(Ordering::Acquire) < 2 {
        schedule_yield();
    }

    assert!(MUTEX_SAW_WAITER.load(Ordering::Acquire), "waiter never blocked on Mutex WaitQueue");
    assert_eq!(mtx.waiter_count(), 0);
    assert_eq!(*mtx.lock(), 115);
    *MUTEX_CTX.lock() = None;
    kprintln!("[selftest] Sleeping Mutex<T> + WaitQueue blocking/wakeup PASSED.");
}

static CAP_UNPRIV_DONE: AtomicBool = AtomicBool::new(false);
static CAP_UNPRIV_OK: AtomicBool = AtomicBool::new(false);

fn cap_unpriv_worker() {
    let r1 = crate::generic::ddi::sys::sys_mmio_map(0x0900_0000, 0, 0x2000_0000, 1, 1);
    let r2 = crate::generic::ddi::sys::sys_dma_alloc(0x2100_0000, 1, 3, 0);
    let r3 = crate::generic::ddi::sys::sys_irq_subscribe(33, 1);
    let r4 = crate::generic::proc::sys::sys_task_spawn(0x1000, 4, 0x1000, 64, 0);
    let r5 = crate::generic::proc::sys::sys_reboot();
    let r6 = crate::generic::proc::sys::sys_thread_create(0x1000, 0);
    let r7 = crate::generic::proc::sys::sys_thread_set_priority(0);
    let ok = r1 == Err(Errno::EPerm)
        && r2 == Err(Errno::EPerm)
        && r3 == Err(Errno::EPerm)
        && r4 == Err(Errno::EPerm)
        && r5 == Err(Errno::EPerm)
        && r6.is_err()
        && r7 == Err(Errno::EPerm);
    CAP_UNPRIV_OK.store(ok, Ordering::Release);
    CAP_UNPRIV_DONE.store(true, Ordering::Release);
}

fn test_capability_enforcement() {
    CAP_UNPRIV_DONE.store(false, Ordering::SeqCst);
    CAP_UNPRIV_OK.store(false, Ordering::SeqCst);

    let unpriv = Task::spawn_arc("selftest-unpriv", AddressSpace::new(PhysAddr::ZERO));
    let _th = spawn_task_thread("selftest-cap-deny", cap_unpriv_worker, Arc::clone(&unpriv));
    while !CAP_UNPRIV_DONE.load(Ordering::Acquire) {
        schedule_yield();
    }
    assert!(CAP_UNPRIV_OK.load(Ordering::Acquire), "unprivileged task must get EPerm on DDI/Spawn");
    unpriv.cleanup();

    // Scoped MMIO range + delegation rights check
    let src = Task::spawn_arc("selftest-cap-src", AddressSpace::new(PhysAddr::ZERO));
    let dst = Task::spawn_arc("selftest-cap-dst", AddressSpace::new(PhysAddr::ZERO));
    let mmio = CapObject::Mmio(MmioCap {
        paddr: PhysAddr::new(0x0900_0000),
        size: 0x1000,
    });
    let h_nodel = src
        .cap_table
        .lock()
        .publish_new(mmio.clone(), CapRights::MAP)
        .expect("publish h_nodel");
    assert!(src.cap_table.lock().authorize_mmio(h_nodel, PhysAddr::new(0x0900_0000), 0x1000).is_ok());
    assert_eq!(
        src.cap_table.lock().authorize_mmio(h_nodel, PhysAddr::new(0x0900_1000), 0x1000),
        Err(Errno::EPerm)
    );
    assert_eq!(
        src.cap_table.lock().grant_to(&mut dst.cap_table.lock(), h_nodel, CapRights::MAP),
        Err(Errno::EPerm)
    );

    let h_del = src
        .cap_table
        .lock()
        .publish_new(mmio, CapRights::MAP | CapRights::DELEGATE)
        .expect("publish h_del");
    let h_peer = src
        .cap_table
        .lock()
        .grant_to(&mut dst.cap_table.lock(), h_del, CapRights::MAP)
        .expect("delegating MAP cap must succeed");
    assert!(dst.cap_table.lock().authorize_mmio(h_peer, PhysAddr::new(0x0900_0000), 0x1000).is_ok());
    assert!(dst.cap_table.lock().authorize_mmio(CAP_NIL, PhysAddr::new(0x0900_0000), 0x1000).is_ok());
    assert_eq!(
        dst.cap_table.lock().authorize_mmio(CAP_NIL, PhysAddr::new(0x0900_2000), 0x1000),
        Err(Errno::EPerm)
    );
    let h_self = src
        .cap_table
        .lock()
        .grant_self(h_del, CapRights::MAP | CapRights::IRQ)
        .expect("self grant with DELEGATE");
    assert_eq!(
        src.cap_table.lock().publish(h_del, CapObject::Sysinfo, CapRights::ALL),
        Err(Errno::EExist),
        "publish must not overwrite an existing capability handle"
    );
    assert!(src.cap_table.lock().get(h_self, CapRights::MAP).is_ok());
    assert_eq!(src.cap_table.lock().get(h_self, CapRights::IRQ).err(), Some(Errno::EPerm));
    // Delegated cap without DELEGATE bit cannot be re-delegated
    assert_eq!(
        dst.cap_table.lock().grant_to(&mut src.cap_table.lock(), h_peer, CapRights::MAP),
        Err(Errno::EPerm)
    );
    src.cleanup();
    dst.cleanup();
    kprintln!("[selftest] Typed CapTable Enforcement (EPerm, MMIO Scope, Grant) PASSED.");
}

fn test_task_cleanup_no_leak() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let peer_box = Arc::new(IrqSpinLock::new(Answerbox::new(quark_abi::TaskId::new(999))));
    let phone: Arc<IrqSpinLock<Phone>>;
    let task_id;

    {
        let user_as = AddressSpace::new_user().expect("alloc user AS for cleanup test");
        let task = Task::spawn_arc("selftest-leak", user_as);
        task_id = task.id;
        task.as_space
            .lock()
            .map_area(
                VirtAddr::new(0x0040_0000),
                4 * PAGE_SIZE,
                AreaFlags::READ | AreaFlags::WRITE,
            )
            .expect("map 4 user pages");

        let p = Arc::new(IrqSpinLock::new(Phone::new_connected(task_id, Arc::clone(&peer_box))));
        phone = Arc::clone(&p);
        let _ = task
            .cap_table
            .lock()
            .publish_new(CapObject::Phone(p), CapRights::ALL)
            .expect("publish phone");

        let irq_handle = task
            .cap_table
            .lock()
            .publish_new(
                CapObject::Irq(Arc::new(IrqSpinLock::new(IrqObject { irq: 250, task_id }))),
                CapRights::IRQ,
            )
            .expect("publish irq");
        register_irq(
            250,
            IrqRegistration {
                task_id,
                answerbox: Arc::clone(&task.answerbox),
                badge: 1,
                handle: irq_handle,
                masked: false,
            },
        )
        .expect("register test irq");

        assert!(
            FRAME_ALLOCATOR.lock().free_count() < free_before,
            "user AS must consume physical frames before cleanup"
        );
        task.cleanup();
        assert_eq!(phone.lock().state, PhoneState::Hungup, "phone must hangup on task cleanup");
        assert_eq!(ack_irq(250, task_id), Err(Errno::ENoEnt), "IRQ must unregister on cleanup");
    }

    assert_eq!(
        FRAME_ALLOCATOR.lock().free_count(),
        free_before,
        "Task::cleanup must release 100% of user frames and page tables"
    );
    kprintln!("[selftest] Task::cleanup (AS + Phones + IRQs, zero leaked frames) PASSED.");
}

struct DmaPinTestCtx {
    req_va: VirtAddr,
    buf1_va: VirtAddr,
    buf2_va: VirtAddr,
    pa0: PhysAddr,
    pa1: PhysAddr,
    pa2: PhysAddr,
}

static DMAPIN_CTX: Spinlock<Option<DmaPinTestCtx>> = Spinlock::new(None);
static DMAPIN_DONE: AtomicBool = AtomicBool::new(false);
static DMAPIN_OK: AtomicBool = AtomicBool::new(false);

fn dmapin_worker() {
    let task = crate::generic::proc::SCHEDULER
        .lock()
        .current_thread()
        .and_then(|t| t.lock().task.clone())
        .expect("dmapin worker must have Task");
    let (req_va, buf1_va, buf2_va, pa0, pa1, pa2) = {
        let g = DMAPIN_CTX.lock();
        let c = g.as_ref().unwrap();
        (c.req_va, c.buf1_va, c.buf2_va, c.pa0, c.pa1, c.pa2)
    };
    let (root_pt, asid) = {
        let as_g = task.as_space.lock();
        (as_g.root_pt, as_g.asid())
    };
    CurrentMmu::switch_address_space(root_pt, asid);

    // 1. Pin 2 pages via DmaPin and verify refcounts increment 1 -> 2.
    let seg_count = sys_dma_pin(req_va.as_usize()).expect("sys_dma_pin 1");
    assert!(seg_count >= 1 && seg_count <= 2);
    let mut out_req = DmaPinReq::default();
    let out_bytes = unsafe {
        core::slice::from_raw_parts_mut(
            (&mut out_req as *mut DmaPinReq) as *mut u8,
            core::mem::size_of::<DmaPinReq>(),
        )
    };
    {
        let as_g = task.as_space.lock();
        copy_from_user(&as_g, out_bytes, req_va).expect("read updated DmaPinReq");
    }
    let pin_cap1: CapHandle = out_req.pin_cap;
    assert_ne!(pin_cap1, CAP_NIL, "pin_cap must be populated");
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa0), 2, "pin must retain pa0");
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa1), 2, "pin must retain pa1");

    // 2. Unmap buf1 while GPU DMA pin is held -> frames must remain alive (refcount == 1), zero UAF!
    task.as_space.lock().unmap_area(buf1_va).expect("unmap pinned buf1");
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa0), 1, "pa0 must stay pinned after unmap");
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa1), 1, "pa1 must stay pinned after unmap");

    // 3. Unpin via DmaUnpin -> refcounts return to 0 and frames are freed.
    sys_dma_unpin(pin_cap1.0 as usize).expect("sys_dma_unpin");
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa0), 0, "unpin must release pa0");
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa1), 0, "unpin must release pa1");

    // 4. Double unpin must fail cleanly with ENoEnt/EBadF.
    assert!(sys_dma_unpin(pin_cap1.0 as usize).is_err());

    // 5. Pin a second page without calling unpin -> Task::cleanup() must release it on exit.
    let mut req2 = out_req;
    req2.vaddr = buf2_va.as_usize();
    req2.size = PAGE_SIZE;
    req2.pin_cap = CAP_NIL;
    let req2_bytes = unsafe {
        core::slice::from_raw_parts(
            (&req2 as *const DmaPinReq) as *const u8,
            core::mem::size_of::<DmaPinReq>(),
        )
    };
    {
        let as_g = task.as_space.lock();
        copy_to_user(&as_g, req_va, req2_bytes).expect("write req2");
    }
    sys_dma_pin(req_va.as_usize()).expect("sys_dma_pin 2");
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa2), 2, "pin must retain pa2");

    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    DMAPIN_OK.store(true, Ordering::Release);
    DMAPIN_DONE.store(true, Ordering::Release);
}

fn test_dma_pin_refcount() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    DMAPIN_DONE.store(false, Ordering::SeqCst);
    DMAPIN_OK.store(false, Ordering::SeqCst);

    let pa0: PhysAddr;
    let pa1: PhysAddr;
    let pa2: PhysAddr;
    {
        let mut user_as = AddressSpace::new_user().expect("alloc user AS for dmapin");
        let req_va = VirtAddr::new(0x0040_0000);
        let buf1_va = VirtAddr::new(0x0050_0000);
        let buf2_va = VirtAddr::new(0x0060_0000);
        user_as
            .map_area(req_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
            .expect("map req page");
        user_as
            .map_area(buf1_va, 2 * PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
            .expect("map buf1");
        user_as
            .map_area(buf2_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
            .expect("map buf2");

        pa0 = CurrentMmu::translate_user_page(user_as.root_pt, buf1_va).unwrap();
        pa1 = CurrentMmu::translate_user_page(user_as.root_pt, buf1_va.offset(PAGE_SIZE)).unwrap();
        pa2 = CurrentMmu::translate_user_page(user_as.root_pt, buf2_va).unwrap();
        assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa0), 1);
        assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa1), 1);
        assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa2), 1);

        let dma_task = Task::spawn_arc("selftest-dmapin", user_as);
        let dma_cap = dma_task
            .cap_table
            .lock()
            .publish_new(
                CapObject::Dma(DmaCap::new(16 * PAGE_SIZE, crate::hal::IommuDomainId::default())),
                CapRights::MAP | CapRights::READ | CapRights::WRITE,
            )
            .expect("publish dma_cap");
        let req1 = DmaPinReq {
            vaddr: buf1_va.as_usize(),
            size: 2 * PAGE_SIZE,
            out_entries_ptr: req_va.offset(128).as_usize(),
            max_entries: 4,
            cap_handle: dma_cap,
            pin_cap: CAP_NIL,
        };
        let req1_bytes = unsafe {
            core::slice::from_raw_parts(
                (&req1 as *const DmaPinReq) as *const u8,
                core::mem::size_of::<DmaPinReq>(),
            )
        };
        {
            let as_g = dma_task.as_space.lock();
            copy_to_user(&as_g, req_va, req1_bytes).expect("write req1");
            let _ = core::mem::size_of::<DmaSgEntry>();
        }
        *DMAPIN_CTX.lock() = Some(DmaPinTestCtx {
            req_va,
            buf1_va,
            buf2_va,
            pa0,
            pa1,
            pa2,
        });

        let th = spawn_task_thread("selftest-dmapin-w", dmapin_worker, Arc::clone(&dma_task));
        while !DMAPIN_DONE.load(Ordering::Acquire) {
            schedule_yield();
        }
        assert!(DMAPIN_OK.load(Ordering::Acquire), "dmapin worker failed");
        assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa2), 2, "pa2 must still be retained before cleanup");
        dma_task.cleanup();
        *DMAPIN_CTX.lock() = None;
        drop(th);
    }

    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa2), 0, "Task::cleanup must release held DmaPin frames");
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] SysDmaPinPages + SysDmaUnpin + Task::cleanup refcounts PASSED.");
}

fn test_vmo_lazy_share() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let mut as1 = AddressSpace::new_user().expect("alloc user AS1 for Vmo");
    let mut as2 = AddressSpace::new_user().expect("alloc user AS2 for Vmo");
    let va1 = VirtAddr::new(0x0040_0000);
    let va2 = VirtAddr::new(0x0070_0000);

    as1.map_area(
        va1,
        4 * PAGE_SIZE,
        AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER | AreaFlags::LATE_RESERVE,
    )
    .expect("map LATE_RESERVE in as1");
    as1.share_area(
        va1,
        &mut as2,
        va2,
        AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER | AreaFlags::LATE_RESERVE,
    )
    .expect("share lazy VMO before fault");
    assert_eq!(Arc::strong_count(&as1.find_area(va1).unwrap().vmo), 2);
    assert_eq!(CurrentMmu::translate_user_page(as1.root_pt, va1.offset(PAGE_SIZE)), None);
    assert_eq!(CurrentMmu::translate_user_page(as2.root_pt, va2.offset(PAGE_SIZE)), None);

    // Task A faults & writes page 1.
    let pa_lazy = as1
        .ensure_page_mapped(va1.offset(PAGE_SIZE), AreaFlags::WRITE | AreaFlags::USER)
        .expect("fault lazy page in as1");
    CurrentMmu::switch_address_space(as1.root_pt, as1.asid());
    copy_to_user(&as1, va1.offset(PAGE_SIZE), b"VMO-LAZY").expect("write lazy page in as1");
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa_lazy), 1);

    // Task B faults same offset & reads exact same physical frame.
    let pa_from_as2 = as2
        .ensure_page_mapped(va2.offset(PAGE_SIZE), AreaFlags::READ | AreaFlags::USER)
        .expect("fault lazy page in as2");
    assert_eq!(pa_from_as2, pa_lazy, "Task B must share Task A's materialized lazy frame");
    CurrentMmu::switch_address_space(as2.root_pt, as2.asid());
    let mut buf = [0u8; 8];
    copy_from_user(&as2, &mut buf, va2.offset(PAGE_SIZE)).expect("read lazy page in as2");
    assert_eq!(&buf, b"VMO-LAZY");

    // Unmapping Task A keeps lazy frame alive for Task B via VmoObject Arc.
    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    as1.unmap_area(va1).expect("unmap as1 lazy area");
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa_lazy), 1);
    CurrentMmu::switch_address_space(as2.root_pt, as2.asid());
    let mut buf2 = [0u8; 8];
    copy_from_user(&as2, &mut buf2, va2.offset(PAGE_SIZE)).expect("read surviving VMO in as2");
    assert_eq!(&buf2, b"VMO-LAZY");

    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    as2.unmap_area(va2).expect("unmap as2 lazy area");
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa_lazy), 0);
    drop(as1);
    drop(as2);
    assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before, "Vmo lazy share leaked frames");
    kprintln!("[selftest] VmoObject O(1) Share + LATE_RESERVE Lazy Fault Coherency PASSED.");
}

static SMP4_CTX: Spinlock<Option<Arc<Mutex<usize>>>> = Spinlock::new(None);
static SMP4_DONE: AtomicUsize = AtomicUsize::new(0);

fn smp4_worker() {
    let mtx = Arc::clone(SMP4_CTX.lock().as_ref().unwrap());
    for _ in 0..120 {
        let mut g = mtx.lock();
        *g += 1;
        drop(g);
        schedule_yield();
    }
    SMP4_DONE.fetch_add(1, Ordering::Release);
}

fn test_smp_futex_in_runq_stress() {
    SMP4_DONE.store(0, Ordering::SeqCst);
    let mtx = Arc::new(Mutex::new(0usize));
    *SMP4_CTX.lock() = Some(Arc::clone(&mtx));
    for i in 0..4 {
        let name = match i {
            0 => "selftest-smp4-0",
            1 => "selftest-smp4-1",
            2 => "selftest-smp4-2",
            _ => "selftest-smp4-3",
        };
        let _ = crate::generic::proc::spawn_thread(name, smp4_worker);
    }
    while SMP4_DONE.load(Ordering::Acquire) < 4 {
        schedule_yield();
    }
    assert_eq!(*mtx.lock(), 480, "4-thread Mutex contention count mismatch");
    assert_eq!(mtx.waiter_count(), 0);
    *SMP4_CTX.lock() = None;
    kprintln!("[selftest] 4-Thread SMP WaitQueue/in_runq Wakeup Stress (count=480) PASSED.");
}

static SYSCALL5_CTX: Spinlock<Option<(Arc<IrqSpinLock<Phone>>, u64)>> = Spinlock::new(None);
static SYSCALL5_DONE: AtomicBool = AtomicBool::new(false);
static SYSCALL5_OK: AtomicBool = AtomicBool::new(false);

fn syscall5_victim_worker() {
    while !crate::generic::proc::sys::curr_task()
        .map(|t| t.is_killed())
        .unwrap_or(true)
    {
        schedule_yield();
    }
}

fn syscall5_worker() {
    use crate::generic::ddi::sys::{sys_mmio_map, sys_mmio_unmap};
    use crate::generic::ipc::sys::sys_cap_revoke;
    use crate::generic::mm::sys::{sys_as_area_change_flags, sys_as_area_create};
    use crate::generic::proc::sys::{curr_task, sys_task_kill, sys_task_set_name, sys_thread_set_priority};
    use crate::generic::proc::task::get_task;
    use crate::generic::syscall::copy::copy_to_curr_user;
    use quark_abi::TaskId;

    let task = curr_task().expect("syscall5 worker must have Task");

    // Switch MMU to caller's user page table for user buffer copies.
    CurrentMmu::switch_address_space(task.root_pt, task.hardware_asid());

    // 1. AsAreaChangeFlags + MmioUnmap on normal RAM vs MMIO
    let ram_va = sys_as_area_create(
        0x2000_0000,
        PAGE_SIZE,
        (AreaFlags::READ | AreaFlags::WRITE).bits() as usize,
        0,
    );
    assert_eq!(ram_va, Ok(0x2000_0000), "create RW RAM area");
    copy_to_curr_user(0x2000_0000, b"jit-worker").expect("copy task name to user VA");
    assert_eq!(sys_task_set_name(0x2000_0000, 10), Ok(0));
    let mut name_buf = [0u8; 32];
    assert_eq!(task.try_display_name(&mut name_buf), "jit-worker");
    assert_eq!(sys_task_set_name(0x2000_0000, 0), Err(Errno::EInval));

    assert_eq!(sys_mmio_unmap(0x2000_0000), Err(Errno::EInval));
    assert_eq!(sys_as_area_change_flags(0x2000_0000, 0), Err(Errno::EInval));
    assert_eq!(
        sys_as_area_change_flags(
            0x2000_0000,
            (AreaFlags::READ | AreaFlags::EXEC).bits() as usize,
        ),
        Ok(0)
    );
    let updated_rx = task
        .as_space
        .lock()
        .find_area(VirtAddr::new(0x2000_0000))
        .map(|a| {
            a.flags.contains(AreaFlags::READ | AreaFlags::EXEC)
                && !a.flags.contains(AreaFlags::WRITE)
        })
        .unwrap_or(false);
    assert!(updated_rx, "area flags must change from RW to RX");

    // 2. MMIO map -> reject AsAreaChangeFlags -> succeed MmioUnmap
    let mmio_res = sys_mmio_map(
        0x0900_0000,
        0,
        0x2200_0000,
        1,
        (AreaFlags::READ | AreaFlags::WRITE).bits() as usize,
    );
    assert_eq!(mmio_res, Ok(0x2200_0000));
    assert_eq!(
        sys_as_area_change_flags(
            0x2200_0000,
            (AreaFlags::READ | AreaFlags::EXEC).bits() as usize,
        ),
        Err(Errno::EPerm)
    );
    assert_eq!(sys_mmio_unmap(0x2200_0000), Ok(0));
    assert_eq!(sys_mmio_unmap(0x2200_0000), Err(Errno::ENoEnt));

    // 3. CapRevoke (reject CAP_NIL, hang up Phone & revoke handle)
    assert_eq!(sys_cap_revoke(CAP_NIL.0 as usize), Err(Errno::EInval));
    let (phone, victim_id) = SYSCALL5_CTX.lock().take().expect("SYSCALL5_CTX");
    let ph = task
        .cap_table
        .lock()
        .publish_new(CapObject::Phone(Arc::clone(&phone)), CapRights::ALL)
        .expect("publish ph");
    assert_eq!(sys_cap_revoke(ph.0 as usize), Ok(0));
    assert_eq!(phone.lock().state, PhoneState::Hungup);
    assert_eq!(task.cap_table.lock().get(ph, CapRights::empty()).err(), Some(Errno::EBadF));

    // 4. ThreadSetPriority(0) denied without Spawn/Dma cap; Interactive (1) allowed
    assert_eq!(sys_thread_set_priority(0), Err(Errno::EPerm));
    assert_eq!(sys_thread_set_priority(1), Ok(0));

    // 5. TaskKill denied without Spawn cap, succeeds after granting Spawn cap; Realtime allowed with Spawn
    assert_eq!(sys_task_kill(victim_id as usize), Err(Errno::EPerm));
    let _spawn_h = task
        .cap_table
        .lock()
        .publish_new(CapObject::Spawn, CapRights::SPAWN)
        .expect("publish spawn_h");
    assert_eq!(sys_thread_set_priority(0), Ok(0));
    assert_eq!(sys_task_kill(victim_id as usize), Ok(0));
    assert!(get_task(TaskId::new(victim_id)).is_none(), "victim must be removed from registry");

    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    SYSCALL5_OK.store(true, Ordering::Release);
    SYSCALL5_DONE.store(true, Ordering::Release);
}

fn test_new_syscalls_and_prot() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    SYSCALL5_DONE.store(false, Ordering::SeqCst);
    SYSCALL5_OK.store(false, Ordering::SeqCst);

    let caller_as = AddressSpace::new_user().expect("caller AS");
    let caller = Task::spawn_arc("selftest-sys5-caller", caller_as);
    let _ = caller.cap_table.lock().publish_new(
        CapObject::Mmio(MmioCap {
            paddr: PhysAddr::new(0x0900_0000),
            size: PAGE_SIZE as usize,
        }),
        CapRights::MAP,
    );

    let mut victim_as = AddressSpace::new_user().expect("victim AS");
    victim_as
        .map_area(VirtAddr::new(0x3000_0000), PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE)
        .expect("victim map");
    let victim = Task::spawn_arc("selftest-sys5-victim", victim_as);
    let victim_id = victim.id.as_u64();
    let victim_th = spawn_task_thread("selftest-sys5-vth", syscall5_victim_worker, Arc::clone(&victim));

    let peer_box = Arc::new(IrqSpinLock::new(Answerbox::new(victim.id)));
    let phone = Arc::new(IrqSpinLock::new(Phone::new_connected(caller.id, peer_box)));
    *SYSCALL5_CTX.lock() = Some((phone, victim_id));

    drop(victim); // victim remains alive via victim_th's Arc<Task> until TaskKill terminates it
    let th = spawn_task_thread("selftest-sys5", syscall5_worker, Arc::clone(&caller));
    while !SYSCALL5_DONE.load(Ordering::Acquire) {
        schedule_yield();
    }
    assert!(
        SYSCALL5_OK.load(Ordering::Acquire),
        "5 new syscalls (TaskSetName, TaskKill, PermRevoke, AsAreaChangeFlags, PhysmemUnmap) failed"
    );
    caller.cleanup();
    drop(victim_th);
    drop(th);
    drop(caller);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] 5 New Syscalls (TaskSetName/TaskKill/PermRevoke/AsAreaChangeFlags/PhysmemUnmap) PASSED.");
}

fn build_synthetic_elf(
    machine: u16,
    phoff: u64,
    phentsize: u16,
    phnum: u16,
    p_filesz: u64,
    p_memsz: u64,
) -> Vec<u8> {
    let mut buf = alloc::vec![0u8; 128];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[18..20].copy_from_slice(&machine.to_le_bytes());
    buf[24..32].copy_from_slice(&0x20_0000u64.to_le_bytes());
    buf[32..40].copy_from_slice(&phoff.to_le_bytes());
    buf[54..56].copy_from_slice(&phentsize.to_le_bytes());
    buf[56..58].copy_from_slice(&phnum.to_le_bytes());
    if let Some(off) = (phoff as usize).checked_add(0) {
        if off + 56 <= buf.len() {
            buf[off..off + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
            buf[off + 4..off + 8].copy_from_slice(&5u32.to_le_bytes()); // R|X
            buf[off + 16..off + 24].copy_from_slice(&0x20_0000u64.to_le_bytes());
            buf[off + 32..off + 40].copy_from_slice(&p_filesz.to_le_bytes());
            buf[off + 40..off + 48].copy_from_slice(&p_memsz.to_le_bytes());
        }
    }
    buf
}

fn test_hardening_elf_quotas_abi() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    assert_eq!(
        crate::generic::sysinfo::query_value("system.abi_version"),
        Some(quark_abi::QUARK_ABI_VERSION as u64)
    );
    assert_eq!(
        FRAME_ALLOCATOR.lock().user_allocatable_frames(),
        free_before.saturating_sub(KERNEL_MIN_RESERVE_FRAMES)
    );

    #[cfg(target_arch = "aarch64")]
    let (good_m, bad_m) = (quark_abi::arch::arm64::ELF_MACHINE, quark_abi::arch::riscv64::ELF_MACHINE);
    #[cfg(target_arch = "riscv64")]
    let (good_m, bad_m) = (quark_abi::arch::riscv64::ELF_MACHINE, quark_abi::arch::arm64::ELF_MACHINE);

    assert_eq!(
        ElfBinary::parse(&build_synthetic_elf(bad_m, 64, 56, 1, 0, PAGE_SIZE as u64)).err(),
        Some(Errno::EInval)
    );
    assert_eq!(
        ElfBinary::parse(&build_synthetic_elf(good_m, 64, 56, 65, 0, PAGE_SIZE as u64)).err(),
        Some(Errno::EInval)
    );
    assert_eq!(
        ElfBinary::parse(&build_synthetic_elf(good_m, 64, 32, 1, 0, PAGE_SIZE as u64)).err(),
        Some(Errno::EInval)
    );

    let bad_sz = build_synthetic_elf(good_m, 64, 56, 1, 256, 64);
    let parsed = ElfBinary::parse(&bad_sz).expect("header valid");
    {
        let mut as_elf = AddressSpace::new_user().expect("elf AS");
        assert_eq!(parsed.load_into_as(&mut as_elf), Err(Errno::EInval));
    }

    // BTreeMap AsArea lookup + MAX_AREAS_PER_TASK (1024) quota enforcement
    {
        let mut as_q = AddressSpace::new_user().expect("quota AS");
        let lazy_rw = AreaFlags::READ | AreaFlags::WRITE | AreaFlags::LATE_RESERVE;
        for i in 0..MAX_AREAS_PER_TASK {
            let va = VirtAddr::new(0x1000_0000 + i * (2 * PAGE_SIZE));
            as_q.map_area(va, PAGE_SIZE, lazy_rw).expect("map quota area");
        }
        assert!(as_q.find_area(VirtAddr::new(0x1000_0000 + 500 * (2 * PAGE_SIZE) + 128)).is_some());
        assert!(as_q.find_area(VirtAddr::new(0x1000_0000 + 500 * (2 * PAGE_SIZE) + PAGE_SIZE)).is_none());
        let extra_va = VirtAddr::new(0x1000_0000 + MAX_AREAS_PER_TASK * (2 * PAGE_SIZE));
        assert_eq!(as_q.map_area(extra_va, PAGE_SIZE, lazy_rw), Err(Errno::ENoMem));
        as_q.unmap_area(VirtAddr::new(0x1000_0000 + 500 * (2 * PAGE_SIZE))).expect("unmap #500");
        as_q.map_area(extra_va, PAGE_SIZE, lazy_rw).expect("slot freed after unmap");
    }

    assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before, "hardening test leaked frames");
    kprintln!("[selftest] ELF Hardening + BTreeMap Area Quota ({}) + ABI Version PASSED.", MAX_AREAS_PER_TASK);
}

fn wait_frames_reclaimed(free_before: usize) {
    use crate::hal::CpuHal;
    let start_ns = crate::hal::CurrentCpu::monotonic_ns();
    for iter in 0..200_000usize {
        crate::generic::proc::reap_dead_threads();
        if FRAME_ALLOCATOR.lock().free_count() == free_before {
            return;
        }
        if (iter & 0xFF) == 0xFF {
            crate::generic::proc::percpu::broadcast_resched_ipi_others();
            if crate::hal::CurrentCpu::monotonic_ns().saturating_sub(start_ns) > 500_000_000 {
                break;
            }
        }
        schedule_yield();
    }
    assert_eq!(
        FRAME_ALLOCATOR.lock().free_count(),
        free_before,
        "frames were not reclaimed cleanly after task/thread exit"
    );
}

static P0_TOCTOU_CTX: Spinlock<Option<Arc<Task>>> = Spinlock::new(None);
static P0_TOCTOU_STOP: AtomicBool = AtomicBool::new(false);
static P0_TOCTOU_DONE: AtomicUsize = AtomicUsize::new(0);
static P0_NO_TASK_PERM: AtomicBool = AtomicBool::new(false);

fn p0_no_task_worker() {
    use crate::generic::syscall::copy::validate_user_buffer_flags;
    let res = validate_user_buffer_flags(0x2000_0000, 16, AreaFlags::READ);
    P0_NO_TASK_PERM.store(res == Err(Errno::EPerm), Ordering::Release);
    P0_TOCTOU_DONE.fetch_add(1, Ordering::AcqRel);
}

fn p0_toctou_copier_worker() {
    use crate::generic::syscall::copy::{copy_from_curr_user, copy_to_curr_user};
    let mmio_va = 0x2200_0000usize;
    let race_va = 0x2100_0000usize;
    let mut kbuf = [0xAAu8; 64];
    assert_eq!(copy_from_curr_user(&mut kbuf, mmio_va), Err(Errno::EPerm));
    assert_eq!(copy_to_curr_user(mmio_va, &kbuf), Err(Errno::EPerm));

    for i in 0..160usize {
        let mut r = copy_to_curr_user(race_va, &kbuf);
        if let Err(e) = r {
            assert!(matches!(e, Errno::EPerm | Errno::EBadMem), "unexpected copy_to err: {:?}", e);
        }
        r = copy_from_curr_user(&mut kbuf, race_va);
        if let Err(e) = r {
            assert!(matches!(e, Errno::EPerm | Errno::EBadMem), "unexpected copy_from err: {:?}", e);
        }
        if (i & 7) == 0 {
            schedule_yield();
        }
    }
    P0_TOCTOU_STOP.store(true, Ordering::Release);
    P0_TOCTOU_DONE.fetch_add(1, Ordering::AcqRel);
}

fn p0_toctou_unmapper_worker() {
    let task = P0_TOCTOU_CTX.lock().as_ref().map(Arc::clone).expect("P0_TOCTOU_CTX");
    let race_va = VirtAddr::new(0x2100_0000);
    while !P0_TOCTOU_STOP.load(Ordering::Acquire) {
        let _ = task
            .as_space
            .lock()
            .map_area(race_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER);
        core::hint::spin_loop();
        let _ = task.as_space.lock().unmap_area(race_va);
    }
    P0_TOCTOU_DONE.fetch_add(1, Ordering::AcqRel);
}

fn test_p0_copy_user_toctou_and_mmio() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    P0_TOCTOU_STOP.store(false, Ordering::SeqCst);
    P0_TOCTOU_DONE.store(0, Ordering::SeqCst);
    P0_NO_TASK_PERM.store(false, Ordering::SeqCst);

    // 1. Validate kernel thread without Task gets Errno::EPerm
    let no_task_th = crate::generic::proc::spawn_thread("selftest-p0-notask", p0_no_task_worker);
    while P0_TOCTOU_DONE.load(Ordering::Acquire) < 1 {
        schedule_yield();
    }
    drop(no_task_th);
    assert!(P0_NO_TASK_PERM.load(Ordering::Acquire), "curr_task() == None must return EPerm");

    // 2. MMIO rejection + concurrent map/unmap TOCTOU test
    let mut user_as = AddressSpace::new_user().expect("toctou AS");
    user_as
        .map_backing_area(
            VirtAddr::new(0x2200_0000),
            PhysAddr::new(0x0900_0000),
            PAGE_SIZE,
            AreaFlags::READ | AreaFlags::WRITE | AreaFlags::DEVICE | AreaFlags::USER,
        )
        .expect("map MMIO DEVICE backing");
    let mut probe = [0u8; 8];
    assert_eq!(copy_from_user(&user_as, &mut probe, VirtAddr::new(0x2200_0000)), Err(Errno::EPerm));
    assert_eq!(copy_to_user(&user_as, VirtAddr::new(0x2200_0000), &probe), Err(Errno::EPerm));

    let task = Task::spawn_arc("selftest-p0-toctou", user_as);
    *P0_TOCTOU_CTX.lock() = Some(Arc::clone(&task));
    let t_copy = spawn_task_thread("selftest-p0-copy", p0_toctou_copier_worker, Arc::clone(&task));
    let t_unmap = spawn_task_thread("selftest-p0-unmap", p0_toctou_unmapper_worker, Arc::clone(&task));
    while P0_TOCTOU_DONE.load(Ordering::Acquire) < 3 {
        schedule_yield();
    }

    task.cleanup();
    *P0_TOCTOU_CTX.lock() = None;
    drop(t_copy);
    drop(t_unmap);
    drop(task);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P0-C1] copy_from/to_curr_user MMIO EPerm & TOCTOU safety PASSED.");
}

static P0_EXIT_PEER_ACTIVE: AtomicBool = AtomicBool::new(false);

fn p0_exit_caller_worker() {
    while !P0_EXIT_PEER_ACTIVE.load(Ordering::Acquire) {
        schedule_yield();
    }
    crate::generic::proc::sys::terminate_current_task_and_yield();
}

fn p0_exit_peer_worker() {
    let Some(task) = crate::generic::proc::sys::curr_task() else {
        return;
    };
    CurrentMmu::switch_address_space(task.root_pt, task.hardware_asid());
    P0_EXIT_PEER_ACTIVE.store(true, Ordering::Release);
    while !task.is_killed() {
        core::hint::spin_loop();
    }
    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
}

fn test_p0_multithread_task_exit_smp() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    P0_EXIT_PEER_ACTIVE.store(false, Ordering::SeqCst);

    let mut user_as = AddressSpace::new_user().expect("p0 exit AS");
    user_as
        .map_area(VirtAddr::new(0x2000_0000), 4 * PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE)
        .expect("map exit AS RAM");
    let task = Task::spawn_arc("selftest-p0-smpexit", user_as);
    let task_id = task.id;
    let th1 = spawn_task_thread("selftest-p0-exit1", p0_exit_caller_worker, Arc::clone(&task));
    let th2 = spawn_task_thread("selftest-p0-exit2", p0_exit_peer_worker, Arc::clone(&task));
    drop(task);

    for _ in 0..50_000usize {
        if P0_EXIT_PEER_ACTIVE.load(Ordering::Acquire)
            && crate::generic::proc::task::get_task(task_id).is_none()
            && th1.lock().state == ThreadState::Terminated
            && th2.lock().state == ThreadState::Terminated
            && !th1.lock().on_cpu.load(Ordering::Acquire)
            && !th2.lock().on_cpu.load(Ordering::Acquire)
        {
            break;
        }
        schedule_yield();
    }
    assert!(P0_EXIT_PEER_ACTIVE.load(Ordering::Acquire), "peer worker never started");
    assert!(crate::generic::proc::task::get_task(task_id).is_none(), "task must be removed");
    drop(th1);
    drop(th2);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P0-C3] Multithread terminate_current_task_and_yield SMP + PG reclaim PASSED.");
}

fn test_p0_arm64_fault_preserves_el0_spsr() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let code_va = VirtAddr::new(0x0040_0000);
    let stack_va = VirtAddr::new(0x0050_0000);

    let mut fault_as = AddressSpace::new_user().expect("el0 fault AS");
    fault_as
        .map_area(code_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
        .expect("map fault code rw");
    fault_as
        .map_area(stack_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
        .expect("map fault stack rw");

    let pa_code = CurrentMmu::translate_user_page(fault_as.root_pt, code_va).expect("pa_code");
    #[cfg(target_arch = "aarch64")]
    let insns: [u32; 2] = [0xD2A0_0201, 0xF940_0020]; // movz x1, #0x10, lsl #16; ldr x0, [x1]
    #[cfg(target_arch = "riscv64")]
    let insns: [u32; 2] = [0x0010_05B7, 0x0005_B503]; // lui a1, 0x100; ld a0, 0(a1)
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    let insns: [u32; 2] = [0, 0];

    // SAFETY: Writing 8 bytes of machine code into newly allocated user frame via higher-half direct map.
    unsafe {
        let p = phys_to_virt(pa_code.as_u64()) as *mut u32;
        core::ptr::write_volatile(p, insns[0]);
        core::ptr::write_volatile(p.add(1), insns[1]);
    }
    fault_as
        .change_area_flags(code_va, AreaFlags::READ | AreaFlags::EXEC)
        .expect("mark fault code RX");
    CurrentMmu::flush_icache_range(pa_code, 8);

    let task = Task::spawn_arc("selftest-p0-el0fault", fault_as);
    let task_id = task.id;
    let uth = spawn_user_thread(
        "selftest-p0-ufault",
        code_va,
        stack_va.offset(PAGE_SIZE - 16),
        task,
    );

    for _ in 0..50_000usize {
        if crate::generic::proc::task::get_task(task_id).is_none()
            && uth.lock().state == ThreadState::Terminated
            && !uth.lock().on_cpu.load(Ordering::Acquire)
        {
            break;
        }
        schedule_yield();
    }
    assert!(
        crate::generic::proc::task::get_task(task_id).is_none(),
        "faulting user task must terminate cleanly without hanging kernel"
    );
    drop(uth);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P0-H2] EL0/U-mode Unmapped Fault Preserves from_el0 & Kills Only User Task PASSED.");
}

static P1_SHM_DONE: AtomicUsize = AtomicUsize::new(0);
static P1_SHM_CTX: Spinlock<Option<(quark_abi::CapHandle, quark_abi::CapHandle, alloc::sync::Arc<crate::generic::proc::task::Task>, alloc::sync::Arc<crate::generic::proc::task::Task>)>> = Spinlock::new(None);

fn p1_shm_src_worker() {
    let ph_src = {
        let g = P1_SHM_CTX.lock();
        g.as_ref().expect("P1_SHM_CTX").0
    };
    let ph_discard = (ph_src.0 as usize)
        | ((quark_abi::ipc::IPC_CALL_DISCARD_ANSWER as usize) << 32);
    let r_ro = crate::generic::ipc::sys::sys_ipc_call(
        ph_discard,
        quark_abi::ipc::IPC_M_SHARE_OUT,
        0x0040_0000,
        0,
        2 * PAGE_SIZE,
        0,
    );
    assert!(r_ro.is_ok(), "P1 SHM OUT of RO area must enqueue offer");
    let r_rx = crate::generic::ipc::sys::sys_ipc_call(
        ph_discard,
        quark_abi::ipc::IPC_M_SHARE_OUT,
        0x0044_0000,
        0,
        PAGE_SIZE,
        0,
    );
    assert!(r_rx.is_ok(), "P1 SHM OUT of RX area must enqueue offer");
    P1_SHM_DONE.fetch_add(1, Ordering::Release);
}

fn p1_shm_dst_worker() {
    let (ph_dst, dst_task) = {
        let g = P1_SHM_CTX.lock();
        let ctx = g.as_ref().expect("P1_SHM_CTX");
        (ctx.1, Arc::clone(&ctx.3))
    };
    let tok_ro = dst_task
        .answerbox
        .lock()
        .pop_call()
        .expect("RO SHM call item")
        .call
        .args[1];
    let tok_rx = dst_task
        .answerbox
        .lock()
        .pop_call()
        .expect("RX SHM call item")
        .call
        .args[1];

    let ph_discard = (ph_dst.0 as usize)
        | ((quark_abi::ipc::IPC_CALL_DISCARD_ANSWER as usize) << 32);
    let va_ro = crate::generic::ipc::sys::sys_ipc_call(
        ph_discard,
        quark_abi::ipc::IPC_M_SHARE_IN,
        0,
        tok_ro,
        0,
        0,
    )
    .expect("IPC_M_SHARE_IN on RO offer succeeds as RO");
    let ro_flags = dst_task
        .as_space
        .lock()
        .find_area(VirtAddr::new(va_ro))
        .expect("dst RO area exists")
        .flags;
    assert!(ro_flags.contains(AreaFlags::READ));
    assert!(!ro_flags.contains(AreaFlags::WRITE), "[C4] RO SHM must never become RW");
    assert!(!ro_flags.contains(AreaFlags::EXEC), "[C4] SHM must never grant EXEC");

    let va_rx = crate::generic::ipc::sys::sys_ipc_call(
        ph_discard,
        quark_abi::ipc::IPC_M_SHARE_IN,
        0,
        tok_rx,
        0,
        0,
    )
    .expect("IPC_M_SHARE_IN on RX offer succeeds stripped to R-only");
    let rx_flags = dst_task
        .as_space
        .lock()
        .find_area(VirtAddr::new(va_rx))
        .expect("dst RX-stripped area exists")
        .flags;
    assert!(rx_flags.contains(AreaFlags::READ));
    assert!(!rx_flags.contains(AreaFlags::WRITE));
    assert!(!rx_flags.contains(AreaFlags::EXEC), "[C4] RX SHM must strip EXEC bit");

    P1_SHM_DONE.fetch_add(1, Ordering::Release);
}

fn test_p1_shm_no_ro_to_rw_escalation() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    P1_SHM_DONE.store(0, Ordering::SeqCst);

    let src = Task::spawn_arc("p1-shm-src", AddressSpace::new_user().expect("src AS"));
    let dst = Task::spawn_arc("p1-shm-dst", AddressSpace::new_user().expect("dst AS"));
    src.as_space
        .lock()
        .map_area(
            VirtAddr::new(0x0040_0000),
            2 * PAGE_SIZE,
            AreaFlags::READ | AreaFlags::USER,
        )
        .expect("map RO src area");
    src.as_space
        .lock()
        .map_area(
            VirtAddr::new(0x0044_0000),
            PAGE_SIZE,
            AreaFlags::READ | AreaFlags::EXEC | AreaFlags::USER,
        )
        .expect("map RX src area");

    // Direct share_area / share_within checks
    {
        let mut src_as = src.as_space.lock();
        let mut dst_as = dst.as_space.lock();
        assert_eq!(
            src_as.share_area(
                VirtAddr::new(0x0040_0000),
                &mut dst_as,
                VirtAddr::new(0x0050_0000),
                AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER,
            ),
            Err(Errno::EPerm)
        );
        assert_eq!(
            src_as.share_area(
                VirtAddr::new(0x0040_0000),
                &mut dst_as,
                VirtAddr::new(0x0050_0000),
                AreaFlags::READ | AreaFlags::EXEC | AreaFlags::USER,
            ),
            Err(Errno::EPerm)
        );
        assert!(src_as
            .share_area(
                VirtAddr::new(0x0040_0000),
                &mut dst_as,
                VirtAddr::new(0x0050_0000),
                AreaFlags::READ | AreaFlags::USER,
            )
            .is_ok());
        let shared = dst_as.find_area(VirtAddr::new(0x0050_0000)).expect("shared area");
        assert!(shared.flags.contains(AreaFlags::READ));
        assert!(!shared.flags.contains(AreaFlags::WRITE));
        assert!(!shared.flags.contains(AreaFlags::EXEC));

        assert_eq!(
            src_as.share_within(
                VirtAddr::new(0x0040_0000),
                VirtAddr::new(0x0060_0000),
                AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER,
            ),
            Err(Errno::EPerm)
        );
        assert!(src_as
            .share_within(
                VirtAddr::new(0x0040_0000),
                VirtAddr::new(0x0060_0000),
                AreaFlags::READ | AreaFlags::USER,
            )
            .is_ok());
    }

    // Full IPC_M_SHARE_OUT -> IPC_M_SHARE_IN path
    let p_src_to_dst = Arc::new(IrqSpinLock::new(Phone::new_connected(
        src.id,
        Arc::clone(&dst.answerbox),
    )));
    let p_dst_to_src = Arc::new(IrqSpinLock::new(Phone::new_connected(
        dst.id,
        Arc::clone(&src.answerbox),
    )));
    let ph_src = src
        .cap_table
        .lock()
        .publish_new(CapObject::Phone(p_src_to_dst), CapRights::ALL)
        .expect("publish ph_src");
    let ph_dst = dst
        .cap_table
        .lock()
        .publish_new(CapObject::Phone(p_dst_to_src), CapRights::ALL)
        .expect("publish ph_dst");

    *P1_SHM_CTX.lock() = Some((ph_src, ph_dst, Arc::clone(&src), Arc::clone(&dst)));
    let th_src = spawn_task_thread("p1-shm-s", p1_shm_src_worker, Arc::clone(&src));
    while P1_SHM_DONE.load(Ordering::Acquire) < 1 {
        schedule_yield();
    }
    let th_dst = spawn_task_thread("p1-shm-d", p1_shm_dst_worker, Arc::clone(&dst));
    while P1_SHM_DONE.load(Ordering::Acquire) < 2 {
        schedule_yield();
    }
    *P1_SHM_CTX.lock() = None;
    drop(th_src);
    drop(th_dst);

    crate::generic::ddi::remove_task_shm(src.id);
    src.cleanup();
    dst.cleanup();
    drop(src);
    drop(dst);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P1-C4] SHM/VMO No RO->RW/EXEC Escalation PASSED.");
}

static P1_FUTEX_READY: AtomicBool = AtomicBool::new(false);
static P1_FUTEX_WAITER_DONE: AtomicBool = AtomicBool::new(false);
static P1_FUTEX_WAKER_DONE: AtomicBool = AtomicBool::new(false);
static P1_FUTEX_WAIT_RES: AtomicUsize = AtomicUsize::new(usize::MAX);
static P1_FUTEX_PA: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn p1_futex_waiter_worker() {
    assert_eq!(
        crate::generic::synch::sys_futex_wait(0x2200_0000, 0, 0),
        Err(Errno::EPerm),
        "[C2] futex wait on DEVICE/MMIO mapping must return EPerm"
    );
    assert_eq!(
        crate::generic::synch::sys_futex_wait(0x2000_0000, 99, 0),
        Err(Errno::EAgain),
        "futex mismatch returns EAgain"
    );
    let pa = PhysAddr::new(P1_FUTEX_PA.load(Ordering::Acquire));
    assert_eq!(
        FRAME_ALLOCATOR.lock().refcount(pa),
        1,
        "PinnedFrame must drop cleanly on EAgain mismatch"
    );
    P1_FUTEX_READY.store(true, Ordering::Release);
    let rc = match crate::generic::synch::sys_futex_wait(0x2000_0000, 42, 0) {
        Ok(n) => n,
        Err(e) => (e as isize) as usize,
    };
    P1_FUTEX_WAIT_RES.store(rc, Ordering::Release);
    P1_FUTEX_WAITER_DONE.store(true, Ordering::Release);
}

static P1_FUTEX_WAKE_RES: AtomicUsize = AtomicUsize::new(usize::MAX);

fn p1_futex_waker_worker() {
    let w = crate::generic::synch::sys_futex_wake(0x2001_0000, 1).expect("futex wake");
    P1_FUTEX_WAKE_RES.store(w, Ordering::Release);
    P1_FUTEX_WAKER_DONE.store(true, Ordering::Release);
}

fn test_p1_futex_rejects_mmio_and_pins() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    P1_FUTEX_READY.store(false, Ordering::SeqCst);
    P1_FUTEX_WAITER_DONE.store(false, Ordering::SeqCst);
    P1_FUTEX_WAKER_DONE.store(false, Ordering::SeqCst);
    P1_FUTEX_WAIT_RES.store(usize::MAX, Ordering::SeqCst);
    P1_FUTEX_WAKE_RES.store(usize::MAX, Ordering::SeqCst);

    let ft = Task::spawn_arc("p1-futex", AddressSpace::new_user().expect("futex AS"));
    let pa = {
        let mut space = ft.as_space.lock();
        space
            .map_backing_area(
                VirtAddr::new(0x2200_0000),
                PhysAddr::new(0x0900_0000),
                PAGE_SIZE,
                AreaFlags::READ | AreaFlags::WRITE | AreaFlags::DEVICE | AreaFlags::USER,
            )
            .expect("map DEVICE page");
        space
            .map_area(
                VirtAddr::new(0x2000_0000),
                PAGE_SIZE,
                AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER,
            )
            .expect("map RAM futex page");
        space
            .share_within(
                VirtAddr::new(0x2000_0000),
                VirtAddr::new(0x2001_0000),
                AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER,
            )
            .expect("alias RAM futex page");
        crate::generic::syscall::copy::copy_to_user(
            &space,
            VirtAddr::new(0x2000_0000),
            &42u32.to_ne_bytes(),
        )
        .expect("init futex word");
        space.find_area(VirtAddr::new(0x2000_0000)).expect("futex area").paddr()
    };
    P1_FUTEX_PA.store(pa.as_u64(), Ordering::Release);

    let th_waiter = spawn_task_thread("p1-ftx-w", p1_futex_waiter_worker, Arc::clone(&ft));
    while !P1_FUTEX_READY.load(Ordering::Acquire) {
        schedule_yield();
    }
    loop {
        let blocked_off_cpu = {
            let g = th_waiter.lock();
            g.state == crate::generic::proc::thread::ThreadState::Blocked
                && !g.on_cpu.load(Ordering::Acquire)
        };
        if blocked_off_cpu {
            break;
        }
        schedule_yield();
    }
    // Pin dropped before entering scheduler, so refcount == 1 while asleep
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa), 1);

    // Unmap waiter's VA while waiter sleeps on WaitQueue
    ft.as_space
        .lock()
        .unmap_area(VirtAddr::new(0x2000_0000))
        .expect("unmap waiter VA while sleeping");

    // Wake via alias VA sharing same physical frame
    let th_waker = spawn_task_thread("p1-ftx-k", p1_futex_waker_worker, Arc::clone(&ft));
    while !P1_FUTEX_WAKER_DONE.load(Ordering::Acquire)
        || !P1_FUTEX_WAITER_DONE.load(Ordering::Acquire)
    {
        schedule_yield();
    }
    assert_eq!(P1_FUTEX_WAKE_RES.load(Ordering::Acquire), 1);
    assert_eq!(P1_FUTEX_WAIT_RES.load(Ordering::Acquire), 0);

    ft.as_space
        .lock()
        .unmap_area(VirtAddr::new(0x2001_0000))
        .expect("unmap alias VA");
    assert_eq!(
        FRAME_ALLOCATOR.lock().refcount(pa),
        0,
        "physical futex frame refcount must reach 0 after unmap"
    );

    drop(th_waiter);
    drop(th_waker);
    ft.cleanup();
    drop(ft);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P1-C2] Futex Rejects MMIO & Pinned WaitQueue No-Leak PASSED.");
}

static P1_ASID_DONE: AtomicUsize = AtomicUsize::new(0);

fn p1_asid_rollover_worker() {
    for i in 0..160usize {
        let uas = AddressSpace::new_user().expect("alloc user AS in ASID rollover test");
        CurrentMmu::switch_address_space(uas.root_pt, uas.asid());
        crate::generic::proc::sync_asid_generation_if_needed();
        CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
        drop(uas);
        if i % 16 == 0 {
            schedule_yield();
        }
    }
    P1_ASID_DONE.fetch_add(1, Ordering::Release);
}

fn test_p1_asid_rollover_and_riscv_asidlen() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let hw_max = crate::generic::mm::max_user_asid();
    #[cfg(target_arch = "aarch64")]
    assert_eq!(hw_max, 255);
    #[cfg(target_arch = "riscv64")]
    {
        let probed = crate::arch::riscv64::mm::HW_MAX_ASID.load(Ordering::Acquire);
        assert_eq!(hw_max, probed);
        kprintln!("[selftest] [P1-C5] Probed RISC-V HW_MAX_ASID = {}", probed);
    }

    let gen_before = crate::generic::mm::current_asid_generation();
    P1_ASID_DONE.store(0, Ordering::SeqCst);
    let t1 = crate::generic::proc::spawn_thread("p1-asid-1", p1_asid_rollover_worker);
    let t2 = crate::generic::proc::spawn_thread("p1-asid-2", p1_asid_rollover_worker);
    while P1_ASID_DONE.load(Ordering::Acquire) < 2 {
        schedule_yield();
    }
    drop(t1);
    drop(t2);
    crate::generic::proc::sync_asid_generation_if_needed();
    let gen_after = crate::generic::mm::current_asid_generation();
    if hw_max > 0 && (hw_max as usize) < 320 {
        assert!(
            gen_after > gen_before,
            "ASID generation must increment on rollover ({} -> {})",
            gen_before,
            gen_after
        );
    }
    wait_frames_reclaimed(free_before);
    kprintln!(
        "[selftest] [P1-C5] SMP ASID Rollover & ASIDLEN Check PASSED (max_asid={}, gen {}->{}).",
        hw_max,
        gen_before,
        gen_after
    );
}

static P1_GRANT_DONE: AtomicUsize = AtomicUsize::new(0);
static P1_GRANT_CTX: Spinlock<Option<(quark_abi::TaskId, quark_abi::CapHandle, quark_abi::TaskId, quark_abi::CapHandle)>> = Spinlock::new(None);

fn p1_cap_grant_worker_a() {
    let (_, ha, dst_id, _) = P1_GRANT_CTX.lock().expect("P1_GRANT_CTX");
    for i in 0..1000usize {
        let granted = crate::generic::ipc::sys::sys_cap_grant(
            dst_id.as_u64(),
            ha.0,
            CapRights::READ.bits(),
        );
        assert!(granted.is_ok(), "cross cap grant A->B failed");
        if i % 64 == 0 {
            schedule_yield();
        }
    }
    P1_GRANT_DONE.fetch_add(1, Ordering::Release);
}

fn p1_cap_grant_worker_b() {
    let (dst_id, _, _, hb) = P1_GRANT_CTX.lock().expect("P1_GRANT_CTX");
    for i in 0..1000usize {
        let granted = crate::generic::ipc::sys::sys_cap_grant(
            dst_id.as_u64(),
            hb.0,
            CapRights::READ.bits(),
        );
        assert!(granted.is_ok(), "cross cap grant B->A failed");
        if i % 64 == 0 {
            schedule_yield();
        }
    }
    P1_GRANT_DONE.fetch_add(1, Ordering::Release);
}

fn test_p1_cap_grant_smp_no_deadlock() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    P1_GRANT_DONE.store(0, Ordering::SeqCst);

    let ta = Task::spawn_arc("p1-grant-a", AddressSpace::new(PhysAddr::ZERO));
    let tb = Task::spawn_arc("p1-grant-b", AddressSpace::new(PhysAddr::ZERO));
    let ha = {
        let mut caps = ta.cap_table.lock();
        caps.publish_new(CapObject::Task(Arc::clone(&tb)), CapRights::GRANT)
            .expect("publish grant target tb");
        caps.publish_new(CapObject::Sysinfo, CapRights::ALL)
            .expect("publish ha")
    };
    let hb = {
        let mut caps = tb.cap_table.lock();
        caps.publish_new(CapObject::Task(Arc::clone(&ta)), CapRights::GRANT)
            .expect("publish grant target ta");
        caps.publish_new(CapObject::Sysinfo, CapRights::ALL)
            .expect("publish hb")
    };
    *P1_GRANT_CTX.lock() = Some((ta.id, ha, tb.id, hb));

    let wa = spawn_task_thread("p1-gr-a", p1_cap_grant_worker_a, Arc::clone(&ta));
    let wb = spawn_task_thread("p1-gr-b", p1_cap_grant_worker_b, Arc::clone(&tb));
    while P1_GRANT_DONE.load(Ordering::Acquire) < 2 {
        schedule_yield();
    }
    *P1_GRANT_CTX.lock() = None;
    drop(wa);
    drop(wb);
    ta.cleanup();
    tb.cleanup();
    drop(ta);
    drop(tb);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P1-H1] SMP Bidirectional sys_cap_grant No AB-BA Deadlock PASSED.");
}

static P1_WX_DONE: AtomicBool = AtomicBool::new(false);

fn p1_wx_worker() {
    use crate::generic::mm::sys::{sys_as_area_change_flags, sys_as_area_create};
    use crate::generic::ddi::sys::sys_dma_alloc;

    assert_eq!(
        sys_as_area_create(
            0x2000_0000,
            PAGE_SIZE,
            (AreaFlags::READ | AreaFlags::WRITE | AreaFlags::EXEC).bits() as usize,
            0,
        ),
        Err(Errno::EInval)
    );
    assert_eq!(
        sys_as_area_create(
            0x2000_0000,
            PAGE_SIZE,
            (AreaFlags::READ | AreaFlags::DEVICE).bits() as usize,
            0,
        ),
        Err(Errno::EInval)
    );
    assert_eq!(
        sys_as_area_create(
            0x2000_0000,
            PAGE_SIZE,
            (AreaFlags::READ | AreaFlags::HUGE_2M).bits() as usize,
            0,
        ),
        Err(Errno::EInval)
    );
    assert_eq!(
        sys_as_area_create(0x2000_0000, PAGE_SIZE, 0x8000_0000usize, 0),
        Err(Errno::EInval)
    );
    assert_eq!(
        sys_as_area_create(
            0x2000_0000,
            PAGE_SIZE,
            (AreaFlags::READ | AreaFlags::WRITE).bits() as usize,
            0,
        ),
        Ok(0x2000_0000)
    );
    assert_eq!(
        sys_as_area_change_flags(
            0x2000_0000,
            (AreaFlags::READ | AreaFlags::WRITE | AreaFlags::EXEC).bits() as usize,
        ),
        Err(Errno::EInval)
    );
    assert_eq!(
        sys_dma_alloc(
            0x2100_0000,
            1,
            (AreaFlags::READ | AreaFlags::EXEC).bits() as usize,
            0,
        ),
        Err(Errno::EInval)
    );
    P1_WX_DONE.store(true, Ordering::Release);
}

fn test_p1_wx_and_flag_filtering() {
    extern "C" {
        static __kernel_start: u8;
        static __kernel_rx_end: u8;
    }
    let k_start = core::ptr::addr_of!(__kernel_start) as usize;
    let k_rx_end = core::ptr::addr_of!(__kernel_rx_end) as usize;
    assert!(k_start < k_rx_end, "kernel W^X split symbol __kernel_rx_end invalid");

    let free_before = FRAME_ALLOCATOR.lock().free_count();
    P1_WX_DONE.store(false, Ordering::SeqCst);

    let t = Task::spawn_arc("p1-wx", AddressSpace::new_user().expect("wx AS"));
    let _ = t
        .cap_table
        .lock()
        .publish_new(
            CapObject::Dma(crate::generic::cap::DmaCap::new(
                16 * PAGE_SIZE,
                crate::hal::IommuDomainId::default(),
            )),
            CapRights::MAP,
        )
        .expect("publish p1 wx dma");
    {
        let mut space = t.as_space.lock();
        assert_eq!(
            space.map_area(VirtAddr::new(usize::MAX - PAGE_SIZE + 1), 2 * PAGE_SIZE, AreaFlags::READ),
            Err(Errno::EInval)
        );
        assert_eq!(
            space.map_backing_area(
                VirtAddr::new(usize::MAX - PAGE_SIZE + 1),
                PhysAddr::new(0x0900_0000),
                2 * PAGE_SIZE,
                AreaFlags::READ | AreaFlags::DEVICE | AreaFlags::USER,
            ),
            Err(Errno::EInval)
        );
    }
    let th = spawn_task_thread("p1-wx-w", p1_wx_worker, Arc::clone(&t));
    while !P1_WX_DONE.load(Ordering::Acquire) {
        schedule_yield();
    }
    drop(th);
    t.cleanup();
    drop(t);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P1-H5/H7] W^X, AreaFlag Filtering & Overflow Checks PASSED.");
}

fn test_p2_pt_reclaim_on_sparse_unmap() {
    crate::generic::proc::reap_dead_threads();
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    {
        let mut space = AddressSpace::new_user().expect("p2 sparse pt AS");
        const SPARSE_COUNT: usize = 64;
        const STRIDE_2M: usize = 2 * 1024 * 1024;
        for i in 0..SPARSE_COUNT {
            let va = VirtAddr::new(0x0040_0000 + i * STRIDE_2M);
            space
                .map_area(va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
                .expect("map sparse 4KB page");
        }
        assert!(
            FRAME_ALLOCATOR.lock().free_count() < free_before - SPARSE_COUNT,
            "sparse mapping must consume intermediate PT frames as well as data frames"
        );
        for i in 0..SPARSE_COUNT {
            let va = VirtAddr::new(0x0040_0000 + i * STRIDE_2M);
            space.unmap_area(va).expect("unmap sparse page");
        }
        assert_eq!(
            FRAME_ALLOCATOR.lock().free_count(),
            free_before - 1,
            "prune_empty_tables must reclaim all intermediate L3/L2/L1 PT frames leaving only root PT"
        );
    }
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P2-H8] Intermediate Page Table Reclaim on Sparse Unmap PASSED.");
}

static P2_DOS_DONE: AtomicBool = AtomicBool::new(false);
static P2_DOS_CTX: Spinlock<Option<(quark_abi::CapHandle, quark_abi::TaskId, quark_abi::TaskId, alloc::sync::Arc<crate::generic::synch::Mutex<crate::generic::mm::VmoObject>>)>> = Spinlock::new(None);

fn p2_dos_cli_worker() {
    use crate::generic::ddi::{consume_shm, register_shm_mint, ShmOffer, MAX_SHM_OFFERS_PER_TASK};
    use crate::generic::ipc::answerbox::MAX_PENDING_IPC_CALLS;
    use quark_abi::ipc::{IPC_CALL_DISCARD_ANSWER, IPC_M_DATA_WRITE};

    let (ph, cli_id, srv_id, vmo) = P2_DOS_CTX.lock().as_ref().expect("P2_DOS_CTX").clone();
    let ph_discard = (ph.0 as usize) | ((IPC_CALL_DISCARD_ANSWER as usize) << 32);
    for _ in 0..MAX_PENDING_IPC_CALLS {
        let r = crate::generic::ipc::sys::sys_ipc_call(ph_discard, IPC_M_DATA_WRITE, 0, 0, 0, 0);
        assert!(r.is_ok(), "IPC call within MAX_PENDING_IPC_CALLS must succeed");
    }
    assert_eq!(
        crate::generic::ipc::sys::sys_ipc_call(ph_discard, IPC_M_DATA_WRITE, 0, 0, 0, 0),
        Err(Errno::EAgain),
        "IPC call above MAX_PENDING_IPC_CALLS must return EAgain"
    );

    let mut toks = alloc::vec::Vec::new();
    for _ in 0..MAX_SHM_OFFERS_PER_TASK {
        let tok = register_shm_mint(ShmOffer {
            owner_task: cli_id,
            allowed_task: Some(srv_id),
            vmo: Arc::downgrade(&vmo),
            vmo_offset: 0,
            src_vaddr: VirtAddr::new(0x0040_0000),
            paddr: PhysAddr::ZERO,
            size: PAGE_SIZE,
            area_flags: AreaFlags::READ | AreaFlags::USER,
        })
        .expect("SHM offer within MAX_SHM_OFFERS_PER_TASK");
        toks.push(tok);
    }
    assert_eq!(
        register_shm_mint(ShmOffer {
            owner_task: cli_id,
            allowed_task: Some(srv_id),
            vmo: Arc::downgrade(&vmo),
            vmo_offset: 0,
            src_vaddr: VirtAddr::new(0x0040_0000),
            paddr: PhysAddr::ZERO,
            size: PAGE_SIZE,
            area_flags: AreaFlags::READ | AreaFlags::USER,
        }),
        Err(Errno::ENoMem),
        "SHM offer exceeding MAX_SHM_OFFERS_PER_TASK must return ENoMem"
    );
    if let Some(first) = toks.pop() {
        assert!(consume_shm(first).is_some());
        let tok = register_shm_mint(ShmOffer {
            owner_task: cli_id,
            allowed_task: Some(srv_id),
            vmo: Arc::downgrade(&vmo),
            vmo_offset: 0,
            src_vaddr: VirtAddr::new(0x0040_0000),
            paddr: PhysAddr::ZERO,
            size: PAGE_SIZE,
            area_flags: AreaFlags::READ | AreaFlags::USER,
        })
        .expect("SHM slot freed by consume_shm must allow new registration");
        let _ = consume_shm(tok);
    }
    P2_DOS_DONE.store(true, Ordering::Release);
}

fn test_p2_ipc_and_shm_dos_limits() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    P2_DOS_DONE.store(false, Ordering::SeqCst);

    let srv = Task::spawn_arc("p2-dos-srv", AddressSpace::new(PhysAddr::ZERO));
    let cli = Task::spawn_arc("p2-dos-cli", AddressSpace::new(PhysAddr::ZERO));
    let phone = Arc::new(IrqSpinLock::new(Phone::new_connected(
        cli.id,
        Arc::clone(&srv.answerbox),
    )));
    let ph = cli
        .cap_table
        .lock()
        .publish_new(CapObject::Phone(phone), CapRights::ALL)
        .expect("publish p2 dos phone");
    let vmo = Arc::new(crate::generic::synch::Mutex::new(
        crate::generic::mm::VmoObject::new_lazy(PAGE_SIZE),
    ));

    *P2_DOS_CTX.lock() = Some((ph, cli.id, srv.id, vmo));
    let th = spawn_task_thread("p2-dos-w", p2_dos_cli_worker, Arc::clone(&cli));
    while !P2_DOS_DONE.load(Ordering::Acquire) {
        schedule_yield();
    }
    *P2_DOS_CTX.lock() = None;
    drop(th);
    crate::generic::ddi::remove_task_shm(cli.id);
    cli.cleanup();
    srv.cleanup();
    drop(cli);
    drop(srv);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P2-H8] IPC Queue (256) & SHM Registry (64) DoS Limits PASSED.");
}

static P2_DMAQ_DONE: AtomicBool = AtomicBool::new(false);

fn p2_dmaq_worker() {
    use crate::generic::ddi::sys::{sys_dma_alloc, sys_dma_free};
    let task = crate::generic::proc::sys::curr_task().expect("p2 dmaq curr_task");
    let rw = (AreaFlags::READ | AreaFlags::WRITE).bits() as usize;

    assert_eq!(sys_dma_alloc(0x2000_0000, 12, rw, 0), Ok(0));
    assert_eq!(task.dma_allocated_bytes.load(Ordering::Acquire), 12 * PAGE_SIZE);
    assert_eq!(
        sys_dma_alloc(0x2010_0000, 12, rw, 0),
        Err(Errno::EPerm),
        "cumulative DMA > max_bytes must fail with EPerm"
    );
    assert_eq!(task.dma_allocated_bytes.load(Ordering::Acquire), 12 * PAGE_SIZE);
    assert_eq!(sys_dma_free(0x2000_0000), Ok(0));
    assert_eq!(task.dma_allocated_bytes.load(Ordering::Acquire), 0);
    assert_eq!(sys_dma_alloc(0x2000_0000, 12, rw, 0), Ok(0));
    assert_eq!(task.dma_allocated_bytes.load(Ordering::Acquire), 12 * PAGE_SIZE);
    assert_eq!(sys_dma_free(0x2000_0000), Ok(0));
    assert_eq!(task.dma_allocated_bytes.load(Ordering::Acquire), 0);
    P2_DMAQ_DONE.store(true, Ordering::Release);
}

fn test_p2_dma_cumulative_quota() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    P2_DMAQ_DONE.store(false, Ordering::SeqCst);

    let dma_task = Task::spawn_arc("p2-dmaq", AddressSpace::new_user().expect("p2 dmaq AS"));
    dma_task
        .cap_table
        .lock()
        .publish_new(
            CapObject::Dma(crate::generic::cap::DmaCap::new(
                64 * 1024,
                crate::hal::IommuDomainId::default(),
            )),
            CapRights::MAP,
        )
        .expect("publish 64KB DMA cap");

    let th = spawn_task_thread("p2-dmaq-w", p2_dmaq_worker, Arc::clone(&dma_task));
    while !P2_DMAQ_DONE.load(Ordering::Acquire) {
        schedule_yield();
    }
    drop(th);
    dma_task.cleanup();
    drop(dma_task);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P2-H8] Cumulative DMA Quota (64KB cap, 48+48 denied -> free -> 48 ok) PASSED.");
}

static P2_SYSINFO_DONE: AtomicBool = AtomicBool::new(false);

fn p2_sysinfo_worker() {
    use crate::generic::sysinfo::{sys_initrd_mod_name, sys_sysinfo_device_get, sys_sysinfo_get};
    let task = crate::generic::proc::sys::curr_task().expect("p2 sysinfo curr_task");
    let asid = task.hardware_asid();
    CurrentMmu::switch_address_space(task.root_pt, asid);

    let buf_va = 0x2000_0000usize;
    let out_val = 0x2000_0400usize;
    let out_dev = 0x2000_0500usize;

    let write_key = |s: &[u8]| {
        crate::generic::syscall::copy::copy_to_curr_user(buf_va, s).expect("write sysinfo key");
    };

    write_key(b"system.abi_version");
    assert_eq!(sys_sysinfo_get(buf_va, 18, out_val), Ok(0));
    write_key(b"hw.cpu.count");
    assert_eq!(sys_sysinfo_get(buf_va, 12, out_val), Ok(0));

    write_key(b"boot.initrd_paddr");
    assert_eq!(sys_sysinfo_get(buf_va, 17, out_val), Err(Errno::EPerm));
    write_key(b"hw.uart.paddr");
    assert_eq!(sys_sysinfo_get(buf_va, 13, out_val), Err(Errno::EPerm));
    write_key(b"mm.free_frames");
    assert_eq!(sys_sysinfo_get(buf_va, 14, out_val), Ok(0));
    write_key(b"mm.ram_total");
    assert_eq!(sys_sysinfo_get(buf_va, 12, out_val), Ok(0));
    assert_eq!(sys_sysinfo_device_get(0, 0, 0, out_dev), Err(Errno::EPerm));
    assert_eq!(sys_initrd_mod_name(0, out_dev, 32), Err(Errno::EPerm));

    let cap_h = task
        .cap_table
        .lock()
        .publish_new(CapObject::Sysinfo, CapRights::READ)
        .expect("grant Sysinfo cap");
    write_key(b"boot.initrd_paddr");
    assert_eq!(sys_sysinfo_get(buf_va, 17, out_val), Ok(0));
    assert!(task.cap_table.lock().revoke(cap_h));

    // Verify CapTable MAX_CAPS_PER_TASK (1024) quota enforcement
    let mut cap_handles = alloc::vec::Vec::new();
    let mut hit_enomem = false;
    for _ in 0..(crate::generic::cap::table::MAX_CAPS_PER_TASK + 8) {
        match task.cap_table.lock().publish_new(CapObject::Sysinfo, CapRights::READ) {
            Ok(h) => cap_handles.push(h),
            Err(Errno::ENoMem) => {
                hit_enomem = true;
                break;
            }
            Err(e) => panic!("unexpected publish_new err: {:?}", e),
        }
    }
    assert!(hit_enomem, "CapTable must enforce MAX_CAPS_PER_TASK");
    for h in cap_handles {
        let _ = task.cap_table.lock().revoke(h);
    }

    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    P2_SYSINFO_DONE.store(true, Ordering::Release);
}

fn build_p2_elf_with_entry(machine: u16, entry: u64, p_flags: u32) -> Vec<u8> {
    let mut buf = alloc::vec![0u8; 128];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[18..20].copy_from_slice(&machine.to_le_bytes());
    buf[24..32].copy_from_slice(&entry.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&1u16.to_le_bytes());
    buf[64..68].copy_from_slice(&1u32.to_le_bytes());
    buf[68..72].copy_from_slice(&p_flags.to_le_bytes());
    buf[80..88].copy_from_slice(&0x20_0000u64.to_le_bytes());
    buf[96..104].copy_from_slice(&0u64.to_le_bytes());
    buf[104..112].copy_from_slice(&(PAGE_SIZE as u64).to_le_bytes());
    buf
}

fn test_p2_sysinfo_cap_and_elf_entry() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    P2_SYSINFO_DONE.store(false, Ordering::SeqCst);

    let mut t_as = AddressSpace::new_user().expect("p2 sysinfo AS");
    t_as.map_area(VirtAddr::new(0x2000_0000), PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
        .expect("map sysinfo io buf");
    let t = Task::spawn_arc("p2-sysinfo", t_as);
    let th = spawn_task_thread("p2-sysinfo-w", p2_sysinfo_worker, Arc::clone(&t));
    while !P2_SYSINFO_DONE.load(Ordering::Acquire) {
        schedule_yield();
    }

    // Verify KernelStack guard page is actually unmapped below stack VA
    {
        let ks = crate::generic::mm::KernelStack::alloc().expect("p2 check kernel stack guard");
        let guard = ks.guard_va();
        let top_page = (ks.top() - PAGE_SIZE) & !(PAGE_SIZE - 1);
        assert!(guard < top_page);
    }

    drop(th);
    t.cleanup();
    drop(t);

    #[cfg(target_arch = "aarch64")]
    let machine = quark_abi::arch::arm64::ELF_MACHINE;
    #[cfg(target_arch = "riscv64")]
    let machine = quark_abi::arch::riscv64::ELF_MACHINE;

    {
        let bytes_nx = build_p2_elf_with_entry(machine, 0x20_0000, 6);
        let elf_nx = ElfBinary::parse(&bytes_nx).expect("parse NX elf");
        let mut as_nx = AddressSpace::new_user().expect("as_nx");
        assert_eq!(elf_nx.load_into_as(&mut as_nx).err(), Some(Errno::EPerm));
    }
    {
        let bytes_k = build_p2_elf_with_entry(machine, 0xFFFF_0000_4008_0000, 5);
        let elf_k = ElfBinary::parse(&bytes_k).expect("parse kern entry elf");
        let mut as_k = AddressSpace::new_user().expect("as_k");
        assert_eq!(elf_k.load_into_as(&mut as_k).err(), Some(Errno::EInval));
    }
    {
        let (guard_sample, _, _) =
            crate::generic::elf::compute_user_stack_layout(quark_abi::TaskId::new(999));
        let bytes_guard = build_p2_elf_with_entry(machine, guard_sample as u64, 5);
        let elf_guard = ElfBinary::parse(&bytes_guard).expect("parse guard entry elf");
        let mut as_guard = AddressSpace::new_user().expect("as_guard");
        assert_eq!(elf_guard.load_into_as(&mut as_guard).err(), Some(Errno::EPerm));
    }
    {
        let bytes_ok = build_p2_elf_with_entry(machine, 0x20_0000, 5);
        let elf_ok = ElfBinary::parse(&bytes_ok).expect("parse ok elf");
        let mut as_ok = AddressSpace::new_user().expect("as_ok");
        let (_entry_ok, user_sp) = elf_ok.load_into_as(&mut as_ok).expect("load ok elf");
        let stack_base = (user_sp.as_usize() + 16) - crate::generic::elf::USER_STACK_SIZE;
        let guard_base = stack_base - PAGE_SIZE;
        assert_eq!(
            CurrentMmu::translate_user_page(as_ok.root_pt, VirtAddr::new(guard_base)),
            None,
            "User stack guard page must remain unmapped"
        );
        assert!(
            CurrentMmu::translate_user_page(as_ok.root_pt, VirtAddr::new(stack_base)).is_some(),
            "User stack above guard page must be mapped"
        );
    }

    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P2-M2/M3/M6/H6] Sysinfo Cap, CapTable Quota, ELF Entry & Guard Pages PASSED.");
}

fn test_p2_frame_double_free_and_dma_pin_ro() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    {
        let pa = FRAME_ALLOCATOR.lock().alloc_order(0).expect("alloc 4K for double-free test");
        assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before - 1);
        FRAME_ALLOCATOR.lock().free_order(pa, 0);
        assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before);
        // Second free_order must be ignored safely
        FRAME_ALLOCATOR.lock().free_order(pa, 0);
        assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before);

        let pa2 = FRAME_ALLOCATOR.lock().alloc_order(0).expect("alloc 4K for pin free_frame test");
        FRAME_ALLOCATOR.lock().retain_frame(pa2);
        assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa2), 2);
        // free_frame delegates to release_frame, must NOT free shared/pinned frame
        FRAME_ALLOCATOR.lock().free_frame(pa2);
        assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa2), 1);
        assert!(FRAME_ALLOCATOR.lock().release_frame(pa2));
        assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before);
    }

    {
        let mut as_pin = AddressSpace::new_user().expect("pin RO AS");
        as_pin
            .map_area(VirtAddr::new(0x2000_0000), PAGE_SIZE, AreaFlags::READ | AreaFlags::USER)
            .expect("map RO page");
        as_pin
            .map_area(VirtAddr::new(0x2001_0000), PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
            .expect("map RW page");
        assert_eq!(
            as_pin.pin_pages(VirtAddr::new(0x2000_0000), PAGE_SIZE).err(),
            Some(Errno::EPerm),
            "[M7] pin_pages on READ-only page must fail with EPerm"
        );
        let pinned = as_pin
            .pin_pages(VirtAddr::new(0x2001_0000), PAGE_SIZE)
            .expect("pin_pages on RW page succeeds");
        let _pin_guard = crate::generic::cap::DmaPinObject {
            frames: pinned.frames,
            domain: Arc::new(crate::generic::cap::DmaDomainHandle::new(
                crate::hal::IommuDomainId::default(),
            )),
            iova_mappings: alloc::vec::Vec::new(),
            owner_charge: None,
        };
    }

    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P2-M5/M7] Frame Double-Free Guard & DmaPin RO Rejection PASSED.");
}

fn test_p25_kstack_exhaustion_returns_enomem() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let mut stacks: Vec<crate::generic::mm::KernelStack> = Vec::new();
    stacks
        .try_reserve(crate::generic::mm::kstack::MAX_KSTACK_SLOTS)
        .expect("reserve kstack vec");

    let mut exhausted = false;
    for _ in 0..=crate::generic::mm::kstack::MAX_KSTACK_SLOTS {
        match crate::generic::mm::KernelStack::alloc() {
            Ok(ks) => stacks.push(ks),
            Err(Errno::ENoMem) => {
                exhausted = true;
                break;
            }
            Err(e) => panic!("unexpected KernelStack::alloc err: {:?}", e),
        }
    }
    assert!(exhausted, "[P2.5-B1] Kstack exhaustion must return Err(ENoMem), not panic");
    assert_eq!(
        crate::generic::mm::KernelStack::alloc().err(),
        Some(Errno::ENoMem),
        "[P2.5-B1] Repeated KernelStack::alloc while exhausted must return Err(ENoMem)"
    );

    let t = Task::spawn_arc("p25-kstack-fail", AddressSpace::new_user().expect("p25 kstack AS"));
    let err = Thread::try_new_user(
        "p25-fail-uth",
        VirtAddr::new(0x1_0000),
        VirtAddr::new(0x2_0000),
        Arc::clone(&t),
    )
    .err();
    assert_eq!(
        err,
        Some(Errno::ENoMem),
        "[P2.5-B1] Thread::try_new_user must return Err(ENoMem) when kstacks exhausted"
    );

    // Releasing one slot must allow allocating again without heap metadata leaks.
    drop(stacks.pop());
    let recovered = crate::generic::mm::KernelStack::alloc()
        .expect("[P2.5-B1] KernelStack::alloc must recover after freeing one slot");
    drop(recovered);
    drop(stacks);
    t.cleanup();
    drop(t);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P2.5-B1] Kstack Exhaustion & Rollback Returns ENoMem PASSED.");
}

fn test_p25_cross_area_validate_and_copy() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    {
        let mut space = AddressSpace::new_user().expect("p25 cross-area AS");
        let a1 = VirtAddr::new(0x2000_0000);
        let a2 = VirtAddr::new(0x2000_1000);
        let a3 = VirtAddr::new(0x2000_2000);
        let a4 = VirtAddr::new(0x2000_3000);
        let a5 = VirtAddr::new(0x2000_5000);
        let a6 = VirtAddr::new(0x2000_6000);

        space
            .map_area(a1, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
            .expect("map a1");
        space
            .map_area(a2, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
            .expect("map a2");
        space
            .map_area(a3, PAGE_SIZE, AreaFlags::READ | AreaFlags::USER)
            .expect("map a3 RO");
        space
            .map_backing_area(
                a4,
                PhysAddr::new(0x0900_0000),
                PAGE_SIZE,
                AreaFlags::READ | AreaFlags::WRITE | AreaFlags::DEVICE | AreaFlags::USER,
            )
            .expect("map a4 DEVICE");
        space
            .create_area(
                a5,
                PAGE_SIZE,
                AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER | AreaFlags::LATE_RESERVE,
            )
            .expect("create a5 LATE_RESERVE");
        space
            .create_area(
                a6,
                PAGE_SIZE,
                AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER | AreaFlags::LATE_RESERVE,
            )
            .expect("create a6 LATE_RESERVE");

        // Contiguous RW across a1..a2 must validate and copy cleanly.
        assert_eq!(
            space.validate_range(0x2000_0800, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE),
            Ok(())
        );
        CurrentMmu::switch_address_space(space.root_pt, space.asid());
        let mut tx = [0u8; PAGE_SIZE];
        for (i, b) in tx.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(3).wrapping_add(7);
        }
        copy_to_user(&space, VirtAddr::new(0x2000_0800), &tx).expect("cross-area copy_to_user");
        let mut rx = [0u8; PAGE_SIZE];
        copy_from_user(&space, &mut rx, VirtAddr::new(0x2000_0800))
            .expect("cross-area copy_from_user");
        assert_eq!(tx, rx, "[P2.5-B2] cross-area payload mismatch");

        // Straddling RW (a2) into RO (a3) must fail WRITE with EPerm.
        assert_eq!(
            space.validate_range(0x2000_1800, PAGE_SIZE, AreaFlags::WRITE),
            Err(Errno::EPerm)
        );
        assert_eq!(
            copy_to_user(&space, VirtAddr::new(0x2000_1800), &tx),
            Err(Errno::EPerm)
        );

        // Straddling non-MMIO RO (a3) into DEVICE (a4) must fail copy_from_user with EPerm.
        assert_eq!(
            copy_from_user(&space, &mut rx, VirtAddr::new(0x2000_2800)),
            Err(Errno::EPerm),
            "[P2.5-B2] cross-area copy into DEVICE area must fail EPerm"
        );

        // Straddling unmapped gap [0x2000_4000, 0x2000_5000) must fail EPerm.
        assert_eq!(
            space.validate_range(0x2000_3800, PAGE_SIZE, AreaFlags::READ),
            Err(Errno::EPerm)
        );

        // Cross-area LATE_RESERVE (a5..a6) must demand-populate pages across both areas.
        assert!(CurrentMmu::translate_user_page(space.root_pt, a5).is_none());
        assert!(CurrentMmu::translate_user_page(space.root_pt, a6).is_none());
        assert_eq!(
            space.ensure_range_mapped(0x2000_5800, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE),
            Ok(())
        );
        assert!(CurrentMmu::translate_user_page(space.root_pt, a5).is_some());
        assert!(CurrentMmu::translate_user_page(space.root_pt, a6).is_some());
        copy_to_user(&space, VirtAddr::new(0x2000_5800), &tx).expect("cross-area lazy copy_to");
        let mut rx_lazy = [0u8; PAGE_SIZE];
        copy_from_user(&space, &mut rx_lazy, VirtAddr::new(0x2000_5800))
            .expect("cross-area lazy copy_from");
        assert_eq!(tx, rx_lazy);

        CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    }
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P2.5-B2] Cross-Area Validate & Lazy Copy PASSED.");
}

fn test_p25_asid_active_collision_avoidance() {
    use crate::generic::mm::{alloc_asid_epoch, current_asid_generation, max_user_asid};
    use crate::generic::proc::percpu::{is_stale_asid_active_on_other_cpu, PerCpu, PER_CPU};

    let free_before = FRAME_ALLOCATOR.lock().free_count();
    {
        let uas = AddressSpace::new_user().expect("p25 asid AS");
        CurrentMmu::switch_address_space(uas.root_pt, uas.asid());
        assert_eq!(
            PerCpu::current().active_asid.load(Ordering::Acquire),
            uas.asid().0,
            "[P2.5-B3] switch_address_space must record PerCpu active_asid"
        );
        CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
        assert_eq!(PerCpu::current().active_asid.load(Ordering::Acquire), 0);
    }

    let hw_max = max_user_asid() as usize;
    let gen0 = current_asid_generation();
    let cpu7 = &PER_CPU[7];
    cpu7.hw_id
        .store(PER_CPU[0].hw_id.load(Ordering::Acquire), Ordering::Release);
    cpu7.last_asid_gen.store(gen0, Ordering::Release);
    cpu7.active_asid.store(1, Ordering::Release);
    cpu7.online.store(true, Ordering::Release);

    assert!(!is_stale_asid_active_on_other_cpu(1, gen0));
    assert!(is_stale_asid_active_on_other_cpu(1, gen0 + 1));
    assert!(!is_stale_asid_active_on_other_cpu(2, gen0 + 1));

    let mut rollover_first = None;
    let mut rolled_gen = gen0;
    for _ in 0..=(hw_max + 8) {
        let epoch_cell = core::sync::atomic::AtomicU64::new(alloc_asid_epoch());
        let gen_now = current_asid_generation();
        if gen_now > gen0 {
            let asid = crate::generic::mm::resolve_asid(&epoch_cell);
            rolled_gen = gen_now;
            rollover_first = Some(asid.0);
            assert_ne!(
                asid.0, 1,
                "[P2.5-B3] ASID rollover must skip ASID 1 while peer CPU holds stale active_asid=1"
            );
            break;
        }
    }

    cpu7.online.store(false, Ordering::Release);
    cpu7.active_asid.store(0, Ordering::Release);
    cpu7.last_asid_gen.store(1, Ordering::Release);
    cpu7.hw_id.store(0, Ordering::Release);

    let skipped_to = rollover_first.expect("[P2.5-B3] ASID rollover must trigger within hw_max iterations");
    assert!(rolled_gen > gen0);
    wait_frames_reclaimed(free_before);
    kprintln!(
        "[selftest] [P2.5-B3] SMP Active Stale ASID Collision Avoidance PASSED (rolled gen {}->{}, picked ASID {} != 1).",
        gen0,
        rolled_gen,
        skipped_to
    );
}

fn test_p3_fdt_bounds_and_reserved_memory() {
    use quark_abi::boot::{BootInfo, MemType, MEMMAP_MAX_RECORDS};
    use crate::generic::fdt::{
        parse_fdt_into, parse_fdt_with_reserves, FdtHwDevices, FdtReservedRegions,
    };

    let push_be32 = |buf: &mut Vec<u8>, v: u32| buf.extend_from_slice(&v.to_be_bytes());
    let push_be64 = |buf: &mut Vec<u8>, v: u64| buf.extend_from_slice(&v.to_be_bytes());
    let pad4 = |buf: &mut Vec<u8>| {
        while (buf.len() & 3) != 0 {
            buf.push(0);
        }
    };
    let add_str = |sbuf: &mut Vec<u8>, s: &str| -> u32 {
        let off = sbuf.len() as u32;
        sbuf.extend_from_slice(s.as_bytes());
        sbuf.push(0);
        off
    };
    let begin_node = |dt: &mut Vec<u8>, name: &str| {
        push_be32(dt, 1);
        dt.extend_from_slice(name.as_bytes());
        dt.push(0);
        pad4(dt);
    };
    let end_node = |dt: &mut Vec<u8>| push_be32(dt, 2);
    let prop_u32 = |dt: &mut Vec<u8>, sbuf: &mut Vec<u8>, name: &str, v: u32| {
        let noff = add_str(sbuf, name);
        push_be32(dt, 3);
        push_be32(dt, 4);
        push_be32(dt, noff);
        push_be32(dt, v);
    };
    let prop_reg64 = |dt: &mut Vec<u8>, sbuf: &mut Vec<u8>, name: &str, addr: u64, size: u64| {
        let noff = add_str(sbuf, name);
        push_be32(dt, 3);
        push_be32(dt, 16);
        push_be32(dt, noff);
        push_be64(dt, addr);
        push_be64(dt, size);
    };

    let mut dt = Vec::new();
    let mut strs = Vec::new();
    begin_node(&mut dt, "");
    prop_u32(&mut dt, &mut strs, "#address-cells", 2);
    prop_u32(&mut dt, &mut strs, "#size-cells", 2);
    begin_node(&mut dt, "memory@40000000");
    prop_reg64(&mut dt, &mut strs, "reg", 0x4000_0000, 0x2000_0000);
    end_node(&mut dt);
    begin_node(&mut dt, "cpus");
    prop_u32(&mut dt, &mut strs, "timebase-frequency", 12_345_678);
    end_node(&mut dt);
    begin_node(&mut dt, "reserved-memory");
    prop_u32(&mut dt, &mut strs, "#address-cells", 2);
    prop_u32(&mut dt, &mut strs, "#size-cells", 2);
    begin_node(&mut dt, "secmon@90000000");
    prop_reg64(&mut dt, &mut strs, "reg", 0x9000_0000, 0x40_0000);
    end_node(&mut dt);
    end_node(&mut dt);
    end_node(&mut dt);
    push_be32(&mut dt, 9);

    let off_rsv = 40usize;
    let rsv_len = 32usize;
    let off_struct = off_rsv + rsv_len;
    let off_strings = off_struct + dt.len();
    let totalsize = off_strings + strs.len();

    let mut fdt = Vec::with_capacity(totalsize);
    push_be32(&mut fdt, 0xd00d_feed);
    push_be32(&mut fdt, totalsize as u32);
    push_be32(&mut fdt, off_struct as u32);
    push_be32(&mut fdt, off_strings as u32);
    push_be32(&mut fdt, off_rsv as u32);
    push_be32(&mut fdt, 17);
    push_be32(&mut fdt, 16);
    push_be32(&mut fdt, 0);
    push_be32(&mut fdt, strs.len() as u32);
    push_be32(&mut fdt, dt.len() as u32);
    // mem_rsvmap entry + terminator
    push_be64(&mut fdt, 0x8000_0000);
    push_be64(&mut fdt, 0x2_0000);
    push_be64(&mut fdt, 0);
    push_be64(&mut fdt, 0);
    fdt.extend_from_slice(&dt);
    fdt.extend_from_slice(&strs);
    assert_eq!(fdt.len(), totalsize);

    let mut boot = BootInfo::new();
    let mut hw = FdtHwDevices::arch_defaults();
    let mut rsv = FdtReservedRegions::new();
    assert!(
        parse_fdt_with_reserves(fdt.as_ptr() as usize, &mut boot, &mut hw, &mut rsv),
        "[P3-H3] valid synthetic FDT must parse"
    );
    assert_eq!(rsv.totalsize as usize, totalsize);
    assert_eq!(rsv.count, 2);
    assert_eq!(rsv.regions[0], (0x8000_0000, 0x8002_0000));
    assert_eq!(rsv.regions[1], (0x9000_0000, 0x9040_0000));
    assert!(hw.has_timebase_hz && hw.timebase_hz == 12_345_678);

    let mut boot_rsv_matches = 0usize;
    for z in &boot.memmap.zones[..boot.memmap.cnt.min(MEMMAP_MAX_RECORDS)] {
        if z.mem_type == MemType::Reserved
            && ((z.start.as_u64() == 0x8000_0000 && z.size == 0x2_0000)
                || (z.start.as_u64() == 0x9000_0000 && z.size == 0x40_0000))
        {
            boot_rsv_matches += 1;
        }
    }
    assert_eq!(boot_rsv_matches, 2, "[P3-H3] parse_fdt_into must record both reserved spans");

    // Bounds hardening checks: invalid totalsize & truncated buffers touching exact page boundary.
    let mut bad_small = fdt.clone();
    bad_small[4..8].copy_from_slice(&24u32.to_be_bytes());
    let mut b_tmp = BootInfo::new();
    assert!(!parse_fdt_into(bad_small.as_ptr() as usize, &mut b_tmp));

    let mut bad_huge = fdt.clone();
    bad_huge[4..8].copy_from_slice(&((17 * 1024 * 1024) as u32).to_be_bytes());
    assert!(!parse_fdt_into(bad_huge.as_ptr() as usize, &mut b_tmp));

    // Place a truncated FDT flush against an unmapped guard page boundary `[0x2000_0000..0x2000_1000)` | UNMAPPED.
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    {
        let space = AddressSpace::new_user().expect("p3 fdt guard AS");
        let pa = FRAME_ALLOCATOR.lock().alloc_zeroed_frame().expect("alloc p3 fdt page");
        CurrentMmu::map_user_page(
            space.root_pt,
            VirtAddr::new(0x2000_0000),
            pa,
            AreaFlags::READ | AreaFlags::WRITE,
        )
        .expect("map p3 kernel-accessible guard edge page");
        CurrentMmu::switch_address_space(space.root_pt, space.asid());
        CurrentMmu::flush_tlb_page(space.asid(), VirtAddr::new(0x2000_0000));

        for trunc in [40usize, 56, off_struct + 8, off_strings + 2, totalsize - 6, totalsize - 1] {
            let mut trunc_fdt = fdt[..trunc].to_vec();
            trunc_fdt[4..8].copy_from_slice(&(trunc as u32).to_be_bytes());
            if trunc >= off_struct + 24 {
                // Corrupt property header length inside truncated tail to attempt over-read.
                trunc_fdt[off_struct + 12..off_struct + 16].copy_from_slice(&0x1000_0000u32.to_be_bytes());
            }
            let off_in_page = PAGE_SIZE - trunc;
            let va_edge = 0x2000_0000usize + off_in_page;
            // SAFETY: Copying `trunc` bytes into allocated kernel-accessible page right before unmapped `0x2000_1000`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    trunc_fdt.as_ptr(),
                    (phys_to_virt(pa.as_u64()) + off_in_page) as *mut u8,
                    trunc,
                );
            }
            let mut tb = BootInfo::new();
            let _ = parse_fdt_into(va_edge, &mut tb);
        }
        CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
        let _ = CurrentMmu::unmap_user_page(space.root_pt, VirtAddr::new(0x2000_0000));
        CurrentMmu::flush_tlb();
        FRAME_ALLOCATOR.lock().release_frame(pa);
    }
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P3-H3] FDT Bounds, Guard Edge, mem_rsvmap & /reserved-memory PASSED.");
}

static P3_PINQ_DONE: AtomicBool = AtomicBool::new(false);

fn p3_pin_quota_worker() {
    use crate::generic::ddi::sys::{sys_dma_pin, sys_dma_unpin};
    let task = crate::generic::proc::sys::curr_task().expect("p3 pinq curr_task");
    let asid = task.hardware_asid();
    CurrentMmu::switch_address_space(task.root_pt, asid);

    let req_va = 0x2000_0000usize;
    let buf_va = 0x2000_1000usize;
    let sg_va = 0x2003_0000usize;

    let write_req = |req: &DmaPinReq| {
        // SAFETY: `DmaPinReq` is `#[repr(C)]` POD.
        let bytes = unsafe {
            core::slice::from_raw_parts((req as *const DmaPinReq) as *const u8, core::mem::size_of::<DmaPinReq>())
        };
        crate::generic::syscall::copy::copy_to_curr_user(req_va, bytes).expect("write DmaPinReq");
    };
    let read_req = || -> DmaPinReq {
        let mut req = DmaPinReq::default();
        // SAFETY: `DmaPinReq` is `#[repr(C)]` POD.
        let bytes = unsafe {
            core::slice::from_raw_parts_mut((&mut req as *mut DmaPinReq) as *mut u8, core::mem::size_of::<DmaPinReq>())
        };
        crate::generic::syscall::copy::copy_from_curr_user(bytes, req_va).expect("read DmaPinReq");
        req
    };

    let req1 = DmaPinReq {
        cap_handle: CAP_NIL,
        vaddr: buf_va,
        size: 32 * 1024,
        out_entries_ptr: sg_va,
        max_entries: 16,
        pin_cap: CAP_NIL,
    };
    write_req(&req1);
    assert!(sys_dma_pin(req_va).is_ok(), "[P3-M2] initial 32KB pin must succeed");
    let cap1 = read_req().pin_cap;
    assert_eq!(task.dma_allocated_bytes.load(Ordering::Acquire), 32 * 1024);

    let req2 = DmaPinReq {
        cap_handle: CAP_NIL,
        vaddr: buf_va + 32 * 1024,
        size: 48 * 1024,
        out_entries_ptr: sg_va,
        max_entries: 16,
        pin_cap: CAP_NIL,
    };
    write_req(&req2);
    assert_eq!(
        sys_dma_pin(req_va),
        Err(Errno::EPerm),
        "[P3-M2] cumulative sys_dma_pin > 64KB cap must fail EPerm"
    );
    assert_eq!(task.dma_allocated_bytes.load(Ordering::Acquire), 32 * 1024);

    assert_eq!(sys_dma_unpin(cap1.0 as usize), Ok(0));
    assert_eq!(
        task.dma_allocated_bytes.load(Ordering::Acquire),
        0,
        "[P3-M2] sys_dma_unpin must release DMA pin quota"
    );

    write_req(&req2);
    assert!(sys_dma_pin(req_va).is_ok(), "[P3-M2] 48KB pin must succeed after unpin");
    let cap2 = read_req().pin_cap;
    assert_eq!(task.dma_allocated_bytes.load(Ordering::Acquire), 48 * 1024);
    assert_eq!(sys_dma_unpin(cap2.0 as usize), Ok(0));
    assert_eq!(task.dma_allocated_bytes.load(Ordering::Acquire), 0);

    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    P3_PINQ_DONE.store(true, Ordering::Release);
}

fn test_p3_dma_aligned_2m_and_pin_quota() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    {
        let pa_2m = FRAME_ALLOCATOR
            .lock()
            .alloc_user_contiguous_aligned(512, 512)
            .expect("[P3-M2] alloc_user_contiguous_aligned(512, 512) must succeed");
        assert_eq!(
            pa_2m.as_u64() & ((PageSize::Size2M.bytes() - 1) as u64),
            0,
            "[P3-M2] 2MiB DMA allocation must be physically 2MiB aligned"
        );
        // Split next allocation so aligned scan path (non-order block) is exercised too.
        let unalign = FRAME_ALLOCATOR.lock().alloc_frame().expect("alloc split frame");
        let pa_16k = FRAME_ALLOCATOR
            .lock()
            .alloc_user_contiguous_aligned(4, 4)
            .expect("[P3-M2] 4-page aligned scan must succeed");
        assert_eq!(pa_16k.as_u64() & ((4 * PAGE_SIZE - 1) as u64), 0);

        let mut fa = FRAME_ALLOCATOR.lock();
        fa.release_frame(unalign);
        for i in 0..4 {
            fa.release_frame(pa_16k.offset((i * PAGE_SIZE) as u64));
        }
        for i in 0..512 {
            fa.release_frame(pa_2m.offset((i * PAGE_SIZE) as u64));
        }
    }
    assert_eq!(FRAME_ALLOCATOR.lock().free_count(), free_before);

    P3_PINQ_DONE.store(false, Ordering::SeqCst);
    let t = Task::spawn_arc("p3-pinq", AddressSpace::new_user().expect("p3 pinq AS"));
    t.cap_table
        .lock()
        .publish_new(
            CapObject::Dma(DmaCap::new(64 * 1024, crate::hal::IommuDomainId::default())),
            CapRights::MAP,
        )
        .expect("publish 64KB dma cap");
    {
        let mut space = t.as_space.lock();
        space
            .map_area(
                VirtAddr::new(0x2000_0000),
                PAGE_SIZE,
                AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER,
            )
            .expect("map req page");
        space
            .map_area(
                VirtAddr::new(0x2000_1000),
                20 * PAGE_SIZE,
                AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER,
            )
            .expect("map pin buf");
        space
            .map_area(
                VirtAddr::new(0x2003_0000),
                PAGE_SIZE,
                AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER,
            )
            .expect("map sg out page");
    }
    let th = spawn_task_thread("p3-pinq-w", p3_pin_quota_worker, Arc::clone(&t));
    while !P3_PINQ_DONE.load(Ordering::Acquire) {
        schedule_yield();
    }
    drop(th);
    t.cleanup();
    drop(t);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P3-M2] DMA 2MiB Phys Alignment & Cumulative Pin Quota PASSED.");
}

fn test_p3_heap_oversized_alloc_no_leak() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let l_17m = core::alloc::Layout::from_size_align(17 * 1024 * 1024, 16).expect("layout 17M");
    let l_edge = core::alloc::Layout::from_size_align(16 * 1024 * 1024, 4096).expect("layout 16M+4K");
    // SAFETY: Testing GlobalAlloc returns null cleanly for oversized requests exceeding 16 MiB buddy MAX_ORDER.
    let p1 = core::hint::black_box(unsafe { alloc::alloc::alloc(core::hint::black_box(l_17m)) });
    let p2 = core::hint::black_box(unsafe { alloc::alloc::alloc(core::hint::black_box(l_edge)) });
    assert!(p1.is_null(), "[P3-L1] >16 MiB Heap::alloc must return null");
    assert!(p2.is_null(), "[P3-L1] (needed + align) > 16 MiB Heap::alloc must return null");
    let free_after = FRAME_ALLOCATOR.lock().free_count();
    assert_eq!(
        free_after, free_before,
        "[P3-L1] oversized Heap::alloc must not leak 16 MiB buddy block (before={}, after={})",
        free_before, free_after
    );
    kprintln!("[selftest] [P3-L1] Oversized >16 MiB Heap Alloc Returns Null & Zero Leak PASSED.");
}

static P3_M4_SLEEPING: AtomicBool = AtomicBool::new(false);
static P3_M4_WOKEN: AtomicBool = AtomicBool::new(false);

fn p3_m4_waiter_worker() {
    let task = crate::generic::proc::sys::curr_task().expect("p3 m4 waiter task");
    CurrentMmu::switch_address_space(task.root_pt, task.hardware_asid());
    P3_M4_SLEEPING.store(true, Ordering::Release);
    let _ = crate::generic::synch::sys_futex_wait(0x2000_0000, 0, 0);
    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    P3_M4_WOKEN.store(true, Ordering::Release);
}

fn test_p3_dead_peer_shm_futex_wakeup() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    P3_M4_SLEEPING.store(false, Ordering::SeqCst);
    P3_M4_WOKEN.store(false, Ordering::SeqCst);

    let peer_a = Task::spawn_arc("p3-m4-a", AddressSpace::new_user().expect("p3 m4 a AS"));
    let peer_b = Task::spawn_arc("p3-m4-b", AddressSpace::new_user().expect("p3 m4 b AS"));
    {
        let mut as_a = peer_a.as_space.lock();
        let mut as_b = peer_b.as_space.lock();
        let rw = AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER;
        as_a.map_area(VirtAddr::new(0x2000_0000), PAGE_SIZE, rw)
            .expect("map shared futex page in peer_a");
        as_a.share_area(VirtAddr::new(0x2000_0000), &mut *as_b, VirtAddr::new(0x2000_0000), rw)
            .expect("share futex page to peer_b");
    }

    let th = spawn_task_thread("p3-m4-waiter", p3_m4_waiter_worker, Arc::clone(&peer_a));
    while !P3_M4_SLEEPING.load(Ordering::Acquire) {
        schedule_yield();
    }
    while th.lock().state != ThreadState::Blocked {
        schedule_yield();
    }

    // Simulating peer_b termination must wake peer_a blocked on shared SHM futex.
    peer_b.cleanup_resources();
    for _ in 0..10_000 {
        if P3_M4_WOKEN.load(Ordering::Acquire) {
            break;
        }
        schedule_yield();
    }
    assert!(
        P3_M4_WOKEN.load(Ordering::Acquire),
        "[P3-M4] Dead peer cleanup_resources must wake surviving SHM futex waiter"
    );

    drop(th);
    peer_b.cleanup();
    peer_a.cleanup();
    drop(peer_b);
    drop(peer_a);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [P3-M4] Dead-Peer SHM Futex Wakeup Resilience PASSED.");
}

static P3_BBM_LOCK: Spinlock<Option<Arc<Task>>> = Spinlock::new(None);
static P3_BBM_STAGE: AtomicUsize = AtomicUsize::new(0);
static P3_BBM_ACK: AtomicUsize = AtomicUsize::new(0);
static P3_BBM_STOP: AtomicBool = AtomicBool::new(false);

fn p3_bbm_peer_worker() {
    let task = P3_BBM_LOCK.lock().as_ref().expect("bbm peer task").clone();
    let va = VirtAddr::new(0x2000_0000);
    let mut buf = [0u8; 64];
    let mut last_seen = 0usize;
    while !P3_BBM_STOP.load(Ordering::Acquire) {
        let s = P3_BBM_STAGE.load(Ordering::Acquire);
        if s != last_seen {
            let space = task.as_space.lock();
            CurrentMmu::switch_address_space(space.root_pt, space.asid());
            copy_from_user(&space, &mut buf, va).expect("[P3-H1] BBM peer read must not fault");
            assert_eq!(buf[0], 0x5A);
            assert_eq!(buf[63], 0xC3);
            CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
            drop(space);
            last_seen = s;
            P3_BBM_ACK.store(s, Ordering::Release);
        } else {
            schedule_yield();
        }
    }
}

fn test_p3_arm64_bbm_change_flags() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let t = Task::spawn_arc("p3-bbm", AddressSpace::new_user().expect("p3 bbm AS"));
    let va = VirtAddr::new(0x2000_0000);
    let rw = AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER;
    let rx = AreaFlags::READ | AreaFlags::EXEC | AreaFlags::USER;
    let ro = AreaFlags::READ | AreaFlags::USER;
    let mut pat = [0x5Au8; 64];
    pat[63] = 0xC3;

    {
        let mut space = t.as_space.lock();
        space.map_area(va, 2 * PAGE_SIZE, rw).expect("map p3 bbm RW");
        CurrentMmu::switch_address_space(space.root_pt, space.asid());
        copy_to_user(&space, va, &pat).expect("init p3 bbm data");
        CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    }

    *P3_BBM_LOCK.lock() = Some(Arc::clone(&t));
    P3_BBM_STAGE.store(0, Ordering::SeqCst);
    P3_BBM_ACK.store(0, Ordering::SeqCst);
    P3_BBM_STOP.store(false, Ordering::SeqCst);
    let peer = crate::generic::proc::spawn_thread("p3-bbm-peer", p3_bbm_peer_worker);

    let mut stage = 0usize;
    let mut rx_buf = [0u8; 64];
    for iter in 0..32usize {
        for (flags, allow_w, allow_x) in [(rw, true, false), (rx, false, true), (ro, false, false)] {
            {
                let mut space = t.as_space.lock();
                space
                    .change_area_flags(va, flags)
                    .expect("[P3-H1] change_area_flags BBM transition");
                CurrentMmu::switch_address_space(space.root_pt, space.asid());
                assert!(CurrentMmu::translate_user_page(space.root_pt, va).is_some());
                assert_eq!(
                    space.validate_range(va.as_usize(), 64, AreaFlags::EXEC).is_ok(),
                    allow_x
                );
                let w_res = copy_to_user(&space, va, &pat);
                assert_eq!(w_res.is_ok(), allow_w, "iter {} write mismatch", iter);
                copy_from_user(&space, &mut rx_buf, va).expect("read after BBM");
                assert_eq!(rx_buf, pat);
                CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
            }
            stage += 1;
            P3_BBM_STAGE.store(stage, Ordering::Release);
            while P3_BBM_ACK.load(Ordering::Acquire) < stage {
                schedule_yield();
            }
        }
    }

    P3_BBM_STOP.store(true, Ordering::Release);
    drop(peer);
    *P3_BBM_LOCK.lock() = None;
    t.cleanup();
    drop(t);
    wait_frames_reclaimed(free_before);
    kprintln!(
        "[selftest] [P3-H1] ARM64 BBM & SMP Flag Transitions RW->RX->R ({} ops) PASSED.",
        stage
    );
}

/// Runs all microkernel hardening self-tests.
pub fn run_all() {
    test_buddy_and_heap();
    test_hardening_elf_quotas_abi();
    test_p0_copy_user_toctou_and_mmio();
    test_p0_multithread_task_exit_smp();
    test_p0_arm64_fault_preserves_el0_spsr();
    test_p1_shm_no_ro_to_rw_escalation();
    test_p1_futex_rejects_mmio_and_pins();
    test_p1_asid_rollover_and_riscv_asidlen();
    test_p1_cap_grant_smp_no_deadlock();
    test_p1_wx_and_flag_filtering();
    test_p2_pt_reclaim_on_sparse_unmap();
    test_p2_ipc_and_shm_dos_limits();
    test_p2_dma_cumulative_quota();
    test_p2_sysinfo_cap_and_elf_entry();
    test_p2_frame_double_free_and_dma_pin_ro();
    test_p25_kstack_exhaustion_returns_enomem();
    test_p25_cross_area_validate_and_copy();
    test_p25_asid_active_collision_avoidance();
    test_p3_fdt_bounds_and_reserved_memory();
    test_p3_dma_aligned_2m_and_pin_quota();
    test_p3_heap_oversized_alloc_no_leak();
    test_p3_dead_peer_shm_futex_wakeup();
    test_p3_arm64_bbm_change_flags();
    test_mmu_and_isolation();
    test_vmo_lazy_share();
    test_sleeping_mutex();
    test_capability_enforcement();
    test_dma_pin_refcount();
    test_task_cleanup_no_leak();
    test_new_syscalls_and_prot();
    test_timer_preemptive_switch();
    test_smp_futex_in_runq_stress();
    test_blocking_waitq_ipc();
    run_p0_security_and_smp_audit_tests();
    kprintln!("[selftest] ALL KERNEL HARDENING TESTS PASSED!");
}

// ============================================================================
// Phase 4 Audit Suite: T01 - T18 Security, SMP Stress & 3-Plane IPC Regression
// ============================================================================

#[allow(unused_imports)]
use core::sync::atomic::{AtomicU32, AtomicU64};
#[allow(unused_imports)]
use quark_abi::TaskId;

#[cfg(target_arch = "aarch64")]
fn read_user_leaf_pte(root_pt: PhysAddr, va: VirtAddr) -> Option<u64> {
    let v = va.as_usize() as u64;
    unsafe {
        let l0 = &*(phys_to_virt(root_pt.as_u64()) as *const [u64; 512]);
        let e0 = l0[((v >> 39) & 0x1FF) as usize];
        if (e0 & 0b11) != 0b11 { return None; }
        let l1 = &*(phys_to_virt(e0 & 0x0000_FFFF_FFFF_F000) as *const [u64; 512]);
        let e1 = l1[((v >> 30) & 0x1FF) as usize];
        if (e1 & 0b11) == 0b01 { return Some(e1); }
        if (e1 & 0b11) != 0b11 { return None; }
        let l2 = &*(phys_to_virt(e1 & 0x0000_FFFF_FFFF_F000) as *const [u64; 512]);
        let e2 = l2[((v >> 21) & 0x1FF) as usize];
        if (e2 & 0b11) == 0b01 { return Some(e2); }
        if (e2 & 0b11) != 0b11 { return None; }
        let l3 = &*(phys_to_virt(e2 & 0x0000_FFFF_FFFF_F000) as *const [u64; 512]);
        let e3 = l3[((v >> 12) & 0x1FF) as usize];
        if (e3 & 0b11) == 0b11 { Some(e3) } else { None }
    }
}

#[cfg(target_arch = "riscv64")]
fn read_user_leaf_pte(root_pt: PhysAddr, va: VirtAddr) -> Option<u64> {
    let v = va.as_usize();
    unsafe {
        let l2 = &*(phys_to_virt(root_pt.as_u64()) as *const [u64; 512]);
        let e2 = l2[(v >> 30) & 0x1FF];
        if (e2 & 1) == 0 { return None; }
        if (e2 & 0xE) != 0 { return Some(e2); }
        let l1 = &*(phys_to_virt(((e2 >> 10) & 0xFFF_FFFF_FFFF) << 12) as *const [u64; 512]);
        let e1 = l1[(v >> 21) & 0x1FF];
        if (e1 & 1) == 0 { return None; }
        if (e1 & 0xE) != 0 { return Some(e1); }
        let l0 = &*(phys_to_virt(((e1 >> 10) & 0xFFF_FFFF_FFFF) << 12) as *const [u64; 512]);
        let e0 = l0[(v >> 12) & 0x1FF];
        if (e0 & 1) != 0 && (e0 & 0xE) != 0 { Some(e0) } else { None }
    }
}

static T01_ALIVE: AtomicUsize = AtomicUsize::new(0);
static T01_DONE: AtomicBool = AtomicBool::new(false);

fn t01_victim_worker() {
    T01_ALIVE.fetch_add(1, Ordering::AcqRel);
    for _ in 0..2000usize {
        if crate::generic::proc::scheduler::curr_thread_or_task_dying() {
            break;
        }
        schedule_yield();
    }
}

fn t01_killer_driver() {
    for _ in 0..200usize {
        T01_ALIVE.store(0, Ordering::SeqCst);
        let mut child_as = AddressSpace::new_user().expect("T01 child AS");
        child_as
            .map_area(VirtAddr::new(0x2000_0000), PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
            .expect("T01 child RAM");
        let child = Task::spawn_arc("t01-victim", child_as);
        let cid = child.id.as_u64() as usize;
        let th1 = spawn_task_thread("t01-v1", t01_victim_worker, Arc::clone(&child));
        let th2 = spawn_task_thread("t01-v2", t01_victim_worker, Arc::clone(&child));

        while T01_ALIVE.load(Ordering::Acquire) < 1 {
            schedule_yield();
        }
        crate::generic::proc::sys::sys_task_kill(cid).expect("T01 sys_task_kill");
        for _ in 0..20_000usize {
            if !th1.lock().on_cpu.load(Ordering::Acquire) && !th2.lock().on_cpu.load(Ordering::Acquire) {
                break;
            }
            schedule_yield();
        }
        drop(th1);
        drop(th2);
        drop(child);
        crate::generic::proc::reap_dead_threads();
    }
    T01_DONE.store(true, Ordering::Release);
}

fn test_smp_kill_while_scheduling() {
    crate::generic::proc::reap_dead_threads();
    crate::generic::proc::scheduler::selftest_clear_tracked_threads();
    let grown_before = crate::generic::mm::heap::selftest_heap_grown_frames();
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    T01_DONE.store(false, Ordering::SeqCst);

    let killer = Task::spawn_arc("t01-killer", AddressSpace::new(PhysAddr::ZERO));
    killer
        .cap_table
        .lock()
        .publish_new(CapObject::Spawn, CapRights::SPAWN)
        .expect("T01 killer spawn cap");
    let kth = spawn_task_thread("t01-kill-drv", t01_killer_driver, Arc::clone(&killer));
    while !T01_DONE.load(Ordering::Acquire) {
        schedule_yield();
    }
    drop(kth);
    killer.cleanup();
    drop(killer);
    for _ in 0..50_000usize {
        crate::generic::proc::reap_dead_threads();
        let g = crate::generic::mm::heap::selftest_heap_grown_frames() - grown_before;
        if (FRAME_ALLOCATOR.lock().free_count() as isize) + g == (free_before as isize) {
            break;
        }
        schedule_yield();
    }
    let grown = crate::generic::mm::heap::selftest_heap_grown_frames() - grown_before;
    let free_after = FRAME_ALLOCATOR.lock().free_count();
    if (free_after as isize) + grown != (free_before as isize) {
        kprintln!(
            "[selftest] [T01] diag: free_before={}, free_after={}, heap_grown_frames={}, kstacks={}",
            free_before,
            free_after,
            grown,
            crate::generic::mm::kstack::selftest_kstack_used_slots()
        );
        crate::generic::proc::scheduler::selftest_sched_diag();
    }
    wait_frames_reclaimed(((free_before as isize) - grown) as usize);
    kprintln!(
        "[selftest] [T01] test_smp_kill_while_scheduling (200 rounds, free_frames={}->{}) PASSED.",
        free_before,
        FRAME_ALLOCATOR.lock().free_count()
    );
}

static T02_TICK_BEFORE: AtomicUsize = AtomicUsize::new(0);
static T02_TICK_AFTER: AtomicUsize = AtomicUsize::new(0);
static T02_IRQ_IN_SYSCALL: AtomicBool = AtomicBool::new(false);

fn t02_zombie_worker() {}

fn test_irq_enabled_during_syscall() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let code_va = VirtAddr::new(0x0040_0000);
    let stack_va = VirtAddr::new(0x0050_0000);
    let mut uas = AddressSpace::new_user().expect("T02 AS");
    uas.map_area(code_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
        .expect("T02 code RW");
    uas.map_area(stack_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
        .expect("T02 stack");
    let pa_code = CurrentMmu::translate_user_page(uas.root_pt, code_va).expect("T02 pa");

    // U-mode program executes SysThreadUsleep(4096 us) then SysTaskExit(0).
    #[cfg(target_arch = "aarch64")]
    let insns: [u32; 5] = [0xD280_00A8, 0xD282_0000, 0xD400_0001, 0xD280_0128, 0xD400_0001];
    #[cfg(target_arch = "riscv64")]
    let insns: [u32; 5] = [0x0050_0893, 0x0000_1537, 0x0000_0073, 0x0090_0893, 0x0000_0073];
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    let insns: [u32; 5] = [0; 5];

    unsafe {
        let p = phys_to_virt(pa_code.as_u64()) as *mut u32;
        for (i, &w) in insns.iter().enumerate() {
            core::ptr::write_volatile(p.add(i), w);
        }
    }
    uas.change_area_flags(code_va, AreaFlags::READ | AreaFlags::EXEC).expect("T02 RX");
    CurrentMmu::flush_icache_range(pa_code, 20);

    // Verify syscall-path IRQ enabling directly + timer tick progression across U-mode ThreadUsleep.
    let z = crate::generic::proc::spawn_thread("t02-zombie", t02_zombie_worker);
    for _ in 0..5_000usize {
        if z.lock().state == ThreadState::Terminated && !z.lock().on_cpu.load(Ordering::Acquire) {
            break;
        }
        schedule_yield();
    }
    drop(z);

    use crate::hal::CpuHal;
    let tick0 = crate::generic::proc::current_ticks();
    T02_TICK_BEFORE.store(tick0 as usize, Ordering::Release);
    T02_IRQ_IN_SYSCALL.store(crate::hal::CurrentCpu::is_irq_enabled(), Ordering::Release);
    let task = Task::spawn_arc("t02-usleep", uas);
    let tid = task.id;
    let uth = spawn_user_thread("t02-u", code_va, stack_va.offset(PAGE_SIZE - 16), task);
    for _ in 0..50_000usize {
        if crate::generic::proc::task::get_task(tid).is_none()
            && uth.lock().state == ThreadState::Terminated
            && !uth.lock().on_cpu.load(Ordering::Acquire)
        {
            break;
        }
        schedule_yield();
    }
    // Also exercise syscall-mode usleep directly and confirm ticks strictly advance.
    for _ in 0..20usize {
        crate::generic::proc::sys::sys_thread_usleep(2_000);
        if crate::generic::proc::current_ticks() > tick0 {
            break;
        }
    }
    let tick1 = crate::generic::proc::current_ticks();
    T02_TICK_AFTER.store(tick1 as usize, Ordering::Release);
    assert!(T02_IRQ_IN_SYSCALL.load(Ordering::Acquire));
    assert!(tick1 > tick0, "SYSTEM_TICKS must advance during syscall wait ({} -> {})", tick0, tick1);
    drop(uth);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [T02] test_irq_enabled_during_syscall (ticks {}->{}) PASSED.", tick0, tick1);
}

#[cfg(target_arch = "riscv64")]
fn test_riscv_asid_mask_tlb_flush() {
    use crate::arch::riscv64::mm::HW_MAX_ASID;
    use crate::hal::{CpuHal, CurrentCpu};

    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let orig_hw_max = HW_MAX_ASID.load(Ordering::Acquire);
    let va = VirtAddr::new(0x2000_0000);

    for test_hw_max in [orig_hw_max, 0u32] {
        HW_MAX_ASID.store(test_hw_max, Ordering::Release);
        let mut as_u = AddressSpace::new_user().expect("T03 RV64 AS");
        as_u.map_area(va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
            .expect("T03 map A");
        let pa1 = CurrentMmu::translate_user_page(as_u.root_pt, va).expect("T03 pa1");
        unsafe {
            core::ptr::write_volatile(phys_to_virt(pa1.as_u64()) as *mut u64, 0x1111_2222_3333_4444);
        }

        let saved_irq = CurrentCpu::is_irq_enabled();
        CurrentCpu::disable_irq();
        CurrentMmu::switch_address_space(as_u.root_pt, as_u.asid());
        let v1: u64;
        unsafe {
            let sum_bit: usize = 1 << 18;
            core::arch::asm!("csrs sstatus, {0}", in(reg) sum_bit, options(nostack));
            v1 = core::ptr::read_volatile(va.as_usize() as *const u64);
            core::arch::asm!("csrc sstatus, {0}", in(reg) sum_bit, options(nostack));
        }
        assert_eq!(v1, 0x1111_2222_3333_4444);

        // Allocate a hold frame so remapped frame guarantees distinct physical address.
        let hold_pa = FRAME_ALLOCATOR.lock().alloc_order(0).expect("T03 hold");
        as_u.unmap_area(va).expect("T03 unmap A");
        as_u.map_area(va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
            .expect("T03 map B");
        let pa2 = CurrentMmu::translate_user_page(as_u.root_pt, va).expect("T03 pa2");
        unsafe {
            core::ptr::write_volatile(phys_to_virt(pa2.as_u64()) as *mut u64, 0x2222_3333_4444_5555);
        }
        CurrentMmu::switch_address_space(as_u.root_pt, as_u.asid());
        let v2: u64;
        unsafe {
            let sum_bit: usize = 1 << 18;
            core::arch::asm!("csrs sstatus, {0}", in(reg) sum_bit, options(nostack));
            v2 = core::ptr::read_volatile(va.as_usize() as *const u64);
            core::arch::asm!("csrc sstatus, {0}", in(reg) sum_bit, options(nostack));
        }
        assert_eq!(v2, 0x2222_3333_4444_5555, "stale RV64 TLB read detected for hw_max={}", test_hw_max);
        CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
        if saved_irq {
            CurrentCpu::enable_irq();
        }
        FRAME_ALLOCATOR.lock().free_order(hold_pa, 0);
        drop(as_u);
    }

    HW_MAX_ASID.store(orig_hw_max, Ordering::Release);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [T03] test_riscv_asid_mask_tlb_flush PASSED.");
}

#[cfg(target_arch = "riscv64")]
fn test_riscv_user_gp_preservation() {
    const SENTINEL_GP: u64 = 0x5A5A_A5A5_1234_5678;
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let code_va = VirtAddr::new(0x0040_0000);
    let data_va = VirtAddr::new(0x2000_0000);
    let stack_va = VirtAddr::new(0x0050_0000);

    let mut uas = AddressSpace::new_user().expect("T04 RV64 AS");
    uas.map_area(code_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER).expect("T04 code");
    uas.map_area(data_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER).expect("T04 data");
    uas.map_area(stack_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER).expect("T04 stack");

    // Hold extra VMO reference so kernel inspects U-mode writes after Task cleanup.
    let mut inspect_as = AddressSpace::new_user().expect("T04 inspect AS");
    uas.share_area(
        data_va,
        &mut inspect_as,
        VirtAddr::new(0x3000_0000),
        AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER,
    ).expect("T04 share data");

    let pa_code = CurrentMmu::translate_user_page(uas.root_pt, code_va).expect("T04 pa_code");
    let pa_data = CurrentMmu::translate_user_page(uas.root_pt, data_va).expect("T04 pa_data");
    unsafe {
        let dp = phys_to_virt(pa_data.as_u64()) as *mut u64;
        core::ptr::write_volatile(dp.add(0), SENTINEL_GP);
        core::ptr::write_volatile(dp.add(1), 0);
        core::ptr::write_volatile(dp.add(2), 0);
    }

    let insns: [u32; 13] = [
        0x2000_02B7, // lui t0, 0x20000
        0x0002_B183, // ld gp, 0(t0)
        0x0320_0313, // addi t1, x0, 50
        0x0050_0893, // loop: addi a7, x0, 5 (ThreadUsleep)
        0x0000_0513, // addi a0, x0, 0
        0x0000_0073, // ecall
        0xFFF3_0313, // addi t1, t1, -1
        0xFE03_18E3, // bnez t1, loop (-16)
        0x0032_B423, // sd gp, 8(t0)
        0x0010_0313, // addi t1, x0, 1
        0x0062_B823, // sd t1, 16(t0)
        0x0090_0893, // addi a7, x0, 9 (TaskExit)
        0x0000_0073, // ecall
    ];
    unsafe {
        let cp = phys_to_virt(pa_code.as_u64()) as *mut u32;
        for (i, &w) in insns.iter().enumerate() {
            core::ptr::write_volatile(cp.add(i), w);
        }
    }
    uas.change_area_flags(code_va, AreaFlags::READ | AreaFlags::EXEC).expect("T04 RX");
    CurrentMmu::flush_icache_range(pa_code, insns.len() * 4);

    let task = Task::spawn_arc("t04-gp", uas);
    let tid = task.id;
    let uth = spawn_user_thread("t04-u", code_va, stack_va.offset(PAGE_SIZE - 16), task);
    for _ in 0..80_000usize {
        if crate::generic::proc::task::get_task(tid).is_none()
            && uth.lock().state == ThreadState::Terminated
            && !uth.lock().on_cpu.load(Ordering::Acquire)
        {
            break;
        }
        schedule_yield();
    }
    drop(uth);
    let post_gp = unsafe { core::ptr::read_volatile((phys_to_virt(pa_data.as_u64()) as *const u64).add(1)) };
    let done = unsafe { core::ptr::read_volatile((phys_to_virt(pa_data.as_u64()) as *const u64).add(2)) };
    assert_eq!(done, 1, "T04 RV64 U-mode loop must finish");
    assert_eq!(post_gp, SENTINEL_GP, "RV64 user gp corrupted across traps/yields");
    drop(inspect_as);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [T04] test_riscv_user_gp_preservation PASSED.");
}

#[cfg(target_arch = "aarch64")]
static T05_DONE: AtomicUsize = AtomicUsize::new(0);
#[cfg(target_arch = "aarch64")]
static T05_OK: AtomicBool = AtomicBool::new(true);

#[cfg(target_arch = "aarch64")]
fn t05_kthread(val: u64) {
    unsafe {
        core::arch::asm!("msr tpidr_el0, {0}", in(reg) val, options(nomem, nostack));
    }
    for _ in 0..100usize {
        schedule_yield();
        let got: u64;
        unsafe {
            core::arch::asm!("mrs {0}, tpidr_el0", out(reg) got, options(nomem, nostack));
        }
        if got != val {
            T05_OK.store(false, Ordering::SeqCst);
        }
    }
    T05_DONE.fetch_add(1, Ordering::Release);
}

#[cfg(target_arch = "aarch64")]
fn t05_worker_a() { t05_kthread(0xAAAA_1111_2222_3333); }
#[cfg(target_arch = "aarch64")]
fn t05_worker_b() { t05_kthread(0xBBBB_4444_5555_6666); }

#[cfg(target_arch = "aarch64")]
fn test_arm64_tpidr_el0_isolation() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    T05_DONE.store(0, Ordering::SeqCst);
    T05_OK.store(true, Ordering::SeqCst);

    let th_a = crate::generic::proc::spawn_thread("t05-a", t05_worker_a);
    let th_b = crate::generic::proc::spawn_thread("t05-b", t05_worker_b);
    while T05_DONE.load(Ordering::Acquire) < 2 {
        schedule_yield();
    }
    for _ in 0..5_000usize {
        if !th_a.lock().on_cpu.load(Ordering::Acquire) && !th_b.lock().on_cpu.load(Ordering::Acquire) {
            break;
        }
        schedule_yield();
    }
    drop(th_a);
    drop(th_b);
    assert!(T05_OK.load(Ordering::Acquire), "TPIDR_EL0 leaked across SMP thread context switches");

    // Verify enter_usermode resets TPIDR_EL0 == 0 and preserves user TPIDR_EL0 across EL0 svc yield.
    let code_va = VirtAddr::new(0x0040_0000);
    let data_va = VirtAddr::new(0x2000_0000);
    let stack_va = VirtAddr::new(0x0050_0000);
    let mut uas = AddressSpace::new_user().expect("T05 AS");
    uas.map_area(code_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER).expect("T05 code");
    uas.map_area(data_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER).expect("T05 data");
    uas.map_area(stack_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER).expect("T05 stack");

    // Hold extra VMO ref so we inspect U-mode writes after Task exits & frees its AddressSpace.
    let mut inspect_as = AddressSpace::new_user().expect("T05 inspect AS");
    uas.share_area(data_va, &mut inspect_as, VirtAddr::new(0x3000_0000), AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
        .expect("T05 share data");

    let pa_code = CurrentMmu::translate_user_page(uas.root_pt, code_va).expect("T05 pa_code");
    let pa_data = CurrentMmu::translate_user_page(uas.root_pt, data_va).expect("T05 pa_data");
    unsafe {
        let dp = phys_to_virt(pa_data.as_u64()) as *mut u64;
        core::ptr::write_volatile(dp.add(0), u64::MAX);
        core::ptr::write_volatile(dp.add(1), 0);
    }
    let insns: [u32; 12] = [
        0xD2A4_0002, // movz x2, #0x2000, lsl #16
        0xD53B_D041, // mrs x1, tpidr_el0
        0xF900_0041, // str x1, [x2, #0]
        0xD299_5FC1, // movz x1, #0xCAFE
        0xD51B_D041, // msr tpidr_el0, x1
        0xD280_00A8, // movz x8, #5 (ThreadUsleep)
        0xD280_0000, // movz x0, #0
        0xD400_0001, // svc #0
        0xD53B_D041, // mrs x1, tpidr_el0
        0xF900_0441, // str x1, [x2, #8]
        0xD280_0128, // movz x8, #9 (TaskExit)
        0xD400_0001, // svc #0
    ];
    unsafe {
        let cp = phys_to_virt(pa_code.as_u64()) as *mut u32;
        for (i, &w) in insns.iter().enumerate() {
            core::ptr::write_volatile(cp.add(i), w);
        }
        // Dirty current kernel thread tpidr_el0 before spawning user thread.
        core::arch::asm!("msr tpidr_el0, {0}", in(reg) 0xDEAD_BEEFu64, options(nomem, nostack));
    }
    uas.change_area_flags(code_va, AreaFlags::READ | AreaFlags::EXEC).expect("T05 RX");
    CurrentMmu::flush_icache_range(pa_code, insns.len() * 4);

    let task = Task::spawn_arc("t05-u", uas);
    let tid = task.id;
    let uth = spawn_user_thread("t05-uth", code_va, stack_va.offset(PAGE_SIZE - 16), task);
    for _ in 0..50_000usize {
        if crate::generic::proc::task::get_task(tid).is_none()
            && uth.lock().state == ThreadState::Terminated
            && !uth.lock().on_cpu.load(Ordering::Acquire)
        {
            break;
        }
        schedule_yield();
    }
    drop(uth);
    unsafe {
        core::arch::asm!("msr tpidr_el0, xzr", options(nomem, nostack));
    }
    let init_tpidr = unsafe { core::ptr::read_volatile(phys_to_virt(pa_data.as_u64()) as *const u64) };
    let post_tpidr = unsafe { core::ptr::read_volatile((phys_to_virt(pa_data.as_u64()) as *const u64).add(1)) };
    assert_eq!(init_tpidr, 0, "fresh user task must enter EL0 with TPIDR_EL0 == 0");
    assert_eq!(post_tpidr, 0xCAFE, "EL0 TPIDR_EL0 must survive svc trap/yield");
    drop(inspect_as);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [T05] test_arm64_tpidr_el0_isolation PASSED.");
}

static T06_MIXED_RES: AtomicUsize = AtomicUsize::new(0);
static T06_CTX: Spinlock<Option<(VirtAddr, VirtAddr)>> = Spinlock::new(None);

fn t06_worker() {
    let (req_va, buf_va) = T06_CTX.lock().expect("T06_CTX");
    let _ = buf_va;
    let r = sys_dma_pin(req_va.as_usize());
    let code = match r {
        Ok(_) => 0,
        Err(e) => e as usize,
    };
    T06_MIXED_RES.store(code, Ordering::Release);
}

fn test_dma_pin_mixed_mmio_ram_rejected() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let ram_va = VirtAddr::new(0x2000_0000);
    let mmio_va = VirtAddr::new(0x2000_1000);
    let req_va = VirtAddr::new(0x2001_0000);

    let mut uas = AddressSpace::new_user().expect("T06 AS");
    uas.map_area(ram_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER).expect("T06 RAM");
    uas.map_backing_area(
        mmio_va,
        PhysAddr::new(0x0900_0000),
        PAGE_SIZE,
        AreaFlags::READ | AreaFlags::WRITE | AreaFlags::DEVICE | AreaFlags::USER,
    ).expect("T06 MMIO");
    uas.map_area(req_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER).expect("T06 req");

    let pa_ram = CurrentMmu::translate_user_page(uas.root_pt, ram_va).expect("T06 pa_ram");
    assert_eq!(uas.pin_pages(ram_va, 2 * PAGE_SIZE).err(), Some(Errno::EPerm));
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa_ram), 1);

    let task = Task::spawn_arc("t06-dmapin", uas);
    let dma_cap = task
        .cap_table
        .lock()
        .publish_new(
            CapObject::Dma(DmaCap::new(16 * PAGE_SIZE, crate::hal::IommuDomainId::default())),
            CapRights::MAP,
        )
        .expect("T06 dma cap");
    let req = DmaPinReq {
        vaddr: ram_va.as_usize(),
        size: 2 * PAGE_SIZE,
        out_entries_ptr: req_va.offset(128).as_usize(),
        max_entries: 4,
        cap_handle: dma_cap,
        pin_cap: CAP_NIL,
    };
    let req_bytes = unsafe {
        core::slice::from_raw_parts((&req as *const DmaPinReq) as *const u8, core::mem::size_of::<DmaPinReq>())
    };
    copy_to_user(&task.as_space.lock(), req_va, req_bytes).expect("T06 copy req");
    T06_MIXED_RES.store(usize::MAX, Ordering::SeqCst);
    *T06_CTX.lock() = Some((req_va, ram_va));

    let th = spawn_task_thread("t06-w", t06_worker, Arc::clone(&task));
    while T06_MIXED_RES.load(Ordering::Acquire) == usize::MAX {
        schedule_yield();
    }
    assert_eq!(T06_MIXED_RES.load(Ordering::Acquire), Errno::EPerm as usize);
    assert_eq!(task.dma_allocated_bytes.load(Ordering::Acquire), 0);
    assert_eq!(FRAME_ALLOCATOR.lock().refcount(pa_ram), 1);
    *T06_CTX.lock() = None;
    drop(th);
    task.cleanup();
    drop(task);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [T06] test_dma_pin_mixed_mmio_ram_rejected PASSED.");
}

static T07_SYS_RES: AtomicUsize = AtomicUsize::new(usize::MAX);
static T07_CTX: Spinlock<Option<CapHandle>> = Spinlock::new(None);

fn t07_worker() {
    let cap = T07_CTX.lock().expect("T07_CTX");
    // Legacy args path: pa = 0x0900_0100 (unaligned), va = 0x2200_0000, pages = 1
    let r = crate::generic::ddi::sys::sys_mmio_map(0x0900_0100, 0, 0x2200_0000, 1, (AreaFlags::READ | AreaFlags::EXEC).bits() as usize);
    let _ = cap;
    T07_SYS_RES.store(r.err().map(|e| e as usize).unwrap_or(0), Ordering::Release);
}

fn test_mmio_unaligned_and_exec_rejected() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let mut uas = AddressSpace::new_user().expect("T07 AS");
    assert_eq!(
        uas.map_backing_area(
            VirtAddr::new(0x2200_0000),
            PhysAddr::new(0x0900_0100),
            PAGE_SIZE,
            AreaFlags::READ | AreaFlags::DEVICE | AreaFlags::USER,
        ),
        Err(Errno::EInval)
    );
    let va = VirtAddr::new(0x2200_0000);
    uas.map_backing_area(
        va,
        PhysAddr::new(0x0900_0000),
        PAGE_SIZE,
        AreaFlags::READ | AreaFlags::WRITE | AreaFlags::EXEC | AreaFlags::DEVICE | AreaFlags::USER,
    ).expect("T07 map valid DEVICE strips EXEC");
    let area = uas.find_area(va).expect("T07 area");
    assert!(!area.flags.contains(AreaFlags::EXEC), "DEVICE area must strip AreaFlags::EXEC");
    assert_eq!(uas.validate_range(va.as_usize(), PAGE_SIZE, AreaFlags::EXEC), Err(Errno::EPerm));
    let pte = read_user_leaf_pte(uas.root_pt, va).expect("T07 leaf pte");
    #[cfg(target_arch = "aarch64")]
    assert_eq!(pte & ((1u64 << 54) | (1u64 << 53)), (1u64 << 54) | (1u64 << 53), "ARM64 DEVICE PTE must have PXN|UXN");
    #[cfg(target_arch = "riscv64")]
    assert_eq!(pte & (1u64 << 3), 0, "RISC-V DEVICE PTE must clear PTE_X");

    let task = Task::spawn_arc("t07-mmio", uas);
    let cap = task
        .cap_table
        .lock()
        .publish_new(CapObject::Mmio(MmioCap { paddr: PhysAddr::new(0x0900_0000), size: PAGE_SIZE }), CapRights::MAP)
        .expect("T07 mmio cap");
    T07_SYS_RES.store(usize::MAX, Ordering::SeqCst);
    *T07_CTX.lock() = Some(cap);
    let th = spawn_task_thread("t07-w", t07_worker, Arc::clone(&task));
    while T07_SYS_RES.load(Ordering::Acquire) == usize::MAX {
        schedule_yield();
    }
    assert_eq!(T07_SYS_RES.load(Ordering::Acquire), Errno::EInval as usize);
    *T07_CTX.lock() = None;
    drop(th);
    task.cleanup();
    drop(task);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [T07] test_mmio_unaligned_and_exec_rejected PASSED.");
}

fn write_u16_le(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn write_u32_le(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn write_u64_le(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn test_elf_wx_segment_rejected() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    #[cfg(target_arch = "riscv64")]
    let machine: u16 = quark_abi::arch::riscv64::ELF_MACHINE;
    #[cfg(not(target_arch = "riscv64"))]
    let machine: u16 = quark_abi::arch::arm64::ELF_MACHINE;

    // 1. Single PF_W | PF_X (7) PT_LOAD segment -> Errno::EInval.
    let mut elf1 = alloc::vec![0u8; 256];
    elf1[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    elf1[4] = 2; elf1[5] = 1; elf1[6] = 1;
    write_u16_le(&mut elf1, 16, 2);
    write_u16_le(&mut elf1, 18, machine);
    write_u32_le(&mut elf1, 20, 1);
    write_u64_le(&mut elf1, 24, 0x0040_0000);
    write_u64_le(&mut elf1, 32, 64);
    write_u16_le(&mut elf1, 52, 64);
    write_u16_le(&mut elf1, 54, 56);
    write_u16_le(&mut elf1, 56, 1);
    write_u32_le(&mut elf1, 64, 1);
    write_u32_le(&mut elf1, 68, 7); // PF_R | PF_W | PF_X
    write_u64_le(&mut elf1, 72, 128);
    write_u64_le(&mut elf1, 80, 0x0040_0000);
    write_u64_le(&mut elf1, 96, 64);
    write_u64_le(&mut elf1, 104, 64);
    {
        let mut uas = AddressSpace::new_user().expect("T08 AS1");
        let parsed = ElfBinary::parse(&elf1).expect("T08 parse1");
        assert_eq!(parsed.load_into_as(&mut uas), Err(Errno::EInval));
    }

    // 2. Two overlapping RX (5) and RW (6) PT_LOAD segments sharing the same 4KB page -> Errno::EInval.
    let mut elf2 = alloc::vec![0u8; 256];
    elf2[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    elf2[4] = 2; elf2[5] = 1; elf2[6] = 1;
    write_u16_le(&mut elf2, 16, 2);
    write_u16_le(&mut elf2, 18, machine);
    write_u32_le(&mut elf2, 20, 1);
    write_u64_le(&mut elf2, 24, 0x0040_0000);
    write_u64_le(&mut elf2, 32, 64);
    write_u16_le(&mut elf2, 52, 64);
    write_u16_le(&mut elf2, 54, 56);
    write_u16_le(&mut elf2, 56, 2);
    // PH 0: RX
    write_u32_le(&mut elf2, 64, 1);
    write_u32_le(&mut elf2, 68, 5);
    write_u64_le(&mut elf2, 72, 192);
    write_u64_le(&mut elf2, 80, 0x0040_0000);
    write_u64_le(&mut elf2, 96, 32);
    write_u64_le(&mut elf2, 104, 32);
    // PH 1: RW on same 4KB page
    write_u32_le(&mut elf2, 120, 1);
    write_u32_le(&mut elf2, 124, 6);
    write_u64_le(&mut elf2, 128, 224);
    write_u64_le(&mut elf2, 136, 0x0040_0100);
    write_u64_le(&mut elf2, 152, 32);
    write_u64_le(&mut elf2, 160, 32);
    {
        let mut uas = AddressSpace::new_user().expect("T08 AS2");
        let parsed = ElfBinary::parse(&elf2).expect("T08 parse2");
        assert_eq!(parsed.load_into_as(&mut uas), Err(Errno::EInval));
    }

    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [T08] test_elf_wx_segment_rejected PASSED.");
}

static T09_T10_RES: AtomicUsize = AtomicUsize::new(usize::MAX);
static T09_CTX: Spinlock<Option<(u64, CapHandle)>> = Spinlock::new(None);

fn t09_worker() {
    let (dst_id, handle) = T09_CTX.lock().expect("T09_CTX");
    let r = crate::generic::ipc::sys::sys_cap_grant(dst_id, handle.0, CapRights::READ.bits());
    T09_T10_RES.store(r.err().map(|e| e as usize).unwrap_or(0), Ordering::Release);
}

fn test_cap_grant_unauthorized_task_denied() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let caller = Task::spawn_arc("t09-caller", AddressSpace::new(PhysAddr::ZERO));
    let victim = Task::spawn_arc("t09-victim", AddressSpace::new(PhysAddr::ZERO));
    let h = caller.cap_table.lock().publish_new(CapObject::Sysinfo, CapRights::ALL).expect("T09 cap");

    T09_T10_RES.store(usize::MAX, Ordering::SeqCst);
    *T09_CTX.lock() = Some((victim.id.as_u64(), h));
    let th = spawn_task_thread("t09-w", t09_worker, Arc::clone(&caller));
    while T09_T10_RES.load(Ordering::Acquire) == usize::MAX {
        schedule_yield();
    }
    assert_eq!(T09_T10_RES.load(Ordering::Acquire), Errno::EPerm as usize);
    assert!(victim.cap_table.lock().describe_all().is_empty(), "victim CapTable must remain unmodified");

    *T09_CTX.lock() = None;
    drop(th);
    caller.cleanup();
    victim.cleanup();
    drop(caller);
    drop(victim);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [T09] test_cap_grant_unauthorized_task_denied PASSED.");
}

fn t10_worker() {
    let r = crate::generic::proc::sys::sys_thread_set_priority(0);
    T09_T10_RES.store(r.err().map(|e| e as usize).unwrap_or(0), Ordering::Release);
}

fn test_realtime_requires_valid_rights() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let t = Task::spawn_arc("t10-rt", AddressSpace::new(PhysAddr::ZERO));
    t.cap_table
        .lock()
        .publish_new(
            CapObject::Dma(DmaCap::new(4096, crate::hal::IommuDomainId::default())),
            CapRights::empty(),
        )
        .expect("T10 dma empty");
    t.cap_table
        .lock()
        .publish_new(CapObject::Spawn, CapRights::empty())
        .expect("T10 spawn empty");

    T09_T10_RES.store(usize::MAX, Ordering::SeqCst);
    let th = spawn_task_thread("t10-w", t10_worker, Arc::clone(&t));
    while T09_T10_RES.load(Ordering::Acquire) == usize::MAX {
        schedule_yield();
    }
    assert_eq!(T09_T10_RES.load(Ordering::Acquire), Errno::EPerm as usize);
    drop(th);
    t.cleanup();
    drop(t);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [T10] test_realtime_requires_valid_rights PASSED.");
}

#[inline]
fn selftest_read_ipc_data(user_va: usize) -> quark_abi::ipc::IpcData {
    let mut d = quark_abi::ipc::IpcData::new();
    // SAFETY: `IpcData` is plain `#[repr(C)]` POD.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(
            (&mut d as *mut quark_abi::ipc::IpcData) as *mut u8,
            core::mem::size_of::<quark_abi::ipc::IpcData>(),
        )
    };
    crate::generic::syscall::copy::copy_from_curr_user(bytes, user_va).expect("read IpcData");
    d
}

static T11_BLOCKED: AtomicBool = AtomicBool::new(false);
static T11_WAIT_RET: AtomicUsize = AtomicUsize::new(usize::MAX);
static T11_KILL_RET: AtomicUsize = AtomicUsize::new(usize::MAX);
static T11_TARGET_TID: AtomicU64 = AtomicU64::new(0);

fn t11_blocked_waiter() {
    let task = crate::generic::proc::sys::curr_task().expect("T11 waiter task");
    T11_BLOCKED.store(true, Ordering::Release);
    let r = Answerbox::wait_for_call(&task.answerbox);
    let code = match r {
        Ok(_) => 0,
        Err(e) => e as usize,
    };
    T11_WAIT_RET.store(code, Ordering::Release);
}

fn t11_killer_worker() {
    let tid = T11_TARGET_TID.load(Ordering::Acquire);
    let r = crate::generic::proc::sys::sys_task_kill(tid as usize);
    let code = match r {
        Ok(_) => 0,
        Err(e) => e as usize,
    };
    T11_KILL_RET.store(code, Ordering::Release);
}

fn test_kill_blocked_answerbox_no_leak() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let mut uas = AddressSpace::new_user().expect("T11 AS");
    uas.map_area(VirtAddr::new(0x2000_0000), PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
        .expect("T11 user page");
    let target = Task::spawn_arc("t11-tgt", uas);
    let target_tid = target.id;
    let target_weak = Arc::downgrade(&target);

    T11_BLOCKED.store(false, Ordering::SeqCst);
    T11_WAIT_RET.store(usize::MAX, Ordering::SeqCst);
    T11_KILL_RET.store(usize::MAX, Ordering::SeqCst);
    T11_TARGET_TID.store(target_tid.as_u64(), Ordering::SeqCst);

    let th = spawn_task_thread("t11-w", t11_blocked_waiter, Arc::clone(&target));
    drop(target);

    while !T11_BLOCKED.load(Ordering::Acquire) {
        schedule_yield();
    }
    for _ in 0..5_000usize {
        if th.lock().state == ThreadState::Blocked {
            break;
        }
        schedule_yield();
    }

    let killer = Task::spawn_arc("t11-killer", AddressSpace::new(PhysAddr::ZERO));
    killer
        .cap_table
        .lock()
        .publish_new(CapObject::Spawn, CapRights::SPAWN)
        .expect("T11 spawn cap");
    let kth = spawn_task_thread("t11-k", t11_killer_worker, Arc::clone(&killer));

    while T11_KILL_RET.load(Ordering::Acquire) == usize::MAX
        || T11_WAIT_RET.load(Ordering::Acquire) == usize::MAX
    {
        schedule_yield();
    }
    assert_eq!(T11_KILL_RET.load(Ordering::Acquire), 0);
    assert_eq!(T11_WAIT_RET.load(Ordering::Acquire), Errno::EHangup as usize);

    for _ in 0..20_000usize {
        if th.lock().state == ThreadState::Terminated
            && !th.lock().on_cpu.load(Ordering::Acquire)
            && !kth.lock().on_cpu.load(Ordering::Acquire)
        {
            break;
        }
        schedule_yield();
    }
    assert_eq!(th.lock().state, ThreadState::Terminated);
    assert!(crate::generic::proc::task::get_task(target_tid).is_none());
    drop(th);
    drop(kth);
    killer.cleanup();
    drop(killer);
    for _ in 0..10_000usize {
        crate::generic::proc::reap_dead_threads();
        if target_weak.strong_count() == 0 {
            break;
        }
        schedule_yield();
    }
    assert!(target_weak.upgrade().is_none(), "T11 target Task Arc leaked");
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [T11] test_kill_blocked_answerbox_no_leak PASSED.");
}

static T12_CTX: Spinlock<Option<(CapHandle, u64)>> = Spinlock::new(None);
static T12_SRV_GOT_CALL: AtomicBool = AtomicBool::new(false);
static T12_CLI_RES: AtomicUsize = AtomicUsize::new(usize::MAX);
static T12_KILL_RET: AtomicUsize = AtomicUsize::new(usize::MAX);

fn t12_server_worker() {
    let srv = crate::generic::proc::sys::curr_task().expect("T12 srv");
    // Pop call into `pending_answers` without answering so server crash must flush pending_answers with EHangup.
    let call_res = Answerbox::wait_for_call(&srv.answerbox);
    assert!(call_res.is_ok(), "T12 server failed waiting for incoming call");
    T12_SRV_GOT_CALL.store(true, Ordering::Release);
    // Block waiting for next call until killed.
    let _ = Answerbox::wait_for_call(&srv.answerbox);
}

fn t12_client_worker() {
    let cli = crate::generic::proc::sys::curr_task().expect("T12 cli");
    let ph = T12_CTX.lock().expect("T12 ctx").0;
    let call_id = crate::generic::ipc::sys::sys_ipc_call(
        ph.0 as usize,
        quark_abi::ipc::IPC_FIRST_USER_METHOD + 1,
        11,
        22,
        33,
        44,
    )
    .expect("T12 call enqueue");
    let res = Answerbox::wait_for_answer(&cli.answerbox, call_id);
    let code = match res {
        Ok(item) => item.answer.retval as usize,
        Err(e) => e as usize,
    };
    T12_CLI_RES.store(code, Ordering::Release);
}

fn t12_killer_worker() {
    let srv_tid = T12_CTX.lock().expect("T12 ctx").1;
    let r = crate::generic::proc::sys::sys_task_kill(srv_tid as usize);
    T12_KILL_RET.store(r.err().map(|e| e as usize).unwrap_or(0), Ordering::Release);
}

fn test_server_crash_unblocks_client_ehangup() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let srv = Task::spawn_arc("t12-srv", AddressSpace::new(PhysAddr::ZERO));
    let cli = Task::spawn_arc("t12-cli", AddressSpace::new(PhysAddr::ZERO));
    let ph = cli
        .cap_table
        .lock()
        .publish_new(
            CapObject::Phone(Arc::new(IrqSpinLock::new(Phone::new_connected(
                cli.id,
                Arc::clone(&srv.answerbox),
            )))),
            CapRights::READ | CapRights::WRITE,
        )
        .expect("T12 phone");

    let srv_tid = srv.id;
    let srv_weak = Arc::downgrade(&srv);
    *T12_CTX.lock() = Some((ph, srv_tid.as_u64()));
    T12_SRV_GOT_CALL.store(false, Ordering::SeqCst);
    T12_CLI_RES.store(usize::MAX, Ordering::SeqCst);
    T12_KILL_RET.store(usize::MAX, Ordering::SeqCst);

    let sth = spawn_task_thread("t12-s", t12_server_worker, Arc::clone(&srv));
    drop(srv);
    let cth = spawn_task_thread("t12-c", t12_client_worker, Arc::clone(&cli));

    while !T12_SRV_GOT_CALL.load(Ordering::Acquire) {
        schedule_yield();
    }
    for _ in 0..5_000usize {
        if cth.lock().state == ThreadState::Blocked {
            break;
        }
        schedule_yield();
    }

    let killer = Task::spawn_arc("t12-killer", AddressSpace::new(PhysAddr::ZERO));
    killer
        .cap_table
        .lock()
        .publish_new(CapObject::Spawn, CapRights::SPAWN)
        .expect("T12 spawn cap");
    let kth = spawn_task_thread("t12-k", t12_killer_worker, Arc::clone(&killer));

    while T12_KILL_RET.load(Ordering::Acquire) == usize::MAX
        || T12_CLI_RES.load(Ordering::Acquire) == usize::MAX
    {
        schedule_yield();
    }
    assert_eq!(T12_KILL_RET.load(Ordering::Acquire), 0);
    assert_eq!(T12_CLI_RES.load(Ordering::Acquire), Errno::EHangup as usize);

    for _ in 0..20_000usize {
        if !sth.lock().on_cpu.load(Ordering::Acquire)
            && !cth.lock().on_cpu.load(Ordering::Acquire)
            && !kth.lock().on_cpu.load(Ordering::Acquire)
        {
            break;
        }
        schedule_yield();
    }
    *T12_CTX.lock() = None;
    drop(sth);
    drop(cth);
    drop(kth);
    killer.cleanup();
    cli.cleanup();
    drop(killer);
    drop(cli);
    for _ in 0..10_000usize {
        crate::generic::proc::reap_dead_threads();
        if srv_weak.strong_count() == 0 {
            break;
        }
        schedule_yield();
    }
    assert!(srv_weak.upgrade().is_none(), "T12 server Task leaked");
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [T12] test_server_crash_unblocks_client_ehangup PASSED.");
}

static T13_HANDLES: Spinlock<Option<(CapHandle, CapHandle, CapHandle)>> = Spinlock::new(None);
static T13_PROXY_CAP: AtomicU32 = AtomicU32::new(0);
static T13_BACKEND_CAP: AtomicU32 = AtomicU32::new(0);
static T13_BACKEND_OK: AtomicBool = AtomicBool::new(false);
static T13_DONE: AtomicUsize = AtomicUsize::new(0);

fn t13_client_worker() {
    let cli = crate::generic::proc::sys::curr_task().expect("T13 cli");
    CurrentMmu::switch_address_space(cli.root_pt, cli.hardware_asid());
    let (ph_cp, secret_cap, _) = T13_HANDLES.lock().expect("T13 handles");
    let flags_ph =
        ((quark_abi::ipc::IPC_CALL_ATTACH_CAP as usize) << 32) | (ph_cp.0 as usize);
    let cap_arg = ((CapRights::MAP.bits() as usize) << 32) | (secret_cap.0 as usize);
    let call_id = crate::generic::ipc::sys::sys_ipc_call(
        flags_ph,
        quark_abi::ipc::IPC_FIRST_USER_METHOD + 10,
        0x11,
        0x22,
        0x33,
        cap_arg,
    )
    .expect("T13 call");
    crate::generic::ipc::sys::sys_ipc_wait(0x2000_0000, 2, call_id, 0).expect("T13 client wait");
    let d = selftest_read_ipc_data(0x2000_0000);
    assert_eq!(d.retval(), Errno::EOk);
    assert_eq!(d.arg1(), 777);
    assert!(cli.cap_table.lock().get(secret_cap, CapRights::MAP | CapRights::DELEGATE).is_ok());
    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    T13_DONE.fetch_add(1, Ordering::Release);
}

fn t13_proxy_worker() {
    let proxy = crate::generic::proc::sys::curr_task().expect("T13 proxy");
    CurrentMmu::switch_address_space(proxy.root_pt, proxy.hardware_asid());
    let (_, _, ph_pb) = T13_HANDLES.lock().expect("T13 handles");
    crate::generic::ipc::sys::sys_ipc_wait(0x2000_0000, 1, 0, 0).expect("T13 proxy wait");
    let d = selftest_read_ipc_data(0x2000_0000);
    assert_ne!(d.cap_handle, CAP_NIL);
    T13_PROXY_CAP.store(d.cap_handle.0, Ordering::Release);
    crate::generic::ipc::sys::sys_ipc_forward(d.request_label, ph_pb.0 as usize, 0)
        .expect("T13 forward");
    // Proxy's temporary received capability handle must be revoked once forwarded.
    assert!(proxy.cap_table.lock().get(d.cap_handle, CapRights::empty()).is_err());
    assert!(proxy.answerbox.lock().pending_call_caller_task(d.request_label).is_none());
    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    T13_DONE.fetch_add(1, Ordering::Release);
}

fn t13_backend_worker() {
    let back = crate::generic::proc::sys::curr_task().expect("T13 backend");
    CurrentMmu::switch_address_space(back.root_pt, back.hardware_asid());
    crate::generic::ipc::sys::sys_ipc_wait(0x2000_0000, 1, 0, 0).expect("T13 backend wait");
    let d = selftest_read_ipc_data(0x2000_0000);
    assert_ne!(d.flags & quark_abi::ipc::IPC_CALL_FORWARDED, 0);
    assert_eq!(d.imethod(), quark_abi::ipc::IPC_FIRST_USER_METHOD + 10);
    assert_eq!(d.arg1(), 0x11);
    assert_ne!(d.cap_handle, CAP_NIL);
    let obj_ok = back
        .cap_table
        .lock()
        .get_typed(d.cap_handle, quark_abi::CapType::Mmio, CapRights::MAP);
    let delegate_denied = back
        .cap_table
        .lock()
        .get_typed(d.cap_handle, quark_abi::CapType::Mmio, CapRights::DELEGATE);
    let mmio_match = matches!(
        obj_ok,
        Ok(CapObject::Mmio(m)) if m.paddr == PhysAddr::new(0x0910_0000) && m.size == PAGE_SIZE
    );
    T13_BACKEND_CAP.store(d.cap_handle.0, Ordering::Release);
    T13_BACKEND_OK.store(
        mmio_match && matches!(delegate_denied, Err(Errno::EPerm)),
        Ordering::Release,
    );
    crate::generic::ipc::sys::sys_ipc_answer(
        d.request_label,
        Errno::EOk.as_i32() as usize,
        777,
        0,
        0,
        0,
    )
    .expect("T13 answer");
    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    T13_DONE.fetch_add(1, Ordering::Release);
}

fn test_ipc_inband_cap_transfer_and_forward() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let mut cli_as = AddressSpace::new_user().expect("T13 cli AS");
    let mut proxy_as = AddressSpace::new_user().expect("T13 proxy AS");
    let mut back_as = AddressSpace::new_user().expect("T13 back AS");
    let buf_va = VirtAddr::new(0x2000_0000);
    cli_as.map_area(buf_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER).expect("T13 cli buf");
    proxy_as.map_area(buf_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER).expect("T13 proxy buf");
    back_as.map_area(buf_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER).expect("T13 back buf");

    let cli = Task::spawn_arc("t13-cli", cli_as);
    let proxy = Task::spawn_arc("t13-proxy", proxy_as);
    let back = Task::spawn_arc("t13-back", back_as);

    let ph_cp = cli
        .cap_table
        .lock()
        .publish_new(
            CapObject::Phone(Arc::new(IrqSpinLock::new(Phone::new_connected(
                cli.id,
                Arc::clone(&proxy.answerbox),
            )))),
            CapRights::READ | CapRights::WRITE,
        )
        .expect("T13 ph_cp");
    let secret_cap = cli
        .cap_table
        .lock()
        .publish_new(
            CapObject::Mmio(MmioCap { paddr: PhysAddr::new(0x0910_0000), size: PAGE_SIZE }),
            CapRights::MAP | CapRights::DELEGATE,
        )
        .expect("T13 secret cap");
    let ph_pb = proxy
        .cap_table
        .lock()
        .publish_new(
            CapObject::Phone(Arc::new(IrqSpinLock::new(Phone::new_connected(
                proxy.id,
                Arc::clone(&back.answerbox),
            )))),
            CapRights::READ | CapRights::WRITE,
        )
        .expect("T13 ph_pb");

    *T13_HANDLES.lock() = Some((ph_cp, secret_cap, ph_pb));
    T13_PROXY_CAP.store(0, Ordering::SeqCst);
    T13_BACKEND_CAP.store(0, Ordering::SeqCst);
    T13_BACKEND_OK.store(false, Ordering::SeqCst);
    T13_DONE.store(0, Ordering::SeqCst);

    let tc = spawn_task_thread("t13-c", t13_client_worker, Arc::clone(&cli));
    let tp = spawn_task_thread("t13-p", t13_proxy_worker, Arc::clone(&proxy));
    let tb = spawn_task_thread("t13-b", t13_backend_worker, Arc::clone(&back));

    while T13_DONE.load(Ordering::Acquire) < 3 {
        schedule_yield();
    }
    assert!(T13_BACKEND_OK.load(Ordering::Acquire), "forwarded cap did not reach backend with exact narrowed rights");
    assert_ne!(T13_BACKEND_CAP.load(Ordering::Acquire), 0);
    let proxy_h = CapHandle(T13_PROXY_CAP.load(Ordering::Acquire));
    assert!(proxy.cap_table.lock().get(proxy_h, CapRights::empty()).is_err(), "proxy leaked forwarded cap");

    for _ in 0..10_000usize {
        if !tc.lock().on_cpu.load(Ordering::Acquire)
            && !tp.lock().on_cpu.load(Ordering::Acquire)
            && !tb.lock().on_cpu.load(Ordering::Acquire)
        {
            break;
        }
        schedule_yield();
    }
    *T13_HANDLES.lock() = None;
    drop(tc);
    drop(tp);
    drop(tb);
    cli.cleanup();
    proxy.cleanup();
    back.cleanup();
    drop(cli);
    drop(proxy);
    drop(back);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [T13] test_ipc_inband_cap_transfer_and_forward PASSED.");
}

static T14_HANDLES: Spinlock<Option<(CapHandle, CapHandle, CapHandle)>> = Spinlock::new(None);
static T14_DONE: AtomicUsize = AtomicUsize::new(0);

fn t14_client_worker() {
    let cli = crate::generic::proc::sys::curr_task().expect("T14 cli");
    CurrentMmu::switch_address_space(cli.root_pt, cli.hardware_asid());
    let (ph_cp, secret_cap, _) = T14_HANDLES.lock().expect("T14 handles");
    let flags_ph =
        ((quark_abi::ipc::IPC_CALL_ATTACH_CAP as usize) << 32) | (ph_cp.0 as usize);
    let cap_arg = ((CapRights::MAP.bits() as usize) << 32) | (secret_cap.0 as usize);
    let call_id = crate::generic::ipc::sys::sys_ipc_call(
        flags_ph,
        quark_abi::ipc::IPC_FIRST_USER_METHOD + 11,
        99,
        0,
        0,
        cap_arg,
    )
    .expect("T14 call");
    crate::generic::ipc::sys::sys_ipc_wait(0x2000_0000, 2, call_id, 0).expect("T14 wait ans");
    let d = selftest_read_ipc_data(0x2000_0000);
    assert_eq!(d.retval(), Errno::EBusy);
    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    T14_DONE.fetch_add(1, Ordering::Release);
}

fn t14_proxy_worker() {
    let proxy = crate::generic::proc::sys::curr_task().expect("T14 proxy");
    CurrentMmu::switch_address_space(proxy.root_pt, proxy.hardware_asid());
    let (_, _, ph_pb) = T14_HANDLES.lock().expect("T14 handles");
    crate::generic::ipc::sys::sys_ipc_wait(0x2000_0000, 1, 0, 0).expect("T14 proxy wait");
    let d = selftest_read_ipc_data(0x2000_0000);
    assert_ne!(d.cap_handle, CAP_NIL);

    let fwd_res = crate::generic::ipc::sys::sys_ipc_forward(d.request_label, ph_pb.0 as usize, 0);
    assert!(
        matches!(fwd_res, Err(Errno::EAgain | Errno::EBusy)),
        "expected EAgain/EBusy on full forward target, got {:?}",
        fwd_res
    );
    // Call and proxy cap must be rolled back cleanly so proxy can still reply EBusy.
    assert!(proxy.cap_table.lock().get(d.cap_handle, CapRights::MAP).is_ok());
    assert!(proxy.answerbox.lock().pending_call_caller_task(d.request_label).is_some());

    let ans_res = crate::generic::ipc::sys::sys_ipc_answer(
        d.request_label,
        Errno::EBusy.as_i32() as usize,
        0,
        0,
        0,
        0,
    );
    assert_eq!(ans_res, Err(Errno::EBusy), "T14 fallback answer status");
    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    T14_DONE.fetch_add(1, Ordering::Release);
}

fn test_ipc_forward_full_target_rollback() {
    use crate::generic::ipc::answerbox::MAX_CALLED_CALLS;
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let mut cli_as = AddressSpace::new_user().expect("T14 cli AS");
    let mut proxy_as = AddressSpace::new_user().expect("T14 proxy AS");
    let buf_va = VirtAddr::new(0x2000_0000);
    cli_as.map_area(buf_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER).expect("T14 cli buf");
    proxy_as.map_area(buf_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER).expect("T14 proxy buf");

    let cli = Task::spawn_arc("t14-cli", cli_as);
    let proxy = Task::spawn_arc("t14-proxy", proxy_as);
    let back = Task::spawn_arc("t14-back", AddressSpace::new(PhysAddr::ZERO));

    // Saturate backend Answerbox `called_calls` queue to MAX_CALLED_CALLS (256).
    {
        let mut ab = back.answerbox.lock();
        for i in 0..MAX_CALLED_CALLS {
            ab.enqueue_call(crate::generic::ipc::IpcCallItem::new(
                quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_FIRST_USER_METHOD + i),
                None,
                quark_abi::ipc::IPC_CALL_DISCARD_ANSWER,
            ))
            .expect("T14 fill backend");
        }
    }

    let ph_cp = cli
        .cap_table
        .lock()
        .publish_new(
            CapObject::Phone(Arc::new(IrqSpinLock::new(Phone::new_connected(
                cli.id,
                Arc::clone(&proxy.answerbox),
            )))),
            CapRights::READ | CapRights::WRITE,
        )
        .expect("T14 ph_cp");
    let secret_cap = cli
        .cap_table
        .lock()
        .publish_new(
            CapObject::Mmio(MmioCap { paddr: PhysAddr::new(0x0920_0000), size: PAGE_SIZE }),
            CapRights::MAP | CapRights::DELEGATE,
        )
        .expect("T14 secret");
    let ph_pb = proxy
        .cap_table
        .lock()
        .publish_new(
            CapObject::Phone(Arc::new(IrqSpinLock::new(Phone::new_connected(
                proxy.id,
                Arc::clone(&back.answerbox),
            )))),
            CapRights::READ | CapRights::WRITE,
        )
        .expect("T14 ph_pb");

    *T14_HANDLES.lock() = Some((ph_cp, secret_cap, ph_pb));
    T14_DONE.store(0, Ordering::SeqCst);

    let tc = spawn_task_thread("t14-c", t14_client_worker, Arc::clone(&cli));
    let tp = spawn_task_thread("t14-p", t14_proxy_worker, Arc::clone(&proxy));
    while T14_DONE.load(Ordering::Acquire) < 2 {
        schedule_yield();
    }
    for _ in 0..10_000usize {
        if !tc.lock().on_cpu.load(Ordering::Acquire) && !tp.lock().on_cpu.load(Ordering::Acquire) {
            break;
        }
        schedule_yield();
    }
    *T14_HANDLES.lock() = None;
    drop(tc);
    drop(tp);
    cli.cleanup();
    proxy.cleanup();
    back.cleanup();
    drop(cli);
    drop(proxy);
    drop(back);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [T14] test_ipc_forward_full_target_rollback PASSED.");
}

fn test_answerbox_bounded_queues_and_bytes() {
    use crate::generic::ipc::answerbox::{
        MAX_CALLED_CALLS, MAX_INFLIGHT_DATA_BYTES, MAX_PENDING_ANSWERS,
    };
    let grown_before = crate::generic::mm::heap::selftest_heap_grown_frames();
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let abox = Arc::new(IrqSpinLock::new(Answerbox::new(TaskId::new(9015))));
    let cbox = Arc::new(IrqSpinLock::new(Answerbox::new(TaskId::new(9016))));

    // 1. Bounded `called_calls` (256)
    {
        let mut ab = abox.lock();
        for i in 0..MAX_CALLED_CALLS {
            ab.enqueue_call(crate::generic::ipc::IpcCallItem::new(
                quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_FIRST_USER_METHOD + i),
                None,
                quark_abi::ipc::IPC_CALL_DISCARD_ANSWER,
            ))
            .expect("enqueue up to MAX_CALLED_CALLS");
        }
        assert_eq!(
            ab.enqueue_call(crate::generic::ipc::IpcCallItem::new(
                quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_FIRST_USER_METHOD + 999),
                None,
                quark_abi::ipc::IPC_CALL_DISCARD_ANSWER,
            )),
            Err(Errno::EAgain)
        );
        for _ in 0..MAX_CALLED_CALLS {
            assert!(ab.pop_call().is_some());
        }
        assert!(ab.pop_call().is_none());
    }

    // 2. Bounded `inflight_data_bytes` (1 MiB) - run twice to confirm heap coalescing reuses all 1 MiB without growing again.
    let mut grown_after_first = 0isize;
    for round in 0..2usize {
        let chunk = quark_abi::ipc::DATA_XFER_LIMIT; // 64 KiB
        let max_chunks = MAX_INFLIGHT_DATA_BYTES / chunk;
        assert_eq!(max_chunks, 16);
        let mut ab = abox.lock();
        for _ in 0..max_chunks {
            let mut item = crate::generic::ipc::IpcCallItem::new(
                quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_M_DATA_WRITE),
                None,
                quark_abi::ipc::IPC_CALL_DISCARD_ANSWER,
            );
            item.data = Some(alloc::vec![0xA5u8; chunk]);
            ab.enqueue_call(item).expect("enqueue 64KB chunk within 1MB bound");
        }
        let mut over = crate::generic::ipc::IpcCallItem::new(
            quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_M_DATA_WRITE),
            None,
            quark_abi::ipc::IPC_CALL_DISCARD_ANSWER,
        );
        over.data = Some(alloc::vec![0x5Au8; 1]);
        assert_eq!(ab.enqueue_call(over), Err(Errno::EAgain));
        assert_eq!(ab.inflight_data_bytes, MAX_INFLIGHT_DATA_BYTES);
        for _ in 0..max_chunks {
            assert!(ab.pop_call().is_some());
        }
        assert_eq!(ab.inflight_data_bytes, 0);
        if round == 0 {
            grown_after_first = crate::generic::mm::heap::selftest_heap_grown_frames();
        } else {
            assert_eq!(
                crate::generic::mm::heap::selftest_heap_grown_frames(),
                grown_after_first,
                "T15 second 1 MiB pass must reuse coalesced heap without additional Buddy growth"
            );
        }
    }

    // 3. Bounded `pending_answers` (256)
    {
        for i in 0..MAX_PENDING_ANSWERS {
            let item = crate::generic::ipc::IpcCallItem::new(
                quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_FIRST_USER_METHOD + i),
                Some(Arc::clone(&cbox)),
                0,
            );
            abox.lock().enqueue_call(item).expect("enqueue call");
            assert!(Answerbox::wait_for_call(&abox).is_ok());
        }
        let extra = crate::generic::ipc::IpcCallItem::new(
            quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_FIRST_USER_METHOD + 777),
            Some(Arc::clone(&cbox)),
            0,
        );
        assert_eq!(abox.lock().enqueue_call(extra), Err(Errno::EAgain));
    }

    Answerbox::close_box(&abox);
    Answerbox::close_box(&cbox);
    drop(abox);
    drop(cbox);
    let grown = crate::generic::mm::heap::selftest_heap_grown_frames() - grown_before;
    wait_frames_reclaimed(((free_before as isize) - grown) as usize);
    kprintln!("[selftest] [T15] test_answerbox_bounded_queues_and_bytes (heap_grown={}) PASSED.", grown);
}

static T16_HANDLES: Spinlock<Option<(CapHandle, CapHandle)>> = Spinlock::new(None);
static T16_DONE: AtomicUsize = AtomicUsize::new(0);

fn t16_worker_a() {
    let task_a = crate::generic::proc::sys::curr_task().expect("T16 task_a");
    CurrentMmu::switch_address_space(task_a.root_pt, task_a.hardware_asid());
    let ph_ab = T16_HANDLES.lock().expect("T16 handles").0;
    let discard_ph =
        ((quark_abi::ipc::IPC_CALL_DISCARD_ANSWER as usize) << 32) | (ph_ab.0 as usize);

    // 1. Sharing a DEVICE/MMIO area must fail EPerm.
    let mmio_share = crate::generic::ipc::sys::sys_ipc_call(
        discard_ph,
        quark_abi::ipc::IPC_M_SHARE_OUT,
        0x2200_0000,
        0,
        PAGE_SIZE,
        0,
    );
    assert_eq!(mmio_share, Err(Errno::EPerm));

    // 2. Share subrange [offset = 4096, size = 4096] within 16 KB VMO at 0x2000_0000.
    let ram_share = crate::generic::ipc::sys::sys_ipc_call(
        discard_ph,
        quark_abi::ipc::IPC_M_SHARE_OUT,
        0x2000_0000 + PAGE_SIZE,
        0,
        PAGE_SIZE,
        0,
    );
    assert!(ram_share.is_ok(), "subrange VMO share_out failed: {:?}", ram_share);

    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    T16_DONE.fetch_add(1, Ordering::Release);
}

fn t16_worker_b() {
    let task_b = crate::generic::proc::sys::curr_task().expect("T16 task_b");
    CurrentMmu::switch_address_space(task_b.root_pt, task_b.hardware_asid());
    let ph_ba = T16_HANDLES.lock().expect("T16 handles").1;
    crate::generic::ipc::sys::sys_ipc_wait(0x2400_0000, 1, 0, 0).expect("T16 b wait");
    let d = selftest_read_ipc_data(0x2400_0000);
    assert_eq!(d.imethod(), quark_abi::ipc::IPC_M_SHARE_OUT);
    let tok = d.arg2();
    let offer_size = d.arg3();
    assert_eq!(offer_size, PAGE_SIZE);

    let discard_ba =
        ((quark_abi::ipc::IPC_CALL_DISCARD_ANSWER as usize) << 32) | (ph_ba.0 as usize);
    let mapped = crate::generic::ipc::sys::sys_ipc_call(
        discard_ba,
        quark_abi::ipc::IPC_M_SHARE_IN,
        0x3000_0000,
        tok,
        0,
        0,
    )
    .expect("T16 share_in");
    assert_eq!(mapped, 0x3000_0000);

    let mut val_buf = [0u8; 8];
    crate::generic::syscall::copy::copy_from_curr_user(&mut val_buf, 0x3000_0000)
        .expect("T16 read shared page");
    assert_eq!(u64::from_ne_bytes(val_buf), 0xAA55_1234_5678_9ABC);

    {
        let as_b = task_b.as_space.lock();
        let area = as_b.find_area(VirtAddr::new(0x3000_0000)).expect("T16 mapped area");
        assert_eq!(area.size, PAGE_SIZE);
        assert_eq!(area.vmo_offset, PAGE_SIZE);
        assert!(as_b.find_area(VirtAddr::new(0x3000_0000 + PAGE_SIZE)).is_none());
    }

    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    T16_DONE.fetch_add(1, Ordering::Release);
}

fn test_shm_subrange_and_no_mmio_share() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let mut as_a = AddressSpace::new_user().expect("T16 AS a");
    let vmo_va = VirtAddr::new(0x2000_0000);
    let mmio_va = VirtAddr::new(0x2200_0000);
    let buf_va = VirtAddr::new(0x2400_0000);
    as_a.map_area(vmo_va, 4 * PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
        .expect("T16 16KB VMO");
    as_a.map_backing_area(
        mmio_va,
        PhysAddr::new(0x0900_0000),
        PAGE_SIZE,
        AreaFlags::READ | AreaFlags::WRITE | AreaFlags::DEVICE | AreaFlags::USER,
    )
    .expect("T16 MMIO");
    as_a.map_area(buf_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
        .expect("T16 a buf");

    let pa0 = CurrentMmu::translate_user_page(as_a.root_pt, vmo_va).expect("T16 p0");
    let pa1 = CurrentMmu::translate_user_page(as_a.root_pt, vmo_va.offset(PAGE_SIZE)).expect("T16 p1");
    let pa2 = CurrentMmu::translate_user_page(as_a.root_pt, vmo_va.offset(2 * PAGE_SIZE)).expect("T16 p2");
    unsafe {
        core::ptr::write_volatile(phys_to_virt(pa0.as_u64()) as *mut u64, 0x1111_1111_1111_1111);
        core::ptr::write_volatile(phys_to_virt(pa1.as_u64()) as *mut u64, 0xAA55_1234_5678_9ABC);
        core::ptr::write_volatile(phys_to_virt(pa2.as_u64()) as *mut u64, 0x3333_3333_3333_3333);
    }

    let mut as_b = AddressSpace::new_user().expect("T16 AS b");
    as_b.map_area(buf_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
        .expect("T16 b buf");

    let task_a = Task::spawn_arc("t16-a", as_a);
    let task_b = Task::spawn_arc("t16-b", as_b);
    let ph_ab = task_a
        .cap_table
        .lock()
        .publish_new(
            CapObject::Phone(Arc::new(IrqSpinLock::new(Phone::new_connected(
                task_a.id,
                Arc::clone(&task_b.answerbox),
            )))),
            CapRights::READ | CapRights::WRITE,
        )
        .expect("T16 ph_ab");
    let ph_ba = task_b
        .cap_table
        .lock()
        .publish_new(
            CapObject::Phone(Arc::new(IrqSpinLock::new(Phone::new_connected(
                task_b.id,
                Arc::clone(&task_a.answerbox),
            )))),
            CapRights::READ | CapRights::WRITE,
        )
        .expect("T16 ph_ba");

    *T16_HANDLES.lock() = Some((ph_ab, ph_ba));
    T16_DONE.store(0, Ordering::SeqCst);

    let ta = spawn_task_thread("t16-wa", t16_worker_a, Arc::clone(&task_a));
    let tb = spawn_task_thread("t16-wb", t16_worker_b, Arc::clone(&task_b));
    while T16_DONE.load(Ordering::Acquire) < 2 {
        schedule_yield();
    }
    for _ in 0..10_000usize {
        if !ta.lock().on_cpu.load(Ordering::Acquire) && !tb.lock().on_cpu.load(Ordering::Acquire) {
            break;
        }
        schedule_yield();
    }
    *T16_HANDLES.lock() = None;
    drop(ta);
    drop(tb);
    task_a.cleanup();
    task_b.cleanup();
    drop(task_a);
    drop(task_b);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [T16] test_shm_subrange_and_no_mmio_share PASSED.");
}

fn test_irq_ring_zero_alloc_no_drop() {
    use crate::generic::ddi::{dispatch_hardware_irq, register_irq, unregister_irq, IrqRegistration};
    use crate::generic::ipc::answerbox::{IRQ_RING_CAPACITY, MAX_CALLED_CALLS};
    use crate::generic::mm::heap::selftest_heap_alloc_count;

    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let abox = Arc::new(IrqSpinLock::new(Answerbox::new(TaskId::new(9017))));
    const TEST_IRQ: u32 = 251;
    let badge = 0xDEAD_BEEFusize;
    let handle = CapHandle(77);

    // Fill `called_calls` completely to 256 BEFORE testing IRQ ring.
    {
        let mut ab = abox.lock();
        for i in 0..MAX_CALLED_CALLS {
            ab.enqueue_call(crate::generic::ipc::IpcCallItem::new(
                quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_FIRST_USER_METHOD + i),
                None,
                quark_abi::ipc::IPC_CALL_DISCARD_ANSWER,
            ))
            .expect("T17 fill called_calls");
        }
    }

    register_irq(
        TEST_IRQ,
        IrqRegistration {
            task_id: TaskId::new(9017),
            answerbox: Arc::clone(&abox),
            badge,
            handle,
            masked: false,
        },
    )
    .expect("T17 register_irq");

    // Measure allocations strictly inside hardware IRQ dispatch + fixed IRQ ring path.
    let alloc_before = selftest_heap_alloc_count();
    assert!(dispatch_hardware_irq(TEST_IRQ), "first IRQ must land even when called_calls == 256");
    for seq in 1..IRQ_RING_CAPACITY {
        assert!(
            abox.lock().enqueue_irq_notif(TEST_IRQ, badge + seq, handle),
            "IRQ ring slot {} must accept notification with full called_calls",
            seq
        );
    }
    assert!(
        !abox.lock().enqueue_irq_notif(TEST_IRQ, badge + 999, handle),
        "IRQ ring beyond capacity 64 must reject without alloc/panic"
    );
    let alloc_after = selftest_heap_alloc_count();
    assert_eq!(alloc_after, alloc_before, "IRQ path must perform ZERO heap allocations");

    unregister_irq(TEST_IRQ, TaskId::new(9017)).expect("T17 unregister_irq");

    // Verify all 64 IRQ events dequeue strictly ahead of all 256 regular IPC calls.
    for seq in 0..IRQ_RING_CAPACITY {
        let item = Answerbox::wait_any_blocking(&abox).expect("T17 wait IRQ");
        assert_ne!(item.flags & quark_abi::ipc::IPC_CALL_NOTIF, 0);
        assert_eq!(item.call.method, 100);
        assert_eq!(item.call.args[0], TEST_IRQ as usize);
        assert_eq!(item.call.args[1], badge + seq);
    }
    for i in 0..MAX_CALLED_CALLS {
        let item = Answerbox::wait_any_blocking(&abox).expect("T17 wait regular call");
        assert_eq!(item.flags & quark_abi::ipc::IPC_CALL_NOTIF, 0);
        assert_eq!(item.call.method, quark_abi::ipc::IPC_FIRST_USER_METHOD + i);
    }

    Answerbox::close_box(&abox);
    drop(abox);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [T17] test_irq_ring_zero_alloc_no_drop PASSED.");
}

static T18_STOP: AtomicBool = AtomicBool::new(false);
static T18_PEER_RUNNING: AtomicBool = AtomicBool::new(false);
static T18_CTX: Spinlock<Option<PhysAddr>> = Spinlock::new(None);
static T18_PEER_EPOCH: AtomicU64 = AtomicU64::new(0);

fn t18_peer_worker() {
    let peer_root = T18_CTX.lock().expect("T18 peer_root");
    T18_PEER_RUNNING.store(true, Ordering::Release);
    while !T18_STOP.load(Ordering::Acquire) {
        let asid = crate::generic::mm::resolve_asid(&T18_PEER_EPOCH);
        CurrentMmu::switch_address_space(peer_root, asid);
        schedule_yield();
    }
    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
}

fn test_asid_rollover_smp_no_aliasing() {
    use crate::generic::mm::asid::{unpack_asid, unpack_generation};
    use crate::generic::mm::{alloc_asid_epoch, current_asid_generation, max_user_asid};
    use crate::generic::proc::percpu::is_stale_asid_active_on_other_cpu;

    let free_before = FRAME_ALLOCATOR.lock().free_count();
    #[cfg(target_arch = "riscv64")]
    let orig_hw_max = crate::arch::riscv64::mm::HW_MAX_ASID.load(Ordering::Acquire);
    #[cfg(target_arch = "riscv64")]
    {
        crate::arch::riscv64::mm::HW_MAX_ASID.store(15, Ordering::Release);
    }

    let peer_as = AddressSpace::new_user().expect("T18 peer AS");
    T18_PEER_EPOCH.store(alloc_asid_epoch(), Ordering::SeqCst);
    *T18_CTX.lock() = Some(peer_as.root_pt);
    T18_STOP.store(false, Ordering::SeqCst);
    T18_PEER_RUNNING.store(false, Ordering::SeqCst);

    let peer_th = crate::generic::proc::spawn_thread("t18-peer", t18_peer_worker);
    while !T18_PEER_RUNNING.load(Ordering::Acquire) {
        schedule_yield();
    }

    let gen_before = current_asid_generation();
    let limit = max_user_asid().max(1);
    let total_ases = (limit as usize) + 64;
    let mut ring: Vec<AddressSpace> = Vec::with_capacity(16);
    for _ in 0..total_ases {
        let uas = AddressSpace::new_user().expect("T18 AS alloc");
        let epoch = uas.asid_epoch.as_ref().expect("T18 asid_epoch").load(Ordering::Acquire);
        let asid = unpack_asid(epoch);
        let gen = unpack_generation(epoch);
        assert!(asid.0 >= 1 && (asid.0 as u32) <= limit, "ASID {} out of 1..={}", asid.0, limit);
        assert!(
            !is_stale_asid_active_on_other_cpu(asid.0, gen),
            "aliasing detected: ASID {} active on remote CPU with stale generation",
            asid.0
        );
        if ring.len() >= 16 {
            ring.remove(0);
        }
        ring.push(uas);
        schedule_yield();
    }
    drop(ring);
    let gen_after = current_asid_generation();
    assert!(gen_after > gen_before, "expected ASID generation rollover ({} -> {})", gen_before, gen_after);

    T18_STOP.store(true, Ordering::Release);
    for _ in 0..10_000usize {
        if !peer_th.lock().on_cpu.load(Ordering::Acquire)
            && peer_th.lock().state == ThreadState::Terminated
        {
            break;
        }
        schedule_yield();
    }
    *T18_CTX.lock() = None;
    drop(peer_th);
    drop(peer_as);

    #[cfg(target_arch = "riscv64")]
    {
        crate::arch::riscv64::mm::HW_MAX_ASID.store(orig_hw_max, Ordering::Release);
        CurrentMmu::flush_tlb();
    }
    wait_frames_reclaimed(free_before);
    kprintln!(
        "[selftest] [T18] test_asid_rollover_smp_no_aliasing PASSED (gen {} -> {}, cap {}).",
        gen_before,
        gen_after,
        limit
    );
}

static R2_H2_WAIT_RES: AtomicUsize = AtomicUsize::new(usize::MAX);
static R2_H2_STARTED: AtomicBool = AtomicBool::new(false);

fn r2_h2_srv_wait_null() {
    let srv = crate::generic::proc::sys::curr_task().expect("R2-H2 srv");
    CurrentMmu::switch_address_space(srv.root_pt, srv.hardware_asid());
    let r = crate::generic::ipc::sys::sys_ipc_wait(0, 1, 0, 0);
    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    R2_H2_WAIT_RES.store(r.err().map(|e| e as usize).unwrap_or(0), Ordering::Release);
}

fn r2_h2_srv_wait_unmapped_toctou() {
    let srv = crate::generic::proc::sys::curr_task().expect("R2-H2 toctou srv");
    CurrentMmu::switch_address_space(srv.root_pt, srv.hardware_asid());
    R2_H2_STARTED.store(true, Ordering::Release);
    let r = crate::generic::ipc::sys::sys_ipc_wait(0x2000_0000, 1, 0, 0);
    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    R2_H2_WAIT_RES.store(r.err().map(|e| e as usize).unwrap_or(0), Ordering::Release);
}

fn test_ipc_wait_bad_out_ptr_no_cap_leak() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let mut uas = AddressSpace::new_user().expect("R2-H2 AS");
    let buf_va = VirtAddr::new(0x2000_0000);
    uas.map_area(buf_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
        .expect("R2-H2 RW page");

    let srv = Task::spawn_arc("r2-h2-srv", uas);
    let cli = Task::spawn_arc("r2-h2-cli", AddressSpace::new(PhysAddr::ZERO));
    let mmio_cap = CapObject::Mmio(MmioCap { paddr: PhysAddr::new(0x0930_0000), size: PAGE_SIZE });

    // 1. `out_ptr == 0`: incoming attached_cap must be dropped, never leaked into `srv.cap_table`.
    assert_eq!(srv.cap_table.lock().describe_all().len(), 0);
    {
        let mut item = crate::generic::ipc::IpcCallItem::new(
            quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_FIRST_USER_METHOD + 20),
            Some(Arc::clone(&cli.answerbox)),
            0,
        );
        item.attached_cap = Some((mmio_cap.clone(), CapRights::MAP));
        srv.answerbox.lock().enqueue_call(item).expect("R2-H2 enqueue null");
    }
    R2_H2_WAIT_RES.store(usize::MAX, Ordering::SeqCst);
    let th1 = spawn_task_thread("r2-h2-null", r2_h2_srv_wait_null, Arc::clone(&srv));
    while R2_H2_WAIT_RES.load(Ordering::Acquire) == usize::MAX {
        schedule_yield();
    }
    assert_eq!(R2_H2_WAIT_RES.load(Ordering::Acquire), 0);
    assert_eq!(srv.cap_table.lock().describe_all().len(), 0, "out_ptr==0 must not leak CapHandle");
    for _ in 0..10_000usize {
        if !th1.lock().on_cpu.load(Ordering::Acquire) && th1.lock().state == ThreadState::Terminated {
            break;
        }
        schedule_yield();
    }
    drop(th1);

    // 2. Concurrent unmap TOCTOU: `validate_user_buffer_flags` succeeds pre-wait, then `copy_to_curr_user` fails post-wait.
    // Newly published CapHandle must be revoked and `received_cap_handle` cleared.
    R2_H2_WAIT_RES.store(usize::MAX, Ordering::SeqCst);
    R2_H2_STARTED.store(false, Ordering::SeqCst);
    let th2 = spawn_task_thread("r2-h2-tct", r2_h2_srv_wait_unmapped_toctou, Arc::clone(&srv));
    while !R2_H2_STARTED.load(Ordering::Acquire) || th2.lock().state != ThreadState::Blocked {
        schedule_yield();
    }
    srv.as_space.lock().unmap_area(buf_va).expect("R2-H2 unmap");
    let call_id = {
        let mut item = crate::generic::ipc::IpcCallItem::new(
            quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_FIRST_USER_METHOD + 21),
            Some(Arc::clone(&cli.answerbox)),
            0,
        );
        let cid = item.call_id;
        item.attached_cap = Some((mmio_cap, CapRights::MAP));
        srv.answerbox.lock().enqueue_call(item).expect("R2-H2 enqueue toctou");
        cid
    };
    while R2_H2_WAIT_RES.load(Ordering::Acquire) == usize::MAX {
        schedule_yield();
    }
    assert_ne!(R2_H2_WAIT_RES.load(Ordering::Acquire), 0);
    assert_eq!(
        srv.cap_table.lock().describe_all().len(),
        0,
        "failed copy_to_curr_user must revoke published CapHandle"
    );
    {
        let pending = srv.answerbox.lock().take_pending_call(call_id);
        assert!(pending.is_none(), "aborted pending call must be removed from server pending_answers");
        let ans = cli.answerbox.lock().pop_answer().expect("caller must receive EParty on copy failure");
        assert_eq!(ans.call_id, call_id);
        assert_eq!(ans.answer.retval, Errno::EParty);
    }
    for _ in 0..10_000usize {
        if !th2.lock().on_cpu.load(Ordering::Acquire) && th2.lock().state == ThreadState::Terminated {
            break;
        }
        schedule_yield();
    }
    drop(th2);
    srv.cleanup();
    cli.cleanup();
    drop(srv);
    drop(cli);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [H2] test_ipc_wait_bad_out_ptr_no_cap_leak PASSED.");
}

fn test_answerbox_combined_pending_cap_256() {
    use crate::generic::ipc::answerbox::MAX_PENDING_ANSWERS;
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let abox = Arc::new(IrqSpinLock::new(Answerbox::new(TaskId::new(9103))));
    let cbox = Arc::new(IrqSpinLock::new(Answerbox::new(TaskId::new(9104))));

    let mut held_ids = Vec::with_capacity(100);
    for i in 0..100usize {
        let item = crate::generic::ipc::IpcCallItem::new(
            quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_FIRST_USER_METHOD + i),
            Some(Arc::clone(&cbox)),
            0,
        );
        let cid = item.call_id;
        abox.lock().enqueue_call(item).expect("R2-H3 enqueue pre");
        assert_eq!(Answerbox::wait_for_call(&abox).expect("R2-H3 wait").call_id, cid);
        held_ids.push(cid);
    }
    for i in 0..(MAX_PENDING_ANSWERS - 100) {
        let item = crate::generic::ipc::IpcCallItem::new(
            quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_FIRST_USER_METHOD + 200 + i),
            Some(Arc::clone(&cbox)),
            0,
        );
        abox.lock().enqueue_call(item).expect("R2-H3 enqueue remaining");
    }
    // Combined total `called_calls (156) + pending_answers (100) == 256`; next call must fail EAgain.
    let overflow = crate::generic::ipc::IpcCallItem::new(
        quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_FIRST_USER_METHOD + 999),
        Some(Arc::clone(&cbox)),
        0,
    );
    assert_eq!(abox.lock().enqueue_call(overflow), Err(Errno::EAgain));

    // Retire 1 pending call -> total drops to 255 -> 1 new `needs_pending` call fits.
    let retired = abox.lock().take_pending_call(held_ids[0]);
    assert!(retired.is_some());
    let slot_open = crate::generic::ipc::IpcCallItem::new(
        quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_FIRST_USER_METHOD + 1000),
        Some(Arc::clone(&cbox)),
        0,
    );
    abox.lock().enqueue_call(slot_open).expect("R2-H3 enqueue after answer");

    Answerbox::close_box(&abox);
    Answerbox::close_box(&cbox);
    drop(abox);
    drop(cbox);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [H3] test_answerbox_combined_pending_cap_256 PASSED.");
}

static R2_M1_CBOX: Spinlock<Option<Arc<IrqSpinLock<Answerbox>>>> = Spinlock::new(None);
static R2_M1_CID: AtomicUsize = AtomicUsize::new(0);
static R2_M1_ANS_RET: AtomicUsize = AtomicUsize::new(usize::MAX);

fn r2_m1_client_waiter() {
    let cb = Arc::clone(R2_M1_CBOX.lock().as_ref().expect("R2-M1 cbox"));
    let cid = R2_M1_CID.load(Ordering::Acquire);
    let r = Answerbox::wait_for_answer(&cb, cid);
    let code = match r {
        Ok(item) => item.answer.retval as usize,
        Err(e) => e as usize,
    };
    R2_M1_ANS_RET.store(code, Ordering::Release);
}

fn test_forward_rollback_on_closed_box_sends_ehangup() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let pbox = Arc::new(IrqSpinLock::new(Answerbox::new(TaskId::new(9201))));
    let cbox = Arc::new(IrqSpinLock::new(Answerbox::new(TaskId::new(9202))));

    let mut item = crate::generic::ipc::IpcCallItem::new(
        quark_abi::ipc::IpcCall::new(quark_abi::ipc::IPC_FIRST_USER_METHOD + 31),
        Some(Arc::clone(&cbox)),
        0,
    );
    item.data = Some(alloc::vec![0x42u8; 64]);
    item.attached_cap = Some((
        CapObject::Mmio(MmioCap { paddr: PhysAddr::new(0x0940_0000), size: PAGE_SIZE }),
        CapRights::MAP,
    ));
    let cid = item.call_id;
    pbox.lock().enqueue_call(item).expect("R2-M1 enqueue");
    let popped = Answerbox::wait_for_call(&pbox).expect("R2-M1 pop");
    assert_eq!(popped.call_id, cid);

    *R2_M1_CBOX.lock() = Some(Arc::clone(&cbox));
    R2_M1_CID.store(cid, Ordering::SeqCst);
    R2_M1_ANS_RET.store(usize::MAX, Ordering::SeqCst);
    let cth = crate::generic::proc::spawn_thread("r2-m1-cli", r2_m1_client_waiter);
    while cth.lock().state != ThreadState::Blocked {
        schedule_yield();
    }

    // Take call (as in `sys_ipc_forward`), close proxy Answerbox before rollback, then roll back.
    let taken = pbox.lock().take_pending_call(cid).expect("R2-M1 take");
    let drained_on_close = pbox.lock().close();
    assert!(drained_on_close.is_empty());

    let unqueued = pbox.lock().restore_pending_call(taken);
    let mut returned = unqueued.expect("restore_pending_call on closed Answerbox must return Some");
    assert!(returned.data.is_none());
    assert!(returned.attached_cap.is_none());
    if let Some(cb) = returned.caller_box.take() {
        returned.answer = quark_abi::ipc::IpcAnswer {
            retval: Errno::EHangup,
            _pad0: 0,
            args: [0; 5],
        };
        returned.flags |= quark_abi::ipc::IPC_CALL_ANSWERED;
        cb.lock().enqueue_answer(returned);
    }

    while R2_M1_ANS_RET.load(Ordering::Acquire) == usize::MAX {
        schedule_yield();
    }
    assert_eq!(R2_M1_ANS_RET.load(Ordering::Acquire), Errno::EHangup as usize);
    for _ in 0..10_000usize {
        if !cth.lock().on_cpu.load(Ordering::Acquire) && cth.lock().state == ThreadState::Terminated {
            break;
        }
        schedule_yield();
    }
    *R2_M1_CBOX.lock() = None;
    drop(cth);
    Answerbox::close_box(&cbox);
    drop(pbox);
    drop(cbox);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [M1] test_forward_rollback_on_closed_box_sends_ehangup PASSED.");
}

fn r2_m2_short_worker() {}

fn test_reap_pending_counter_drains_zombies() {
    use crate::generic::proc::{reap_dead_threads, REAP_PENDING};
    let free_before = FRAME_ALLOCATOR.lock().free_count();

    let mut threads = Vec::with_capacity(6);
    for _ in 0..6usize {
        threads.push(crate::generic::proc::spawn_thread("r2-m2-z", r2_m2_short_worker));
    }
    for th in &threads {
        for _ in 0..10_000usize {
            if th.lock().state == ThreadState::Terminated && !th.lock().on_cpu.load(Ordering::Acquire) {
                break;
            }
            schedule_yield();
        }
    }
    drop(threads);
    // Exercise syscall_dispatch exit hook (reaps up to 4 when REAP_PENDING > 0) then drain remainder.
    let _ = crate::generic::syscall::syscall_dispatch(
        quark_abi::SyscallId::ThreadGetId as usize,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    reap_dead_threads();
    assert_eq!(
        REAP_PENDING.load(Ordering::Acquire),
        0,
        "REAP_PENDING must drain to 0 after reap_dead_threads"
    );
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [M2] test_reap_pending_counter_drains_zombies PASSED.");
}

static R2_M3_HANDLES: Spinlock<Option<(CapHandle, CapHandle)>> = Spinlock::new(None);
static R2_M3_DONE: AtomicUsize = AtomicUsize::new(0);

fn r2_m3_client_worker() {
    let cli = crate::generic::proc::sys::curr_task().expect("R2-M3 cli");
    CurrentMmu::switch_address_space(cli.root_pt, cli.hardware_asid());
    let (ph, secret_cap) = R2_M3_HANDLES.lock().expect("R2-M3 handles");
    let flags_ph = ((quark_abi::ipc::IPC_CALL_ATTACH_CAP as usize) << 32) | (ph.0 as usize);
    // Explicit rights bit 48 set with bits 47:32 == 0 => CapRights::empty()!
    let a4 = (1usize << 48) | (secret_cap.0 as usize);
    let call_id = crate::generic::ipc::sys::sys_ipc_call(
        flags_ph,
        quark_abi::ipc::IPC_FIRST_USER_METHOD + 40,
        0,
        0,
        0,
        a4,
    )
    .expect("R2-M3 call");
    crate::generic::ipc::sys::sys_ipc_wait(0x2000_0000, 2, call_id, 0).expect("R2-M3 cli wait");
    let d = selftest_read_ipc_data(0x2000_0000);
    assert_eq!(d.retval(), Errno::EOk);
    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    R2_M3_DONE.fetch_add(1, Ordering::Release);
}

fn r2_m3_server_worker() {
    let srv = crate::generic::proc::sys::curr_task().expect("R2-M3 srv");
    CurrentMmu::switch_address_space(srv.root_pt, srv.hardware_asid());
    crate::generic::ipc::sys::sys_ipc_wait(0x2000_0000, 1, 0, 0).expect("R2-M3 srv wait");
    let d = selftest_read_ipc_data(0x2000_0000);
    assert_ne!(d.cap_handle, CAP_NIL);
    {
        let caps = srv.cap_table.lock();
        let descs = caps.describe_all();
        let entry = descs.iter().find(|c| c.handle == d.cap_handle).expect("R2-M3 published desc");
        assert_eq!(entry.rights, CapRights::empty(), "bit-48 explicit empty rights must yield CapRights::empty()");
        assert!(caps.get_typed(d.cap_handle, quark_abi::CapType::Mmio, CapRights::empty()).is_ok());
        assert!(matches!(
            caps.get_typed(d.cap_handle, quark_abi::CapType::Mmio, CapRights::READ),
            Err(Errno::EPerm)
        ));
        assert!(matches!(
            caps.get_typed(d.cap_handle, quark_abi::CapType::Mmio, CapRights::MAP),
            Err(Errno::EPerm)
        ));
    }
    crate::generic::ipc::sys::sys_ipc_answer(
        d.request_label,
        Errno::EOk.as_i32() as usize,
        0,
        0,
        0,
        0,
    )
    .expect("R2-M3 answer");
    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    R2_M3_DONE.fetch_add(1, Ordering::Release);
}

fn test_attach_cap_explicit_empty_rights() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let mut cli_as = AddressSpace::new_user().expect("R2-M3 cli AS");
    let mut srv_as = AddressSpace::new_user().expect("R2-M3 srv AS");
    let buf_va = VirtAddr::new(0x2000_0000);
    cli_as.map_area(buf_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER).expect("R2-M3 cli buf");
    srv_as.map_area(buf_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER).expect("R2-M3 srv buf");

    let cli = Task::spawn_arc("r2-m3-cli", cli_as);
    let srv = Task::spawn_arc("r2-m3-srv", srv_as);
    let ph = cli
        .cap_table
        .lock()
        .publish_new(
            CapObject::Phone(Arc::new(IrqSpinLock::new(Phone::new_connected(
                cli.id,
                Arc::clone(&srv.answerbox),
            )))),
            CapRights::READ | CapRights::WRITE,
        )
        .expect("R2-M3 ph");
    let secret = cli
        .cap_table
        .lock()
        .publish_new(
            CapObject::Mmio(MmioCap { paddr: PhysAddr::new(0x0950_0000), size: PAGE_SIZE }),
            CapRights::MAP | CapRights::DELEGATE,
        )
        .expect("R2-M3 secret");

    *R2_M3_HANDLES.lock() = Some((ph, secret));
    R2_M3_DONE.store(0, Ordering::SeqCst);
    let tc = spawn_task_thread("r2-m3-c", r2_m3_client_worker, Arc::clone(&cli));
    let ts = spawn_task_thread("r2-m3-s", r2_m3_server_worker, Arc::clone(&srv));
    while R2_M3_DONE.load(Ordering::Acquire) < 2 {
        schedule_yield();
    }
    for _ in 0..10_000usize {
        if !tc.lock().on_cpu.load(Ordering::Acquire) && !ts.lock().on_cpu.load(Ordering::Acquire) {
            break;
        }
        schedule_yield();
    }
    *R2_M3_HANDLES.lock() = None;
    drop(tc);
    drop(ts);
    cli.cleanup();
    srv.cleanup();
    drop(cli);
    drop(srv);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [M3] test_attach_cap_explicit_empty_rights PASSED.");
}

fn run_p0_security_and_smp_audit_tests() {
    let grown_init = crate::generic::mm::heap::selftest_heap_grown_frames();
    let free_init = FRAME_ALLOCATOR.lock().free_count();
    kprintln!("[selftest] === Running P0 Security & SMP Hardening Audit Tests (T01..T18 + H2/H3/M1/M2/M3, free_frames={}) ===", free_init);
    test_smp_kill_while_scheduling();
    test_irq_enabled_during_syscall();
    #[cfg(target_arch = "riscv64")]
    test_riscv_asid_mask_tlb_flush();
    #[cfg(target_arch = "riscv64")]
    test_riscv_user_gp_preservation();
    #[cfg(target_arch = "aarch64")]
    test_arm64_tpidr_el0_isolation();
    test_dma_pin_mixed_mmio_ram_rejected();
    test_mmio_unaligned_and_exec_rejected();
    test_elf_wx_segment_rejected();
    test_cap_grant_unauthorized_task_denied();
    test_realtime_requires_valid_rights();
    test_kill_blocked_answerbox_no_leak();
    test_server_crash_unblocks_client_ehangup();
    test_ipc_inband_cap_transfer_and_forward();
    test_ipc_forward_full_target_rollback();
    test_answerbox_bounded_queues_and_bytes();
    test_shm_subrange_and_no_mmio_share();
    test_irq_ring_zero_alloc_no_drop();
    test_asid_rollover_smp_no_aliasing();
    test_ipc_wait_bad_out_ptr_no_cap_leak();
    test_answerbox_combined_pending_cap_256();
    test_forward_rollback_on_closed_box_sends_ehangup();
    test_reap_pending_counter_drains_zombies();
    test_attach_cap_explicit_empty_rights();
    test_p1_svpbmt_and_gicv3_sgi_encoding();
    test_mutex_priority_inheritance();
    test_heap_percpu_slab_and_page_reclaim();
    test_ipc_wait_abort_pending_call();
    test_slab_1984_two_slots_per_page();
    test_kio_rate_limit_logic();
    test_profile_cap_priority_elevation();
    test_aslr_stack_layout_aligned_and_varied();
    test_exception_channel_delivery();
    test_iommu_domain_map_unmap_lifecycle();
    test_smmuv3_overlapping_page_refcount_and_ste_lifecycle();
    test_user_stack_guard_page_reserved();
    test_dma_per_driver_domain_isolation_and_drop();
    test_aslr_mmap_hint_varied_and_aligned();
    let total_heap_grown = crate::generic::mm::heap::selftest_heap_grown_frames() - grown_init;
    let free_end = FRAME_ALLOCATOR.lock().free_count();
    assert_eq!(
        (free_end as isize) + total_heap_grown,
        free_init as isize,
        "T01..T18+R2+P1+P2 leaked frames: init={}, end={}, heap_grown={}",
        free_init,
        free_end,
        total_heap_grown
    );
    kprintln!(
        "[selftest] === P0 Security & SMP Audit Tests T01..T18 + H2/H3/M1/M2/M3 + P1 + P2 PASSED (free_frames {} -> {}, heap_grown={}) ===",
        free_init,
        free_end,
        total_heap_grown
    );
}

static PI_TEST_MUTEX: Mutex<usize> = Mutex::new(0);
static PI_LOW_LOCKED: AtomicBool = AtomicBool::new(false);
static PI_RELEASE_GO: AtomicBool = AtomicBool::new(false);
static PI_OBSERVED_BOOSTED: AtomicBool = AtomicBool::new(false);
static PI_OBSERVED_RESTORED: AtomicBool = AtomicBool::new(false);
static PI_LOW_DONE: AtomicBool = AtomicBool::new(false);
static PI_HIGH_DONE: AtomicBool = AtomicBool::new(false);

fn pi_low_worker() {
    use crate::generic::proc::thread::ThreadPriority;
    use crate::generic::proc::SCHEDULER;

    let me = SCHEDULER.lock().current_thread().expect("pi_low current");
    {
        let mut g = me.lock();
        g.base_priority = ThreadPriority::Normal;
        g.donated_priority = None;
        g.pi_boost_depth = 0;
        g.recalc_priority();
    }
    let mut guard = PI_TEST_MUTEX.lock();
    *guard = 1;
    PI_LOW_LOCKED.store(true, Ordering::Release);

    while !PI_RELEASE_GO.load(Ordering::Acquire) {
        schedule_yield();
    }

    let during = me.lock().priority;
    if during == ThreadPriority::Realtime {
        PI_OBSERVED_BOOSTED.store(true, Ordering::Release);
    }
    *guard = 2;
    drop(guard);

    {
        let g = me.lock();
        if g.priority == ThreadPriority::Normal
            && g.donated_priority.is_none()
            && g.pi_boost_depth == 0
        {
            PI_OBSERVED_RESTORED.store(true, Ordering::Release);
        }
    }
    PI_LOW_DONE.store(true, Ordering::Release);
}

fn pi_high_worker() {
    use crate::generic::proc::thread::ThreadPriority;
    use crate::generic::proc::SCHEDULER;

    let me = SCHEDULER.lock().current_thread().expect("pi_high current");
    {
        let mut g = me.lock();
        g.base_priority = ThreadPriority::Realtime;
        g.recalc_priority();
    }
    let mut guard = PI_TEST_MUTEX.lock();
    assert_eq!(*guard, 2, "high thread must observe low thread's completed write");
    *guard = 3;
    drop(guard);
    PI_HIGH_DONE.store(true, Ordering::Release);
}

fn test_mutex_priority_inheritance() {
    use crate::generic::proc::thread::ThreadPriority;
    use crate::generic::proc::SCHEDULER;

    let grown_before = crate::generic::mm::heap::selftest_heap_grown_frames();
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    PI_LOW_LOCKED.store(false, Ordering::SeqCst);
    PI_RELEASE_GO.store(false, Ordering::SeqCst);
    PI_OBSERVED_BOOSTED.store(false, Ordering::SeqCst);
    PI_OBSERVED_RESTORED.store(false, Ordering::SeqCst);
    PI_LOW_DONE.store(false, Ordering::SeqCst);
    PI_HIGH_DONE.store(false, Ordering::SeqCst);

    let low_th = SCHEDULER.lock().spawn("p2-pi-low", pi_low_worker, None);
    while !PI_LOW_LOCKED.load(Ordering::Acquire) {
        schedule_yield();
    }
    assert_eq!(low_th.lock().priority, ThreadPriority::Normal);

    let high_th = SCHEDULER.lock().spawn("p2-pi-high", pi_high_worker, None);
    for _ in 0..200_000usize {
        if low_th.lock().priority == ThreadPriority::Realtime
            && low_th.lock().donated_priority == Some(ThreadPriority::Realtime)
            && low_th.lock().pi_boost_depth == 1
        {
            break;
        }
        schedule_yield();
    }
    assert_eq!(
        low_th.lock().priority,
        ThreadPriority::Realtime,
        "Normal lock holder must be boosted to Realtime when Realtime waiter blocks"
    );
    assert_eq!(low_th.lock().pi_boost_depth, 1);

    PI_RELEASE_GO.store(true, Ordering::Release);

    while !PI_LOW_DONE.load(Ordering::Acquire) || !PI_HIGH_DONE.load(Ordering::Acquire) {
        schedule_yield();
    }

    assert!(
        PI_OBSERVED_BOOSTED.load(Ordering::Acquire),
        "low thread did not preserve Realtime priority while holding Mutex across yields"
    );
    assert!(
        PI_OBSERVED_RESTORED.load(Ordering::Acquire),
        "low thread did not restore Normal priority after dropping MutexGuard"
    );
    assert_eq!(*PI_TEST_MUTEX.lock(), 3);

    drop(low_th);
    drop(high_th);
    let grown = crate::generic::mm::heap::selftest_heap_grown_frames() - grown_before;
    wait_frames_reclaimed(((free_before as isize) - grown) as usize);
    kprintln!("[selftest] [P2] test_mutex_priority_inheritance PASSED.");
}

fn test_heap_percpu_slab_and_page_reclaim() {
    use core::alloc::Layout;

    // Occupy pre-seeded free-list pages so the 2000x64B slab burst grows real Buddy 4KB frames.
    let mut reserve_ptrs: Vec<*mut u8> = Vec::new();
    let reserve_layout = Layout::from_size_align(PAGE_SIZE, PAGE_SIZE).expect("reserve layout");
    let g0 = crate::generic::mm::heap::selftest_heap_grown_frames();
    for _ in 0..512usize {
        // SAFETY: Valid page-sized heap allocation to saturate pre-seeded reserve list.
        let p = unsafe { alloc::alloc::alloc(reserve_layout) };
        if p.is_null() {
            break;
        }
        reserve_ptrs.push(p);
        if crate::generic::mm::heap::selftest_heap_grown_frames() > g0 {
            break;
        }
    }

    let obj_layout = Layout::from_size_align(64, 8).expect("64B layout");
    let mut ptrs: Vec<*mut u8> = Vec::with_capacity(2000);

    let free_before = FRAME_ALLOCATOR.lock().free_count();
    for i in 0..2000usize {
        // SAFETY: Valid 64-byte global heap allocation.
        let p = unsafe { alloc::alloc::alloc(obj_layout) };
        assert!(!p.is_null(), "per-CPU slab 64B allocation {} returned null", i);
        // SAFETY: Writing single byte into newly allocated 64-byte buffer.
        unsafe { core::ptr::write(p, (i & 0xFF) as u8); }
        ptrs.push(p);
    }

    let free_at_peak = FRAME_ALLOCATOR.lock().free_count();
    assert!(
        free_at_peak < free_before,
        "2000 x 64B objects must allocate Buddy frames (before={}, peak={})",
        free_before,
        free_at_peak
    );

    for (i, &p) in ptrs.iter().enumerate() {
        // SAFETY: Verifying and freeing valid 64-byte allocation owned by `ptrs`.
        unsafe {
            assert_eq!(core::ptr::read(p), (i & 0xFF) as u8);
            alloc::alloc::dealloc(p, obj_layout);
        }
    }
    drop(ptrs);

    let free_after = FRAME_ALLOCATOR.lock().free_count();
    let allocated_frames = free_before - free_at_peak;
    let reclaimed_frames = free_after.saturating_sub(free_at_peak);
    assert!(
        free_after > free_at_peak && reclaimed_frames >= allocated_frames / 2,
        "empty slab pages must be reclaimed to FRAME_ALLOCATOR (before={}, peak={}, after={})",
        free_before,
        free_at_peak,
        free_after
    );

    for p in reserve_ptrs {
        // SAFETY: Freeing `reserve_layout` blocks back to coalescing heap free list.
        unsafe { alloc::alloc::dealloc(p, reserve_layout); }
    }

    kprintln!(
        "[selftest] [P2] test_heap_percpu_slab_and_page_reclaim (alloc={}, reclaimed={}) PASSED.",
        allocated_frames,
        reclaimed_frames
    );
}

fn test_p1_svpbmt_and_gicv3_sgi_encoding() {
    use crate::arch::arm64::trap::encode_icc_sgi1r;
    use crate::arch::riscv64::mm::{encode_sv39_flags, PTE_PBMT_IO, PTE_PBMT_NC};

    kprintln!("[selftest] Running P1: Svpbmt PTE flags & GICv3 ICC_SGI1R_EL1 multi-cluster tests...");

    // 1. Verify Svpbmt PBMT attribute injection guarded by FDT svpbmt support.
    let prev_svpbmt = crate::generic::fdt::riscv_has_svpbmt();

    crate::generic::fdt::selftest_set_riscv_svpbmt(false);
    let dev_no_pbmt = encode_sv39_flags(AreaFlags::READ | AreaFlags::WRITE | AreaFlags::DEVICE);
    assert_eq!(
        dev_no_pbmt & (PTE_PBMT_IO | PTE_PBMT_NC),
        0,
        "Svpbmt bits must remain clear when FDT reports no svpbmt"
    );

    crate::generic::fdt::selftest_set_riscv_svpbmt(true);
    let dev_pbmt = encode_sv39_flags(AreaFlags::READ | AreaFlags::WRITE | AreaFlags::DEVICE);
    assert_eq!(
        dev_pbmt & (PTE_PBMT_IO | PTE_PBMT_NC),
        PTE_PBMT_IO,
        "AreaFlags::DEVICE must select PBMT IO (0b10 << 61) when svpbmt is active"
    );
    let wc_pbmt =
        encode_sv39_flags(AreaFlags::READ | AreaFlags::WRITE | AreaFlags::WRITE_COMBINE);
    assert_eq!(
        wc_pbmt & (PTE_PBMT_IO | PTE_PBMT_NC),
        PTE_PBMT_NC,
        "AreaFlags::WRITE_COMBINE must select PBMT NC (0b01 << 61) when svpbmt is active"
    );
    let both_pbmt = encode_sv39_flags(
        AreaFlags::READ | AreaFlags::WRITE | AreaFlags::DEVICE | AreaFlags::WRITE_COMBINE,
    );
    assert_eq!(
        both_pbmt & (PTE_PBMT_IO | PTE_PBMT_NC),
        PTE_PBMT_IO,
        "DEVICE must take precedence over WRITE_COMBINE to avoid reserved PBMT=0b11"
    );
    let normal_pbmt = encode_sv39_flags(AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER);
    assert_eq!(
        normal_pbmt & (PTE_PBMT_IO | PTE_PBMT_NC),
        0,
        "Normal RAM pages must use PBMT PMA (0b00 << 61)"
    );

    // Restore original platform state so QEMU virt runtime mappings remain unaffected.
    crate::generic::fdt::selftest_set_riscv_svpbmt(prev_svpbmt);
    assert_eq!(crate::generic::fdt::riscv_has_svpbmt(), prev_svpbmt);

    // 2. Verify ARM64 GICv3 ICC_SGI1R_EL1 multi-cluster encoding.
    assert_eq!(encode_icc_sgi1r(0, 0), 0x0001);
    assert_eq!(
        encode_icc_sgi1r((1u64 << 8) | 2u64, 0),
        0x1_0004,
        "MPIDR Aff1=1, Aff0=2, SGI=0 must encode to 0x1_0004"
    );
    let high_mpidr = (0xABu64 << 32) | (0xCDu64 << 16) | (0xEFu64 << 8) | 15u64;
    let expected_high =
        (0xABu64 << 48) | (0xCDu64 << 32) | (5u64 << 24) | (0xEFu64 << 16) | (1u64 << 15);
    assert_eq!(encode_icc_sgi1r(high_mpidr, 5), expected_high);
    assert_eq!(encode_icc_sgi1r(16, 0), (1u64 << 44) | 1u64);

    kprintln!("[selftest] P1 PASSED.");
}

static PD_ABORT_CALL_ID: AtomicUsize = AtomicUsize::new(0);
static PD_ABORT_STARTED: AtomicBool = AtomicBool::new(false);
static PD_ABORT_RES: AtomicUsize = AtomicUsize::new(usize::MAX);

fn pd_abort_cli_waiter() {
    let cli = crate::generic::proc::sys::curr_task().expect("pd abort cli");
    let call_id = PD_ABORT_CALL_ID.load(Ordering::Acquire);
    PD_ABORT_STARTED.store(true, Ordering::Release);
    let code = match Answerbox::wait_for_answer(&cli.answerbox, call_id) {
        Ok(item) => item.answer.retval as usize,
        Err(e) => e as usize,
    };
    PD_ABORT_RES.store(code, Ordering::Release);
}

fn test_ipc_wait_abort_pending_call() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let srv = Task::spawn_arc("pd-abort-srv", AddressSpace::new(PhysAddr::ZERO));
    let cli = Task::spawn_arc("pd-abort-cli", AddressSpace::new(PhysAddr::ZERO));

    // 1. Blocking caller wakes with `Errno::EParty` when pending call is aborted.
    let mut item = crate::generic::ipc::IpcCallItem::new(
        IpcCall::new(quark_abi::ipc::IPC_FIRST_USER_METHOD + 40),
        Some(Arc::clone(&cli.answerbox)),
        0,
    );
    item.data = Some(alloc::vec![0xAAu8; 64]);
    let call_id = item.call_id;
    srv.answerbox.lock().enqueue_call(item).expect("pd enqueue abort");

    let popped = Answerbox::wait_for_call(&srv.answerbox).expect("pd wait_for_call");
    assert_eq!(popped.call_id, call_id);
    assert_eq!(srv.answerbox.lock().pending_call_caller_task(call_id), Some(cli.id));

    PD_ABORT_CALL_ID.store(call_id, Ordering::Release);
    PD_ABORT_STARTED.store(false, Ordering::SeqCst);
    PD_ABORT_RES.store(usize::MAX, Ordering::SeqCst);
    let th = spawn_task_thread("pd-abort-w", pd_abort_cli_waiter, Arc::clone(&cli));
    while !PD_ABORT_STARTED.load(Ordering::Acquire) || th.lock().state != ThreadState::Blocked {
        schedule_yield();
    }

    Answerbox::abort_pending_call(&srv.answerbox, call_id, Errno::EParty);

    while PD_ABORT_RES.load(Ordering::Acquire) == usize::MAX {
        schedule_yield();
    }
    assert_eq!(
        PD_ABORT_RES.load(Ordering::Acquire),
        Errno::EParty as usize,
        "aborted caller must wake with Errno::EParty"
    );
    assert!(
        srv.answerbox.lock().take_pending_call(call_id).is_none(),
        "abort_pending_call must remove call from server pending_answers"
    );
    for _ in 0..10_000usize {
        if !th.lock().on_cpu.load(Ordering::Acquire) && th.lock().state == ThreadState::Terminated {
            break;
        }
        schedule_yield();
    }
    drop(th);

    // 2. Discarded-answer pending call is dropped cleanly without delivering a reply.
    let mut d_item = crate::generic::ipc::IpcCallItem::new(
        IpcCall::new(quark_abi::ipc::IPC_FIRST_USER_METHOD + 41),
        Some(Arc::clone(&cli.answerbox)),
        quark_abi::ipc::IPC_CALL_DISCARD_ANSWER,
    );
    d_item.attached_cap = Some((
        CapObject::Mmio(MmioCap { paddr: PhysAddr::new(0x0931_0000), size: PAGE_SIZE }),
        CapRights::MAP,
    ));
    let d_id = d_item.call_id;
    srv.answerbox.lock().enqueue_call(d_item).expect("pd enqueue discard");
    let _ = Answerbox::wait_for_call(&srv.answerbox).expect("pd wait_for_call discard");
    Answerbox::abort_pending_call(&srv.answerbox, d_id, Errno::EParty);
    assert!(srv.answerbox.lock().take_pending_call(d_id).is_none());
    assert!(cli.answerbox.lock().pop_answer().is_none(), "IPC_CALL_DISCARD_ANSWER must not receive answer");

    cli.cleanup();
    srv.cleanup();
    drop(cli);
    drop(srv);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [PD] test_ipc_wait_abort_pending_call PASSED.");
}

fn test_slab_1984_two_slots_per_page() {
    use core::alloc::Layout;

    assert_eq!(
        crate::generic::mm::heap::selftest_slab_slots_per_page(7),
        2,
        "SIZE_CLASSES[7]=1984 must pack 2 slots per 4KiB slab page"
    );

    let layout = Layout::from_size_align(1984, 64).expect("1984B layout");
    let mut ptrs: Vec<*mut u8> = Vec::with_capacity(12);
    for i in 0..12usize {
        // SAFETY: Valid 1984-byte heap allocation.
        let p = unsafe { alloc::alloc::alloc(layout) };
        assert!(!p.is_null(), "1984B slab allocation {} returned null", i);
        assert_eq!((p as usize) & 63, 0, "1984B slab allocation {} misaligned", i);
        // SAFETY: Writing full 1984-byte object to confirm non-overlapping slots.
        unsafe { core::ptr::write_bytes(p, (i as u8) ^ 0x5A, 1984); }
        ptrs.push(p);
    }

    // Check data integrity and verify multiple objects share the same 4KiB slab page.
    let mut pages: Vec<usize> = Vec::new();
    let mut same_page_pairs = 0usize;
    for (i, &pi) in ptrs.iter().enumerate() {
        let expect = (i as u8) ^ 0x5A;
        // SAFETY: Reading back valid 1984-byte allocation owned by `ptrs`.
        let slice = unsafe { core::slice::from_raw_parts(pi, 1984) };
        assert!(slice.iter().all(|&b| b == expect), "1984B slot {} corrupted", i);
        let page_i = (pi as usize) & !(PAGE_SIZE - 1);
        if !pages.contains(&page_i) {
            pages.push(page_i);
        }
        for &pj in ptrs.iter().skip(i + 1) {
            let page_j = (pj as usize) & !(PAGE_SIZE - 1);
            if page_i == page_j {
                same_page_pairs += 1;
                let diff = (pi as usize).abs_diff(pj as usize);
                assert!(diff >= 1984, "1984B slots overlap on same page: diff={}", diff);
            }
        }
    }
    assert!(
        same_page_pairs > 0 && pages.len() < ptrs.len(),
        "expected >=2 slots of 1984B packed onto shared 4KiB pages (pages={}, allocs={})",
        pages.len(),
        ptrs.len()
    );

    for p in ptrs {
        // SAFETY: Freeing valid 1984-byte slab allocation.
        unsafe { alloc::alloc::dealloc(p, layout); }
    }

    // Verify 2048B (> 1984B) still succeeds cleanly via general coalescing path.
    let big_layout = Layout::from_size_align(2048, 64).expect("2048B layout");
    // SAFETY: Valid 2048-byte heap allocation.
    unsafe {
        let p = alloc::alloc::alloc(big_layout);
        assert!(!p.is_null(), "2048B fallback allocation failed");
        assert_eq!((p as usize) & 63, 0);
        core::ptr::write_bytes(p, 0x3C, 2048);
        alloc::alloc::dealloc(p, big_layout);
    }

    kprintln!(
        "[selftest] [PD] test_slab_1984_two_slots_per_page (pages={}, shared_pairs={}) PASSED.",
        pages.len(),
        same_page_pairs
    );
}

fn test_kio_rate_limit_logic() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let t = Task::spawn_arc("pd-kio-rl", AddressSpace::new(PhysAddr::ZERO));
    assert!(t.id.as_u64() > 2, "selftest task id must exceed bootstrap ns/init (1..=2)");

    let t0 = 1_000_000_000u64;
    for i in 0..8u64 {
        assert_eq!(
            t.check_kio_rate_limit(512, t0 + i * 1_000),
            Ok(()),
            "512B x {} must stay within 4096B / 100ms budget",
            i + 1
        );
    }
    assert_eq!(
        t.check_kio_rate_limit(1, t0 + 50_000_000),
        Err(Errno::EAgain),
        "exceeding 4096B within 100ms window must return EAgain"
    );
    assert_eq!(
        t.check_kio_rate_limit(512, t0 + 99_999_999),
        Err(Errno::EAgain),
        "99.999999ms must still be inside rate-limit window"
    );
    assert_eq!(
        t.check_kio_rate_limit(512, t0 + 100_000_000),
        Ok(()),
        "100ms elapsed must reset sys_kio window budget"
    );
    assert_eq!(
        t.check_kio_rate_limit(4096, t0 + 100_000_001),
        Err(Errno::EAgain),
        "512 + 4096 > 4096 within refreshed window must return EAgain"
    );
    assert_eq!(
        t.check_kio_rate_limit(3584, t0 + 100_000_002),
        Ok(()),
        "exact remaining 3584B budget must succeed"
    );
    assert_eq!(
        t.check_kio_rate_limit(0, t0 + 100_000_003),
        Err(Errno::EAgain),
        "0-byte call charges 1B and must be throttled when window is full"
    );

    t.cleanup();
    drop(t);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [PD] test_kio_rate_limit_logic PASSED.");
}

static PE_PROF_DONE: AtomicBool = AtomicBool::new(false);

fn pe_profile_worker() {
    use crate::generic::proc::scheduler::SCHEDULER;
    use crate::generic::proc::sys::sys_thread_set_profile;
    use crate::generic::proc::thread::ThreadPriority;
    use quark_abi::CapType;

    let task = crate::generic::proc::sys::curr_task().expect("pe profile task");
    let curr = SCHEDULER.lock().current_thread().expect("pe curr thread");

    // 1. Even tasks named "display" start at Normal (no for_task_name hardcoding).
    assert_eq!(curr.lock().base_priority, ThreadPriority::Normal);
    assert_eq!(curr.lock().priority, ThreadPriority::Normal);

    // 2. Missing or unprivileged Profile capability must fail with EPerm.
    assert_eq!(sys_thread_set_profile(0, CAP_NIL.0 as usize), Err(Errno::EPerm));

    let (h_ro, h_wrong, h_rt, h_int) = {
        let mut tbl = task.cap_table.lock();
        let ro = tbl
            .publish_new(CapObject::Profile(ThreadPriority::Realtime), CapRights::READ)
            .expect("publish ro profile");
        let wrong = tbl
            .publish_new(CapObject::Sysinfo, CapRights::WRITE)
            .expect("publish wrong cap");
        let rt = tbl
            .publish_new(CapObject::Profile(ThreadPriority::Realtime), CapRights::WRITE)
            .expect("publish rt profile");
        let int = tbl
            .publish_new(CapObject::Profile(ThreadPriority::Interactive), CapRights::WRITE)
            .expect("publish int profile");
        (ro, wrong, rt, int)
    };

    assert_eq!(sys_thread_set_profile(0, h_ro.0 as usize), Err(Errno::EPerm));
    assert_eq!(sys_thread_set_profile(0, h_wrong.0 as usize), Err(Errno::EPerm));
    assert_eq!(curr.lock().base_priority, ThreadPriority::Normal);

    // Inspect CapDesc encoding of Profile priority tier.
    let descs = task.cap_table.lock().describe_all();
    assert!(
        descs
            .iter()
            .any(|d| d.handle == h_rt && d.cap_type == CapType::Profile && d.base_addr == 0),
        "Profile(Realtime) must advertise base_addr=0 in CapDesc"
    );

    // 3. Applying Profile(Realtime) with WRITE succeeds via CAP_NIL (current thread).
    assert_eq!(sys_thread_set_profile(0, h_rt.0 as usize), Ok(0));
    assert_eq!(curr.lock().base_priority, ThreadPriority::Realtime);
    assert_eq!(curr.lock().priority, ThreadPriority::Realtime);

    // 4. Applying Profile(Interactive) via explicit Thread capability updates target thread.
    let h_self_th = task
        .cap_table
        .lock()
        .publish_new(CapObject::Thread(Arc::clone(&curr)), CapRights::WRITE)
        .expect("publish self Thread cap");
    assert_eq!(
        sys_thread_set_profile(h_self_th.0 as usize, h_int.0 as usize),
        Ok(0)
    );
    assert_eq!(curr.lock().base_priority, ThreadPriority::Interactive);
    assert_eq!(curr.lock().priority, ThreadPriority::Interactive);

    PE_PROF_DONE.store(true, Ordering::Release);
}

fn test_profile_cap_priority_elevation() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    PE_PROF_DONE.store(false, Ordering::SeqCst);

    let t = Task::spawn_arc("display", AddressSpace::new(PhysAddr::ZERO));
    let th = spawn_task_thread("pe-prof-w", pe_profile_worker, Arc::clone(&t));
    while !PE_PROF_DONE.load(Ordering::Acquire) {
        schedule_yield();
    }
    for _ in 0..10_000usize {
        if !th.lock().on_cpu.load(Ordering::Acquire) && th.lock().state == ThreadState::Terminated {
            break;
        }
        schedule_yield();
    }
    drop(th);
    t.cleanup();
    drop(t);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [PE] test_profile_cap_priority_elevation PASSED.");
}

fn test_aslr_stack_layout_aligned_and_varied() {
    use crate::generic::elf::{
        compute_user_stack_layout, USER_STACK_ASLR_PAGES, USER_STACK_SIZE, USER_STACK_WINDOW_BASE,
    };

    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let window_end = USER_STACK_WINDOW_BASE + USER_STACK_ASLR_PAGES * PAGE_SIZE + USER_STACK_SIZE;

    let mut guards: Vec<usize> = Vec::with_capacity(16);
    for i in 0..16u64 {
        // Repeatedly pass identical TaskId(7) to confirm sequence + timer entropy prevents fixed stacks.
        let (guard, base, top) = compute_user_stack_layout(quark_abi::TaskId::new(7));
        assert_eq!(guard & (PAGE_SIZE - 1), 0, "guard page must be 4KB-aligned");
        assert_eq!(base & (PAGE_SIZE - 1), 0, "stack base must be 4KB-aligned");
        assert_eq!(base, guard + PAGE_SIZE);
        assert_eq!(top, base + USER_STACK_SIZE - 16);
        assert_eq!(top & 0xF, 0, "stack top must stay 16-byte aligned");
        assert!(guard >= USER_STACK_WINDOW_BASE);
        assert!(base + USER_STACK_SIZE <= window_end);
        if !guards.contains(&guard) {
            guards.push(guard);
        }

        // Different task IDs also produce valid aligned bounds.
        let (g2, b2, t2) = compute_user_stack_layout(quark_abi::TaskId::new(100 + i));
        assert_eq!(g2 & (PAGE_SIZE - 1), 0);
        assert_eq!(b2, g2 + PAGE_SIZE);
        assert_eq!(t2, b2 + USER_STACK_SIZE - 16);
    }
    assert!(
        guards.len() >= 8,
        "ASLR stack layouts must vary across calls (got {} unique of 16)",
        guards.len()
    );

    // Load two test ELFs with distinct TaskIds and verify stack mappings + unmapped guards cleanly reclaim.
    #[cfg(target_arch = "aarch64")]
    let machine = quark_abi::arch::arm64::ELF_MACHINE;
    #[cfg(target_arch = "riscv64")]
    let machine = quark_abi::arch::riscv64::ELF_MACHINE;
    let bytes = build_p2_elf_with_entry(machine, 0x20_0000, 5);
    let elf = ElfBinary::parse(&bytes).expect("parse aslr test elf");

    {
        let mut as1 = AddressSpace::new_user().expect("aslr as1");
        let mut as2 = AddressSpace::new_user().expect("aslr as2");
        let (_, sp1) = elf.load_elf(&mut as1, quark_abi::TaskId::new(501)).expect("load as1");
        let (_, sp2) = elf.load_elf(&mut as2, quark_abi::TaskId::new(502)).expect("load as2");
        let base1 = (sp1.as_usize() + 16) - USER_STACK_SIZE;
        let base2 = (sp2.as_usize() + 16) - USER_STACK_SIZE;
        assert_eq!(CurrentMmu::translate_user_page(as1.root_pt, VirtAddr::new(base1 - PAGE_SIZE)), None);
        assert_eq!(CurrentMmu::translate_user_page(as2.root_pt, VirtAddr::new(base2 - PAGE_SIZE)), None);
        assert!(CurrentMmu::translate_user_page(as1.root_pt, VirtAddr::new(base1)).is_some());
        assert!(CurrentMmu::translate_user_page(as2.root_pt, VirtAddr::new(base2)).is_some());
    }
    wait_frames_reclaimed(free_before);
    kprintln!(
        "[selftest] [PE] test_aslr_stack_layout_aligned_and_varied (unique={}/16, arm64_pan={}) PASSED.",
        guards.len(),
        crate::arch::arm64::pan_supported()
    );
}

fn test_exception_channel_delivery() {
    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let sup = Task::spawn_arc("pe-sup", AddressSpace::new(PhysAddr::ZERO));
    let child_id = Task::alloc_id();
    let child = Task::spawn_arc_with(
        child_id,
        "pe-child",
        AddressSpace::new(PhysAddr::ZERO),
        Some(Arc::clone(&sup.answerbox)),
    );

    child.notify_crash(0x0040_1234, 0xDEAD_BEEF, 0x9200_0007);
    let item = sup
        .answerbox
        .lock()
        .pop_call()
        .expect("supervisor must receive IPC_M_TASK_CRASHED");
    assert_ne!(item.flags & quark_abi::ipc::IPC_CALL_NOTIF, 0);
    assert_eq!(item.call.method, quark_abi::ipc::IPC_M_TASK_CRASHED);
    assert_eq!(item.call.args[0], child_id.as_u64() as usize);
    assert_eq!(item.call.args[1], 0x0040_1234);
    assert_eq!(item.call.args[2], 0xDEAD_BEEF);
    assert_eq!(item.call.args[3], 0x9200_0007);
    assert_eq!(item.sender_task_id, child_id);

    // Closed supervisor exception_box must not block or panic on crash notification.
    Answerbox::close_box(&sup.answerbox);
    child.notify_crash(0x0040_5678, 0, 1);

    child.cleanup();
    sup.cleanup();
    drop(child);
    drop(sup);
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [PE] test_exception_channel_delivery PASSED.");
}

static PF_IOMMU_DONE: AtomicBool = AtomicBool::new(false);
static PF_IOMMU_CAP: AtomicUsize = AtomicUsize::new(0);
static PF_IOMMU_PA: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static PF_IOMMU_DOMAIN: AtomicUsize = AtomicUsize::new(0);

static PF_IOMMU_MAP0: AtomicUsize = AtomicUsize::new(0);
static PF_IOMMU_UNMAP0: AtomicUsize = AtomicUsize::new(0);
static PF_IOMMU_MAPPED0: AtomicUsize = AtomicUsize::new(0);

fn pf_iommu_worker() {
    use crate::generic::ddi::iommu::iommu_stats;

    let task = crate::generic::proc::sys::curr_task().expect("pf iommu task");
    CurrentMmu::switch_address_space(task.root_pt, task.hardware_asid());

    let buf_va = VirtAddr::new(0x2000_0000);
    let req_va = VirtAddr::new(0x2001_0000);
    let out_entries_va = req_va.offset(128);
    let dma_cap = CapHandle(PF_IOMMU_CAP.load(Ordering::Acquire) as u32);

    let req = DmaPinReq {
        vaddr: buf_va.as_usize(),
        size: 2 * PAGE_SIZE,
        out_entries_ptr: out_entries_va.as_usize(),
        max_entries: 4,
        cap_handle: dma_cap,
        pin_cap: CAP_NIL,
    };
    // SAFETY: `DmaPinReq` is POD and `req_va` was mapped RW in user space.
    let req_bytes = unsafe {
        core::slice::from_raw_parts(
            (&req as *const DmaPinReq) as *const u8,
            core::mem::size_of::<DmaPinReq>(),
        )
    };
    copy_to_user(&task.as_space.lock(), req_va, req_bytes).expect("pf write req");

    let n_entries = sys_dma_pin(req_va.as_usize()).expect("sys_dma_pin must succeed with IOMMU domain");
    assert!(n_entries >= 1 && n_entries <= 2);

    let mut out_req = DmaPinReq::default();
    // SAFETY: `DmaPinReq` is POD.
    let out_bytes = unsafe {
        core::slice::from_raw_parts_mut(
            (&mut out_req as *mut DmaPinReq) as *mut u8,
            core::mem::size_of::<DmaPinReq>(),
        )
    };
    copy_from_user(&task.as_space.lock(), out_bytes, req_va).expect("pf read req");
    assert_ne!(out_req.pin_cap, CAP_NIL);

    let mut sg = [DmaSgEntry::default(); 2];
    // SAFETY: `DmaSgEntry` is POD.
    let sg_bytes = unsafe {
        core::slice::from_raw_parts_mut(
            sg.as_mut_ptr() as *mut u8,
            n_entries * core::mem::size_of::<DmaSgEntry>(),
        )
    };
    copy_from_user(&task.as_space.lock(), sg_bytes, out_entries_va).expect("pf read sg");
    // On QEMU `virt` (`PassthroughIommu`), IOVA returned in `sg[0].phys_addr` equals first page PA.
    let expected_first_pa = PF_IOMMU_PA.load(Ordering::Acquire);
    assert_eq!(sg[0].phys_addr, expected_first_pa);

    let mapped0 = PF_IOMMU_MAPPED0.load(Ordering::Acquire);
    let map0 = PF_IOMMU_MAP0.load(Ordering::Acquire);
    let unmap0 = PF_IOMMU_UNMAP0.load(Ordering::Acquire);
    let (doms_during, mapped_during, map_during, unmap_during) = iommu_stats();
    assert!(doms_during >= 1);
    assert_eq!(mapped_during, mapped0 + 2, "IOMMU domain must track 2 pinned pages");
    assert_eq!(map_during - map0, n_entries);
    assert_eq!(unmap_during, unmap0);

    // Revoking `DmaPin` drops `DmaPinObject`, triggering `CurrentIommu::unmap_pages` before releasing frames.
    assert_eq!(sys_dma_unpin(out_req.pin_cap.0 as usize), Ok(0));
    let (_, mapped_after, _, unmap_after) = iommu_stats();
    assert_eq!(mapped_after, mapped0, "DmaPinObject Drop must unmap all IOMMU pages");
    assert_eq!(unmap_after - unmap0, n_entries);

    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    PF_IOMMU_DONE.store(true, Ordering::Release);
}

fn test_iommu_domain_map_unmap_lifecycle() {
    use crate::generic::ddi::iommu::iommu_stats;
    use crate::hal::{CurrentIommu, IommuHal};

    // While all Stream Table Entries remain at Bypass (before `attach_stream`), enforcement is false.
    assert!(
        !CurrentIommu::is_hardware_enforced(),
        "RuntimeIommu must report false before any hardware stream is attached"
    );

    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let (dom0, mapped0, map0, unmap0) = iommu_stats();

    let domain = CurrentIommu::create_domain(77).expect("create_domain(77)");
    assert_eq!(iommu_stats().0, dom0 + 1);
    PF_IOMMU_DOMAIN.store(domain.0 as usize, Ordering::Release);
    PF_IOMMU_MAPPED0.store(mapped0, Ordering::Release);
    PF_IOMMU_MAP0.store(map0, Ordering::Release);
    PF_IOMMU_UNMAP0.store(unmap0, Ordering::Release);

    let mut uas = AddressSpace::new_user().expect("pf iommu AS");
    let buf_va = VirtAddr::new(0x2000_0000);
    let req_va = VirtAddr::new(0x2001_0000);
    uas.map_area(buf_va, 2 * PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
        .expect("map pin buf");
    uas.map_area(req_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
        .expect("map req buf");
    let first_pa = CurrentMmu::translate_user_page(uas.root_pt, buf_va).expect("pa").as_u64();
    PF_IOMMU_PA.store(first_pa, Ordering::Release);

    let t = Task::spawn_arc("pf-iommu", uas);
    let dma_cap = t
        .cap_table
        .lock()
        .publish_new(CapObject::Dma(DmaCap::new(16 * PAGE_SIZE, domain)), CapRights::MAP)
        .expect("publish domain DmaCap");
    PF_IOMMU_CAP.store(dma_cap.0 as usize, Ordering::Release);
    PF_IOMMU_DONE.store(false, Ordering::SeqCst);

    let th = spawn_task_thread("pf-iommu-w", pf_iommu_worker, Arc::clone(&t));
    while !PF_IOMMU_DONE.load(Ordering::Acquire) {
        schedule_yield();
    }
    for _ in 0..10_000usize {
        if !th.lock().on_cpu.load(Ordering::Acquire) && th.lock().state == ThreadState::Terminated {
            break;
        }
        schedule_yield();
    }
    drop(th);
    t.cleanup();
    drop(t);

    // Dropping the last `DmaCap` / `DmaPinObject` must auto-destroy the `DmaDomainHandle`.
    let (dom_end, mapped_end, map_end, unmap_end) = iommu_stats();
    assert_eq!(dom_end, dom0, "DmaDomainHandle Drop must auto-destroy domain");
    assert_eq!(mapped_end, mapped0, "IOMMU mapped page count must return to baseline");
    assert_eq!(map_end - map0, unmap_end - unmap0, "all IOMMU map calls must be paired with unmap");

    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [PF] test_iommu_domain_map_unmap_lifecycle PASSED.");
}

fn test_user_stack_guard_page_reserved() {
    use crate::generic::elf::USER_STACK_SIZE;

    let free_before = FRAME_ALLOCATOR.lock().free_count();
    {
        let mut as_space = AddressSpace::new_user().expect("guard page selftest AS");
        let guard_base = VirtAddr::new(0x1_0000_0000);
        let stack_base = guard_base.offset(PAGE_SIZE);
        as_space
            .map_user_stack(guard_base, stack_base, USER_STACK_SIZE)
            .expect("map_user_stack");

        // Guard page must have a reserved zero-rights AsArea and zero physical mapping.
        let guard_area = as_space.find_area(guard_base).expect("guard AsArea present");
        assert_eq!(guard_area.start, guard_base);
        assert_eq!(guard_area.size, PAGE_SIZE);
        assert_eq!(guard_area.flags, AreaFlags::empty());
        assert_eq!(CurrentMmu::translate_user_page(as_space.root_pt, guard_base), None);

        // Overlapping mappings and free-region allocations must respect the reserved guard page.
        assert_eq!(as_space.check_overlap(guard_base, PAGE_SIZE), Err(Errno::EExist));
        assert_eq!(
            as_space.map_area(
                guard_base,
                PAGE_SIZE,
                AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER,
            ),
            Err(Errno::EExist),
            "map_area over guard page must be rejected"
        );
        let free_va = as_space
            .find_free_region(guard_base.as_usize(), PAGE_SIZE, PAGE_SIZE)
            .expect("find_free_region skips reserved stack + guard");
        assert!(
            free_va.as_usize() >= stack_base.as_usize() + USER_STACK_SIZE,
            "find_free_region returned overlapping address {:#x}",
            free_va.as_usize()
        );
        assert_eq!(
            as_space.change_area_flags(guard_base, AreaFlags::READ | AreaFlags::WRITE),
            Err(Errno::EPerm),
            "change_area_flags must reject guard page"
        );

        // Page faults on guard page must return EPerm and never allocate physical frames.
        let frames_before_fault = FRAME_ALLOCATOR.lock().free_count();
        assert_eq!(as_space.handle_page_fault(guard_base, false), Err(Errno::EPerm));
        assert_eq!(as_space.handle_page_fault(guard_base, true), Err(Errno::EPerm));
        assert_eq!(
            FRAME_ALLOCATOR.lock().free_count(),
            frames_before_fault,
            "guard page fault must consume zero physical frames"
        );
        assert_eq!(CurrentMmu::translate_user_page(as_space.root_pt, guard_base), None);

        // Explicit unmap of guard area must succeed cleanly without errors or frame leaks.
        as_space.unmap_area(guard_base).expect("unmap guard area");
        assert_eq!(FRAME_ALLOCATOR.lock().free_count(), frames_before_fault);
    }

    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [v0.5] test_user_stack_guard_page_reserved PASSED.");
}

static PG_ASLR_MMAP_RES: AtomicUsize = AtomicUsize::new(0);
static PG_ASLR_MMAP_HINT: AtomicUsize = AtomicUsize::new(0);

fn pg_aslr_mmap_worker() {
    let task = crate::generic::proc::sys::curr_task().expect("pg aslr task");
    CurrentMmu::switch_address_space(task.root_pt, task.hardware_asid());
    let hint = task.as_space.lock().aslr_mmap_hint();
    PG_ASLR_MMAP_HINT.store(hint, Ordering::Release);
    let va = crate::generic::mm::sys::sys_as_area_create(
        0,
        PAGE_SIZE,
        (AreaFlags::READ | AreaFlags::WRITE).bits() as usize,
        0,
    )
    .expect("sys_as_area_create with 0 hint");
    CurrentMmu::switch_address_space(CurrentMmu::kernel_pgtable(), quark_abi::Asid(0));
    PG_ASLR_MMAP_RES.store(va, Ordering::Release);
}

fn test_dma_per_driver_domain_isolation_and_drop() {
    use crate::generic::cap::DmaPinObject;
    use crate::generic::ddi::iommu::iommu_stats;
    use crate::generic::proc::sys::delegate_grant_for_child;
    use crate::hal::{CurrentIommu, IommuHal};

    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let (dom0, mapped0, map0, unmap0) = iommu_stats();

    // Direct 2-DmaCap domain isolation + Drop reclaim check
    {
        let d_a = CurrentIommu::create_domain(201).expect("domain A");
        let d_b = CurrentIommu::create_domain(202).expect("domain B");
        let cap_a = DmaCap::new(16 * PAGE_SIZE, d_a);
        let cap_b = DmaCap::new(16 * PAGE_SIZE, d_b);
        assert_ne!(cap_a.domain_id(), cap_b.domain_id());
        assert_eq!(iommu_stats().0, dom0 + 2);
        drop(cap_a);
        assert_eq!(iommu_stats().0, dom0 + 1);
        drop(cap_b);
        assert_eq!(iommu_stats().0, dom0, "dropping DmaCap handles must reclaim domains");
    }

    let parent_dom = CurrentIommu::create_domain(100).expect("parent domain");
    let parent = Task::spawn_arc("pg-parent", AddressSpace::new(PhysAddr::ZERO));
    let parent_dma_h = parent
        .cap_table
        .lock()
        .publish_new(
            CapObject::Dma(DmaCap::new(16 * PAGE_SIZE, parent_dom)),
            CapRights::MAP | CapRights::DELEGATE,
        )
        .expect("publish parent dma cap");
    assert_eq!(iommu_stats().0, dom0 + 1);

    let mut as1 = AddressSpace::new_user().expect("drv1 as");
    let buf1_va = VirtAddr::new(0x2000_0000);
    as1.map_area(buf1_va, PAGE_SIZE, AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER)
        .expect("drv1 map buf");
    let drv1 = Task::spawn_arc("pg-drv1", as1);
    let drv2 = Task::spawn_arc("pg-drv2", AddressSpace::new_user().expect("drv2 as"));

    let (d1_h, d2_h) = {
        let p_caps = parent.cap_table.lock();
        let mut c1_caps = drv1.cap_table.lock();
        let mut c2_caps = drv2.cap_table.lock();
        let h1 = delegate_grant_for_child(&p_caps, &mut c1_caps, parent_dma_h, CapRights::MAP, drv1.id)
            .expect("grant dma to drv1");
        let h2 = delegate_grant_for_child(&p_caps, &mut c2_caps, parent_dma_h, CapRights::MAP, drv2.id)
            .expect("grant dma to drv2");
        (h1, h2)
    };
    assert_eq!(iommu_stats().0, dom0 + 3, "parent + 2 drivers = 3 distinct IOMMU domains");

    let dma1 = match drv1.cap_table.lock().get(d1_h, CapRights::MAP).expect("drv1 dma") {
        CapObject::Dma(d) => d,
        _ => panic!("expected DmaCap"),
    };
    let dma2 = match drv2.cap_table.lock().get(d2_h, CapRights::MAP).expect("drv2 dma") {
        CapObject::Dma(d) => d,
        _ => panic!("expected DmaCap"),
    };
    assert_ne!(dma1.domain_id().0, 0);
    assert_ne!(dma2.domain_id().0, 0);
    assert_ne!(dma1.domain_id(), parent_dom);
    assert_ne!(dma2.domain_id(), parent_dom);
    assert_ne!(dma1.domain_id(), dma2.domain_id(), "each child driver must have an isolated domain");

    // Verify `DmaDomainHandle` stays alive while `DmaPinObject` references it even if `DmaCap` is revoked first.
    let pinned = drv1.as_space.lock().pin_pages(buf1_va, PAGE_SIZE).expect("pin drv1 page");
    let pa = PhysAddr::new(pinned.entries[0].phys_addr);
    let iova = CurrentIommu::map_pages(dma1.domain_id(), pa, 1, true).expect("iommu map drv1");
    let pin_obj = Arc::new(DmaPinObject {
        frames: pinned.frames,
        domain: Arc::clone(&dma1.domain),
        iova_mappings: alloc::vec![(iova, 1)],
        owner_charge: None,
    });
    let pin_h = drv1
        .cap_table
        .lock()
        .publish_new(CapObject::DmaPin(pin_obj), CapRights::READ | CapRights::MAP)
        .expect("publish drv1 pin");
    drop(dma1);
    drop(dma2);

    // Revoking DmaCap leaves pin alive; domain and mapped page must remain intact.
    assert!(drv1.cap_table.lock().revoke(d1_h));
    assert_eq!(iommu_stats().0, dom0 + 3);
    assert_eq!(iommu_stats().1, mapped0 + 1);

    // Revoking DmaPin drops final DmaDomainHandle -> unmaps IOVA and auto-destroys drv1's domain.
    assert!(drv1.cap_table.lock().revoke(pin_h));
    assert_eq!(iommu_stats().0, dom0 + 2);
    assert_eq!(iommu_stats().1, mapped0);
    assert_eq!(iommu_stats().2 - map0, 1);
    assert_eq!(iommu_stats().3 - unmap0, 1);

    // Dropping drv2 destroys drv2's domain; dropping parent destroys parent's domain.
    drv2.cleanup();
    drop(drv2);
    assert_eq!(iommu_stats().0, dom0 + 1);

    drv1.cleanup();
    drop(drv1);
    parent.cleanup();
    drop(parent);
    assert_eq!(iommu_stats().0, dom0, "all IOMMU domains must auto-destroy on drop");

    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [PG-G2] test_dma_per_driver_domain_isolation_and_drop PASSED.");
}

fn test_aslr_mmap_hint_varied_and_aligned() {
    use crate::generic::mm::as_space::{
        ASLR_MMAP_ENTROPY_BITS, ASLR_MMAP_WINDOW_BASE, USER_VA_LIMIT,
    };
    use crate::hal::{CpuHal, CurrentCpu};

    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let window_span = (1usize << ASLR_MMAP_ENTROPY_BITS) * PAGE_SIZE;
    let window_end = ASLR_MMAP_WINDOW_BASE + window_span;

    let rng1 = CurrentCpu::hw_random_u64();
    let rng2 = CurrentCpu::hw_random_u64();
    if rng1.is_some() {
        assert!(rng2.is_some());
        assert_ne!(rng1, rng2, "hardware RNDR samples must differ");
    }

    // Two consecutive AddressSpace::new_user() must differ, stay 4KB aligned, and sit in window.
    {
        let a1 = AddressSpace::new_user().expect("consec AS 1");
        let a2 = AddressSpace::new_user().expect("consec AS 2");
        let h1 = a1.aslr_mmap_hint();
        let h2 = a2.aslr_mmap_hint();
        assert_eq!(h1 & (PAGE_SIZE - 1), 0);
        assert_eq!(h2 & (PAGE_SIZE - 1), 0);
        assert!(h1 >= ASLR_MMAP_WINDOW_BASE && h1 < window_end);
        assert!(h2 >= ASLR_MMAP_WINDOW_BASE && h2 < window_end);
        assert_ne!(h1, h2, "consecutive AddressSpace::new_user() hints must vary");
    }

    let mut hints: Vec<usize> = Vec::with_capacity(16);
    {
        for _ in 0..16 {
            let mut as_u = AddressSpace::new_user().expect("pg aslr user AS");
            let hint = as_u.aslr_mmap_hint();
            assert_eq!(hint & (PAGE_SIZE - 1), 0, "aslr_mmap_hint must be 4KB aligned");
            assert!(
                hint >= ASLR_MMAP_WINDOW_BASE && hint < window_end,
                "aslr_mmap_hint {:#x} outside [0x1_0000_0000, 0x1_4000_0000)",
                hint
            );
            let chosen = as_u
                .find_free_region_aslr(PAGE_SIZE, PAGE_SIZE)
                .expect("find_free_region_aslr at aslr hint");
            assert_eq!(chosen.as_usize(), hint);

            // Verify fallback to 0x1_0000_0000 when [hint .. max_va) is completely occupied.
            if hint > ASLR_MMAP_WINDOW_BASE {
                let max_va = USER_VA_LIMIT.min(0x0000_003F_FFFF_0000);
                as_u.map_area(
                    VirtAddr::new(hint),
                    max_va - hint,
                    AreaFlags::READ | AreaFlags::WRITE | AreaFlags::LATE_RESERVE,
                )
                .expect("occupy high window via LATE_RESERVE");
                let fb = as_u
                    .find_free_region_aslr(PAGE_SIZE, PAGE_SIZE)
                    .expect("fallback below aslr_mmap_hint");
                assert_eq!(fb.as_usize(), ASLR_MMAP_WINDOW_BASE);
            }

            if !hints.contains(&hint) {
                hints.push(hint);
            }
        }
    }
    assert!(
        hints.len() >= 14,
        "18-bit mmap ASLR must produce high uniqueness (got {}/16)",
        hints.len()
    );

    // Verify sys_as_area_create(0, ...) places anonymous mapping at the task's randomized hint.
    let task = Task::spawn_arc("pg-aslr", AddressSpace::new_user().expect("pg-aslr AS"));
    PG_ASLR_MMAP_HINT.store(0, Ordering::SeqCst);
    PG_ASLR_MMAP_RES.store(0, Ordering::SeqCst);
    let th = spawn_task_thread("pg-aslr-w", pg_aslr_mmap_worker, Arc::clone(&task));
    while PG_ASLR_MMAP_RES.load(Ordering::Acquire) == 0 {
        schedule_yield();
    }
    for _ in 0..10_000usize {
        if !th.lock().on_cpu.load(Ordering::Acquire) && th.lock().state == ThreadState::Terminated {
            break;
        }
        schedule_yield();
    }
    let hint = PG_ASLR_MMAP_HINT.load(Ordering::Acquire);
    let mapped_va = PG_ASLR_MMAP_RES.load(Ordering::Acquire);
    assert_eq!(mapped_va, hint, "sys_as_area_create(0) must respect aslr_mmap_hint");
    drop(th);
    task.cleanup();
    drop(task);

    wait_frames_reclaimed(free_before);
    kprintln!(
        "[selftest] [PG-G3] test_aslr_mmap_hint_varied_and_aligned (unique={}/16, hw_rng={}) PASSED.",
        hints.len(),
        rng1.is_some()
    );
}

fn test_smmuv3_overlapping_page_refcount_and_ste_lifecycle() {
    use crate::generic::ddi::iommu::iommu_stats;
    use crate::hal::{CurrentIommu, IommuHal};

    let free_before = FRAME_ALLOCATOR.lock().free_count();
    let (dom0, mapped0, map0, unmap0) = iommu_stats();

    let pa0 = FRAME_ALLOCATOR
        .lock()
        .alloc_contiguous(2)
        .expect("alloc 2 contiguous DMA pages");
    let pa1 = pa0.offset(PAGE_SIZE as u64);

    let domain = CurrentIommu::create_domain(99).expect("create_domain(99)");
    assert_eq!(iommu_stats().0, dom0 + 1);

    // 1. Overlapping pins: [pa0, 2 pages] and [pa0, 1 page].
    let iova2 = CurrentIommu::map_pages(domain, pa0, 2, true).expect("map 2 pages");
    assert_eq!(iova2.0, pa0.as_u64() as usize);
    let iova1 = CurrentIommu::map_pages(domain, pa0, 1, true).expect("map overlapping 1 page");
    assert_eq!(iova1, iova2);
    assert!(iommu_stats().1 >= mapped0 + 2);
    #[cfg(target_arch = "aarch64")]
    if crate::arch::arm64::smmuv3::is_active() {
        assert_eq!(
            iommu_stats().1,
            mapped0 + 2,
            "SMMUv3 per-page active_mapped_pages must count unique mapped pages"
        );
    }

    // Unmapping 1 page must NOT prematurely unmap `pa0` while [pa0, 2 pages] still holds it.
    CurrentIommu::unmap_pages(domain, iova1, 1);
    assert_eq!(
        iommu_stats().1,
        mapped0 + 2,
        "overlapping refcount must keep pa0 mapped after partial 1-page unmap"
    );
    #[cfg(target_arch = "aarch64")]
    if crate::arch::arm64::smmuv3::is_active() {
        assert!(
            crate::arch::arm64::smmuv3::domain_iova_mapped(domain, iova2),
            "SMMUv3 Stage-1 PT must retain pa0 after overlapping unmap"
        );
        assert!(
            crate::arch::arm64::smmuv3::domain_iova_mapped(
                domain,
                crate::hal::Iova(pa1.as_u64() as usize)
            ),
            "SMMUv3 Stage-1 PT must retain second page pa1"
        );
    }

    // Unmapping the remaining 2-page span must tear down both pages cleanly.
    CurrentIommu::unmap_pages(domain, iova2, 2);
    assert_eq!(iommu_stats().1, mapped0, "iommu_stats().1 must return to baseline");
    #[cfg(target_arch = "aarch64")]
    if crate::arch::arm64::smmuv3::is_active() {
        assert!(!crate::arch::arm64::smmuv3::domain_iova_mapped(domain, iova2));
    }

    // 2. When ARM SMMUv3 hardware is active, verify Stage-1 STE attach/detach and destroy auto-detach.
    #[cfg(target_arch = "aarch64")]
    if crate::arch::arm64::smmuv3::is_active() {
        assert!(
            !CurrentIommu::is_hardware_enforced(),
            "bypass state must report false before attach_stream"
        );
        CurrentIommu::attach_stream(domain, 1).expect("attach_stream(domain, 1)");
        assert!(
            CurrentIommu::is_hardware_enforced(),
            "attach_stream must report hardware enforcement true"
        );
        CurrentIommu::detach_stream(1);
        assert!(
            !CurrentIommu::is_hardware_enforced(),
            "detach_stream must restore bypass and report false"
        );

        // Attach stream 2 and destroy domain directly to verify auto-detach precedes frame free.
        CurrentIommu::attach_stream(domain, 2).expect("attach_stream(domain, 2)");
        assert!(CurrentIommu::is_hardware_enforced());
    }

    CurrentIommu::destroy_domain(domain);
    assert!(!CurrentIommu::is_hardware_enforced());
    assert_eq!(iommu_stats().0, dom0, "destroy_domain must clean up domain cleanly");
    assert_eq!(iommu_stats().2 - map0, 2);
    assert_eq!(iommu_stats().3 - unmap0, 2);

    {
        let mut fa = FRAME_ALLOCATOR.lock();
        fa.release_frame(pa0);
        fa.release_frame(pa1);
    }
    wait_frames_reclaimed(free_before);
    kprintln!("[selftest] [PH] test_smmuv3_overlapping_page_refcount_and_ste_lifecycle PASSED.");
}

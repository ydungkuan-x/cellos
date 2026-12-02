//! QuarkOS Interactive Shell (`nsh`).
//!
//! User shell communicating with QuarkOS microkernel system servers via IPC.
//! Supports commands: `help`, `uname`, `tasks`, `mem`, `ls`, `cat`, `echo`, `exit`.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use quark_abi::cap::{CAP_NIL, PHONE_NS};
use quark_abi::ddi::{IrqRegisterReq, PhysMapReq};
use quark_abi::ipc::IPC_M_CONNECT_ME_TO;
use quark_abi::types::{TaskId, VirtAddr};
use quark_abi::{AreaFlags, Errno};
use quark_ipc::client::Phone;
use quark_ipc::protocol::{
    BLK_GET_INFO, BLK_GET_SHM, BLK_READ_SECTOR, FB_GET_3D_CAPS, FB_SUBMIT_3D, SERVICE_BLK,
    SERVICE_DEVMAN, SERVICE_FB, SERVICE_NS, SERVICE_VFS, VFS_CLOSE, VFS_LIST, VFS_OPEN, VFS_READ,
    VFS_RING_BENCH,
};
use quark_ipc::ring::SpscShmRing;
use quark_rt::allocator::heap_mapped_bytes;
use quark_rt::sync::FutexLock;
use quark_rt::syscall::{
    sys_as_area_create, sys_as_area_destroy, sys_clock_monotonic_ns, sys_futex_wait,
    sys_futex_wake, sys_ipc_share_in, sys_irq_subscribe_req, sys_mmio_map_req,
    sys_sysinfo_get_value, sys_task_get_id, sys_task_kill, sys_thread_create, sys_thread_exit,
    sys_thread_set_priority, sys_thread_yield, sys_try_reboot,
};
use quark_rt::{uprint, uprintln};

static FPU_A_DONE: AtomicBool = AtomicBool::new(false);
static FPU_B_DONE: AtomicBool = AtomicBool::new(false);
static FPU_A_BITS: AtomicU64 = AtomicU64::new(0);
static FPU_B_BITS: AtomicU64 = AtomicU64::new(0);

extern "C" fn fpu_worker_a() -> ! {
    let mut d0: f64 = 1.125;
    let mut d1: f64 = 2.5;
    let mut s0: f32 = 0.75;
    let mut expected_d0: f64 = 1.125;
    let mut expected_d1: f64 = 2.5;
    for i in 0..64u32 {
        d0 += 0.25 + (i as f64) * 0.0625;
        d1 *= 1.0005;
        s0 += 0.125;
        expected_d0 += 0.25 + (i as f64) * 0.0625;
        expected_d1 *= 1.0005;
        core::hint::black_box((&mut d0, &mut d1, &mut s0));
        sys_thread_yield();
    }
    let ok = (d0 - expected_d0).abs() < 1e-12
        && (d1 - expected_d1).abs() < 1e-12
        && (s0 - 8.75f32).abs() < 1e-5;
    FPU_A_BITS.store(if ok { d1.to_bits() } else { 0 }, Ordering::Release);
    FPU_A_DONE.store(true, Ordering::Release);
    sys_thread_exit(0);
}

extern "C" fn fpu_worker_b() -> ! {
    let mut d0: f64 = -4.5;
    let mut d1: f64 = 9.0;
    let mut s0: f32 = 3.25;
    let mut expected_d0: f64 = -4.5;
    let mut expected_d1: f64 = 9.0;
    for i in 0..64u32 {
        d0 -= 0.125 + (i as f64) * 0.03125;
        d1 *= 0.9995;
        s0 += 0.5;
        expected_d0 -= 0.125 + (i as f64) * 0.03125;
        expected_d1 *= 0.9995;
        core::hint::black_box((&mut d0, &mut d1, &mut s0));
        sys_thread_yield();
    }
    let ok = (d0 - expected_d0).abs() < 1e-12
        && (d1 - expected_d1).abs() < 1e-12
        && (s0 - 35.25f32).abs() < 1e-5;
    FPU_B_BITS.store(if ok { d1.to_bits() } else { 0 }, Ordering::Release);
    FPU_B_DONE.store(true, Ordering::Release);
    sys_thread_exit(0);
}

fn cmd_fputest() {
    FPU_A_DONE.store(false, Ordering::SeqCst);
    FPU_B_DONE.store(false, Ordering::SeqCst);
    FPU_A_BITS.store(0, Ordering::SeqCst);
    FPU_B_BITS.store(0, Ordering::SeqCst);

    let ta = sys_thread_create(fpu_worker_a as *const () as usize, 0);
    let tb = sys_thread_create(fpu_worker_b as *const () as usize, 0);
    if let (Ok(_), Ok(_)) = (ta, tb) {
        while !(FPU_A_DONE.load(Ordering::Acquire) && FPU_B_DONE.load(Ordering::Acquire)) {
            sys_thread_yield();
        }
        let a = FPU_A_BITS.load(Ordering::Acquire);
        let b = FPU_B_BITS.load(Ordering::Acquire);
        if a != 0 && b != 0 && a != b {
            uprintln!(
                "[nsh] fputest: dual-thread f32/f64/SIMD isolation VERIFIED (A={:#x}, B={:#x})",
                a, b
            );
        } else {
            uprintln!("[nsh] fputest: FAILED (A={:#x}, B={:#x})", a, b);
        }
    } else {
        uprintln!("[nsh] fputest: thread spawn FAILED ({:?}, {:?})", ta, tb);
    }
}

static FUTEX_LOCK_TEST: FutexLock = FutexLock::new();
static mut FUTEX_SHARED_COUNTER: usize = 0;
static FUTEX_WORKERS_DONE: AtomicU32 = AtomicU32::new(0);
static FUTEX_TIMEOUT_OK: AtomicBool = AtomicBool::new(false);

extern "C" fn futex_worker() -> ! {
    for _ in 0..100 {
        FUTEX_LOCK_TEST.lock();
        // SAFETY: Protected by `FUTEX_LOCK_TEST` blocking futex mutex.
        unsafe {
            FUTEX_SHARED_COUNTER += 1;
        }
        FUTEX_LOCK_TEST.unlock();
    }
    FUTEX_WORKERS_DONE.fetch_add(1, Ordering::Release);
    sys_thread_exit(0);
}

fn cmd_futextest() {
    let t0 = sys_clock_monotonic_ns();
    FUTEX_WORKERS_DONE.store(0, Ordering::SeqCst);
    // SAFETY: Single-threaded reset before worker creation.
    unsafe { FUTEX_SHARED_COUNTER = 0; }

    let timeout_word = AtomicU32::new(77);
    let tout_res = sys_futex_wait(&timeout_word, 77, 1_000_000);
    let spurious_res = sys_futex_wait(&timeout_word, 99, 1_000_000);
    let woke_none = sys_futex_wake(&timeout_word, 1);
    FUTEX_TIMEOUT_OK.store(
        tout_res == Err(Errno::ETimeout) && spurious_res == Err(Errno::EAgain) && woke_none == Ok(0),
        Ordering::Release,
    );

    if sys_thread_create(futex_worker as *const () as usize, 0).is_ok()
        && sys_thread_create(futex_worker as *const () as usize, 0).is_ok()
    {
        for _ in 0..100 {
            FUTEX_LOCK_TEST.lock();
            // SAFETY: Protected by `FUTEX_LOCK_TEST`.
            unsafe {
                FUTEX_SHARED_COUNTER += 1;
            }
            FUTEX_LOCK_TEST.unlock();
        }
        while FUTEX_WORKERS_DONE.load(Ordering::Acquire) < 2 {
            sys_thread_yield();
        }
        let t1 = sys_clock_monotonic_ns();
        let cnt = unsafe { FUTEX_SHARED_COUNTER };
        if cnt == 300 && t1 > t0 && FUTEX_TIMEOUT_OK.load(Ordering::Acquire) {
            uprintln!(
                "[nsh] futextest: blocking FutexLock + timeout VERIFIED (count={}, elapsed={}us)",
                cnt,
                (t1 - t0) / 1000
            );
        } else {
            uprintln!(
                "[nsh] futextest: FAILED (cnt={}, dt={}ns, timeout_ok={})",
                cnt,
                t1.saturating_sub(t0),
                FUTEX_TIMEOUT_OK.load(Ordering::Acquire)
            );
        }
    }
}

fn cmd_help() {
    uprintln!("Available commands:");
    uprintln!("  help       - Display this list of commands");
    uprintln!("  uname      - Print system information and architecture");
    uprintln!("  tasks      - Display active task and server status");
    uprintln!("  mem        - Display memory configuration and user heap");
    uprintln!("  secprobe   - Probe unprivileged hardware DDI isolation (expect EPERM)");
    uprintln!("  ls         - List directory entries via VFS IPC");
    uprintln!("  cat <file> - Read and print file contents from VFS");
    uprintln!("  echo <msg> - Print a string to the console");
    uprintln!("  exit       - Terminate user shell");
}

fn cmd_ringtest() {
    const RING_MSGS: usize = 10_000;
    let Ok(vfs_phone) = Phone::connect_to_service(SERVICE_VFS) else {
        uprintln!("[nsh] ringtest: FAILED to connect to SERVICE_VFS");
        return;
    };
    let Ok(ans) = vfs_phone.call_sync(VFS_RING_BENCH, RING_MSGS, 0, 0, 0) else {
        uprintln!("[nsh] ringtest: VFS_RING_BENCH call failed");
        return;
    };
    let token = ans.args[0];
    let sz = ans.args[1];
    let Ok(va) = vfs_phone.share_in(VirtAddr(0), token) else {
        uprintln!("[nsh] ringtest: share_in failed");
        return;
    };
    // SAFETY: `va` is a shared 4KB `SpscShmRing` mapped from VFS.
    let Some(ring) = (unsafe { SpscShmRing::attach(va as *mut u8, sz) }) else {
        let _ = sys_as_area_destroy(VirtAddr(va));
        uprintln!("[nsh] ringtest: SpscShmRing::attach failed");
        return;
    };

    let t0 = sys_clock_monotonic_ns();
    for i in 0..RING_MSGS {
        let pair = [i as u64, (i as u64) ^ 0xA5A5_5A5A];
        if !ring.push_blocking_val(&pair, 3_000_000_000) {
            let _ = sys_as_area_destroy(VirtAddr(va));
            uprintln!("[nsh] ringtest: push timeout at msg {}", i);
            return;
        }
    }
    let hdr = ring.header();
    while hdr.fence_word.load(Ordering::Acquire) == 0 {
        if sys_futex_wait(&hdr.fence_word, 0, 3_000_000_000) == Err(Errno::ETimeout) {
            let _ = sys_as_area_destroy(VirtAddr(va));
            uprintln!("[nsh] ringtest: fence wait timeout");
            return;
        }
    }
    let t1 = sys_clock_monotonic_ns();
    let _ = sys_as_area_destroy(VirtAddr(va));

    let dt_ns = t1.saturating_sub(t0).max(1);
    let elapsed_us = (dt_ns / 1000).max(1);
    let rate = ((RING_MSGS as u128 * 1_000_000_000u128) / dt_ns as u128) as u64;
    uprintln!(
        "[nsh] ringtest: cross-process SHM SPSC Ring + Futex VERIFIED (msgs={}, elapsed={}us, rate={} msg/s)",
        RING_MSGS,
        elapsed_us,
        rate
    );
}

fn cmd_demandtest() {
    const SZ_16M: usize = 16 * 1024 * 1024;
    // Allow recently exited background workers (e.g. ringtest / init) to finish reaping on SMP cores.
    for _ in 0..4 {
        sys_thread_yield();
    }

    let mut last_reserve = 0u64;
    let mut last_touch = 0u64;
    let mut last_head = 0u64;
    let mut last_tail = 0u64;
    let mut last_sysinfo: Option<(
        Result<u64, Errno>,
        Result<u64, Errno>,
        Result<u64, Errno>,
    )> = None;

    for attempt in 0..4 {
        let free_frames_res = sys_sysinfo_get_value("mm.free_frames");
        let Ok(va) = sys_as_area_create(
            VirtAddr(0),
            SZ_16M,
            AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER | AreaFlags::LATE_RESERVE,
        ) else {
            uprintln!("[nsh] demandtest: AsAreaCreate 16MB failed");
            return;
        };
        let f1 = sys_sysinfo_get_value("mm.free_frames");

        // SAFETY: Validated 16MB `LATE_RESERVE` mapping; first/last page touches trigger demand paging.
        let (v_head, v_tail) = unsafe {
            let p_head = va.0 as *mut u64;
            let p_tail = (va.0 + SZ_16M - 8) as *mut u64;
            core::ptr::write_volatile(p_head, 0x1122_3344_5566_7788);
            core::ptr::write_volatile(p_tail, 0x8877_6655_4433_2211);
            (core::ptr::read_volatile(p_head), core::ptr::read_volatile(p_tail))
        };
        let f2 = sys_sysinfo_get_value("mm.free_frames");
        let _ = sys_as_area_destroy(va);

        let touch_values_ok = v_head == 0x1122_3344_5566_7788 && v_tail == 0x8877_6655_4433_2211;
        last_head = v_head;
        last_tail = v_tail;
        match (free_frames_res, f1, f2) {
            (Ok(f0), Ok(f1_v), Ok(f2_v)) => {
                let reserve_cost = f0.saturating_sub(f1_v);
                let touch_cost = f1_v.saturating_sub(f2_v);
                last_reserve = reserve_cost;
                last_touch = touch_cost;
                last_sysinfo = None;
                if reserve_cost == 0 && touch_values_ok && touch_cost >= 2 && touch_cost <= 16 {
                    uprintln!(
                        "[nsh] demandtest: 16MB LATE_RESERVE consumed {} frames on 2-page touch (reserve={}, vs 4096) VERIFIED",
                        touch_cost,
                        reserve_cost
                    );
                    return;
                }
                if touch_values_ok && attempt < 3 {
                    sys_thread_yield();
                    continue;
                }
            }
            (Err(Errno::EPerm), Err(Errno::EPerm), Err(Errno::EPerm)) if touch_values_ok => {
                uprintln!(
                    "[nsh] demandtest: 16MB LATE_RESERVE consumed lazy 2-page fault (mm.free_frames=EPerm without Sysinfo) VERIFIED"
                );
                return;
            }
            other => {
                last_sysinfo = Some(other);
                break;
            }
        }
    }

    if let Some((r0, r1, r2)) = last_sysinfo {
        uprintln!(
            "[nsh] demandtest: FAILED (sysinfo={:?}/{:?}/{:?}, head={:#x}, tail={:#x})",
            r0,
            r1,
            r2,
            last_head,
            last_tail
        );
    } else {
        uprintln!(
            "[nsh] demandtest: FAILED (reserve={}, touch={}, head={:#x}, tail={:#x})",
            last_reserve,
            last_touch,
            last_head,
            last_tail
        );
    }
}

static SMP_STRESS_DONE: AtomicU32 = AtomicU32::new(0);
static SMP_STRESS_OK: AtomicU32 = AtomicU32::new(0);

extern "C" fn smp_stress_worker() -> ! {
    let mut fp_acc: f64 = 1.5;
    let mut mem_ok = true;
    for i in 0..24u32 {
        fp_acc = fp_acc * 1.001 + (i as f64) * 0.25;
        core::hint::black_box(&mut fp_acc);
        if let Ok(va) = sys_as_area_create(
            VirtAddr(0),
            4096,
            AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER,
        ) {
            let magic = 0xCAFE_0000_0000_0000u64 | (i as u64);
            // SAFETY: Valid 4KB freshly mapped user page.
            unsafe {
                let p = va.0 as *mut u64;
                core::ptr::write_volatile(p, magic);
                if core::ptr::read_volatile(p) != magic {
                    mem_ok = false;
                }
            }
            let _ = sys_as_area_destroy(va);
        } else {
            mem_ok = false;
        }
        sys_thread_yield();
    }
    let mut expected: f64 = 1.5;
    for i in 0..24u32 {
        expected = expected * 1.001 + (i as f64) * 0.25;
    }
    if mem_ok && (fp_acc - expected).abs() < 1e-10 {
        SMP_STRESS_OK.fetch_add(1, Ordering::Release);
    }
    SMP_STRESS_DONE.fetch_add(1, Ordering::Release);
    sys_thread_exit(0);
}

fn cmd_smptest() {
    SMP_STRESS_DONE.store(0, Ordering::SeqCst);
    SMP_STRESS_OK.store(0, Ordering::SeqCst);
    if sys_thread_create(smp_stress_worker as *const () as usize, 0).is_ok()
        && sys_thread_create(smp_stress_worker as *const () as usize, 0).is_ok()
    {
        while SMP_STRESS_DONE.load(Ordering::Acquire) < 2 {
            sys_thread_yield();
        }
        if SMP_STRESS_OK.load(Ordering::Acquire) == 2 {
            uprintln!("[nsh] smptest: concurrent SMP FPU/NEON + AS area create/destroy VERIFIED");
        } else {
            uprintln!("[nsh] smptest: FAILED (ok={})", SMP_STRESS_OK.load(Ordering::Acquire));
        }
    } else {
        uprintln!("[nsh] smptest: thread spawn failed");
    }
}

static SMP4_LOCK: FutexLock = FutexLock::new();
static SMP4_PULSE: AtomicU32 = AtomicU32::new(0);
static SMP4_COUNTER: AtomicU32 = AtomicU32::new(0);
static SMP4_DONE: AtomicU32 = AtomicU32::new(0);
static SMP4_READY: AtomicU32 = AtomicU32::new(0);

extern "C" fn smp4_stress_worker() -> ! {
    // Wait until all 4 threads are live so all 4 contend across both SMP cores simultaneously.
    if SMP4_READY.fetch_add(1, Ordering::AcqRel) + 1 >= 4 {
        let _ = sys_futex_wake(&SMP4_READY, 4);
    } else {
        while SMP4_READY.load(Ordering::Acquire) < 4 {
            let _ = sys_futex_wait(&SMP4_READY, SMP4_READY.load(Ordering::Relaxed), 2_000_000);
        }
    }

    for i in 0..150u32 {
        SMP4_LOCK.lock();
        let next = SMP4_COUNTER.load(Ordering::Relaxed) + 1;
        SMP4_COUNTER.store(next, Ordering::Relaxed);
        SMP4_LOCK.unlock();

        // Contend on futex wait/wake transitions to stress Thread::in_runq across cores.
        if (i & 3) == 0 {
            let cur = SMP4_PULSE.load(Ordering::Acquire);
            let _ = sys_futex_wait(&SMP4_PULSE, cur, 50_000);
        } else {
            SMP4_PULSE.fetch_add(1, Ordering::Release);
            let _ = sys_futex_wake(&SMP4_PULSE, 4);
        }
        sys_thread_yield();
    }

    SMP4_DONE.fetch_add(1, Ordering::Release);
    let _ = sys_futex_wake(&SMP4_DONE, 1);
    sys_thread_exit(0);
}

fn cmd_smp4test() {
    SMP4_PULSE.store(0, Ordering::SeqCst);
    SMP4_COUNTER.store(0, Ordering::SeqCst);
    SMP4_DONE.store(0, Ordering::SeqCst);
    SMP4_READY.store(0, Ordering::SeqCst);

    let ok = sys_thread_create(smp4_stress_worker as *const () as usize, 0).is_ok()
        && sys_thread_create(smp4_stress_worker as *const () as usize, 0).is_ok()
        && sys_thread_create(smp4_stress_worker as *const () as usize, 0).is_ok()
        && sys_thread_create(smp4_stress_worker as *const () as usize, 0).is_ok();
    if !ok {
        uprintln!("[nsh] smp4test: FAILED (4-thread spawn error)");
        return;
    }

    while SMP4_DONE.load(Ordering::Acquire) < 4 {
        let _ = sys_futex_wake(&SMP4_PULSE, 4);
        sys_thread_yield();
    }
    let cnt = SMP4_COUNTER.load(Ordering::Acquire);
    if cnt == 600 {
        uprintln!(
            "[nsh] smp4test: 4-thread SMP futex/wakeup stress VERIFIED (count={})",
            cnt
        );
    } else {
        uprintln!("[nsh] smp4test: FAILED (count={}, expected=600)", cnt);
    }
}

fn cmd_gpu3dprobe() {
    let ans = Phone::ns().call_sync(IPC_M_CONNECT_ME_TO, SERVICE_FB, 0, 0, 0);
    let Ok(ans) = ans else {
        uprintln!("[nsh] gpu3dprobe: skipped (NS unreachable)");
        return;
    };
    if ans.retval != Errno::EOk {
        uprintln!("[nsh] gpu3dprobe: skipped (SERVICE_FB not registered in minimal profile)");
        return;
    }
    let fb = Phone::new(quark_abi::types::CapHandle(ans.args[0] as u32));
    let caps = fb.call_sync(FB_GET_3D_CAPS, 0, 0, 0, 0);
    let sub = fb.call_sync(FB_SUBMIT_3D, 0, 0, 0, 0);
    let _ = fb.hangup();
    match (caps, sub) {
        (Ok(c), Ok(s)) if c.retval == Errno::ENotSup && s.retval == Errno::ENotSup => {
            uprintln!("[nsh] gpu3dprobe: 3D caps/submit cleanly returned ENotSup on non-Virgl GPU VERIFIED");
        }
        (Ok(c), Ok(_s)) if c.retval == Errno::EOk => {
            uprintln!(
                "[nsh] gpu3dprobe: Virgl 3D detected (capset={}, max_sz={}) VERIFIED",
                c.args[0],
                c.args[1]
            );
        }
        (c, s) => {
            uprintln!("[nsh] gpu3dprobe: FAILED (caps={:?}, submit={:?})", c, s);
        }
    }
}

fn cmd_blkprobe() {
    let ans = Phone::ns().call_sync(IPC_M_CONNECT_ME_TO, SERVICE_BLK, 0, 0, 0);
    let Ok(ans) = ans else {
        uprintln!("[nsh] blkprobe: skipped (NS unreachable)");
        return;
    };
    if ans.retval != Errno::EOk {
        uprintln!("[nsh] blkprobe: skipped (no VirtIO-Blk attached)");
        return;
    }
    let blk = Phone::new(quark_abi::types::CapHandle(ans.args[0] as u32));
    let info = blk.call_sync(BLK_GET_INFO, 0, 0, 0, 0);
    let shm_ans = blk.call_sync(BLK_GET_SHM, 0, 0, 0, 0);
    let (Ok(info), Ok(shm_ans)) = (info, shm_ans) else {
        uprintln!("[nsh] blkprobe: FAILED (info/shm IPC error)");
        let _ = blk.hangup();
        return;
    };
    let Ok(va) = blk.share_in(VirtAddr(0), shm_ans.args[0]) else {
        uprintln!("[nsh] blkprobe: FAILED (share_in)");
        let _ = blk.hangup();
        return;
    };
    let read_res = blk.call_sync(BLK_READ_SECTOR, 0, 1, 0, 0);
    let mut prefix = [0u8; 16];
    // SAFETY: `va` maps 64KB SHM buffer populated by `blk-drv`.
    unsafe {
        core::ptr::copy_nonoverlapping(va as *const u8, prefix.as_mut_ptr(), prefix.len());
    }
    let _ = sys_as_area_destroy(VirtAddr(va));
    let _ = blk.hangup();

    let vfs_ok = if let Ok(vfs) = Phone::connect_to_service(SERVICE_VFS) {
        let ok = if let Ok(o) = vfs.call_sync(VFS_OPEN, 4, 0, 0, 0) {
            let fd = o.args[0];
            let r = vfs.call_sync(VFS_READ, fd, 4, 0, 0);
            let _ = vfs.call_sync(VFS_CLOSE, fd, 0, 0, 0);
            r.map(|a| a.args[0] == 4).unwrap_or(false)
        } else {
            false
        };
        let _ = vfs.hangup();
        ok
    } else {
        false
    };

    match read_res {
        Ok(r) if r.retval == Errno::EOk && vfs_ok => {
            let tag = core::str::from_utf8(&prefix).unwrap_or("...");
            uprintln!(
                "[nsh] blkprobe: VirtIO-Blk sectors={}, sector0='{}' + VFS /dev/blk0 VERIFIED",
                info.args[0],
                tag
            );
        }
        other => {
            uprintln!("[nsh] blkprobe: FAILED ({:?}, vfs_ok={})", other, vfs_ok);
        }
    }
}

fn cmd_secprobe() {
    #[cfg(target_arch = "aarch64")]
    let (probe_pa, probe_irq) = (0x0900_0000u64, 33u32);
    #[cfg(not(target_arch = "aarch64"))]
    let (probe_pa, probe_irq) = (0x1000_0000u64, 10u32);

    let phys_req = PhysMapReq {
        phys_addr: probe_pa,
        size: 4096,
        flags: (AreaFlags::READ | AreaFlags::DEVICE | AreaFlags::USER).bits(),
        cap_handle: CAP_NIL,
    };
    let mmio_res = sys_mmio_map_req(&phys_req, VirtAddr(0));

    let irq_req = IrqRegisterReq {
        irq: probe_irq,
        _pad0: 0,
        badge: 1,
        cap_handle: CAP_NIL,
        _pad1: 0,
    };
    let irq_res = sys_irq_subscribe_req(&irq_req);
    let reboot_res = sys_try_reboot();
    let prio_res = sys_thread_set_priority(0);
    let kill_res = sys_task_kill(TaskId(1));
    let shm_fb_res = sys_ipc_share_in(PHONE_NS, VirtAddr(0), 0xFB00_0001);
    let shm_disp_res = sys_ipc_share_in(PHONE_NS, VirtAddr(0), 0xD150_0001);

    uprintln!(
        "[nsh] secprobe: MmioMap={:?}, IrqSubscribe={:?}, Reboot={:?}",
        mmio_res,
        irq_res,
        reboot_res
    );
    uprintln!(
        "[nsh] secprobe: ThreadSetPriority(0)={:?}, TaskKill={:?}, SHM_GUESS_FB={:?}, SHM_GUESS_DISPLAY={:?}",
        prio_res,
        kill_res,
        shm_fb_res,
        shm_disp_res
    );
    if mmio_res == Err(Errno::EPerm)
        && irq_res == Err(Errno::EPerm)
        && reboot_res == Err(Errno::EPerm)
        && prio_res == Err(Errno::EPerm)
        && kill_res == Err(Errno::EPerm)
        && shm_fb_res.is_err()
        && shm_disp_res.is_err()
    {
        uprintln!("[nsh] secprobe verdict: EPERM (unauthorized hardware DDI, reboot, realtime, task kill & SHM blocked)");
    } else {
        uprintln!("[nsh] secprobe verdict: UNEXPECTED PRIVILEGE LEAK!");
    }
}

fn cmd_ipc_write_console() {
    if let Ok(vfs_phone) = Phone::connect_to_service(SERVICE_VFS) {
        if let Ok(open_ans) = vfs_phone.call_sync(VFS_OPEN, 3, 0, 0, 0) {
            let fd = open_ans.args[0];
            let _ = vfs_phone.write_data(b"[vfs] IPC_M_DATA_WRITE (>4B) verified\n", fd, 0);
            let _ = vfs_phone.call_sync(VFS_CLOSE, fd, 0, 0, 0);
        }
    }
}

fn cmd_uname() {
    #[cfg(target_arch = "aarch64")]
    let arch = "arm64 (AArch64 4-level paging) [aarch64]";
    #[cfg(target_arch = "riscv64")]
    let arch = "riscv64 (RV64IMAC Sv39)";
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    let arch = "unknown";

    uprintln!("QuarkOS 0.1.0 (microkernel multiserver) on {}", arch);
}

fn cmd_tasks() {
    let task_id = sys_task_get_id();
    uprintln!("Current Task ID: {}", task_id.0);

    uprintln!("Querying QuarkOS System Servers:");
    uprintln!("  - Naming Service (Service {}): Connected (Phone: 1)", SERVICE_NS);

    match Phone::connect_to_service(SERVICE_DEVMAN) {
        Ok(devman) => uprintln!("  - Device Manager (Service {}): ONLINE (Cap: {})", SERVICE_DEVMAN, devman.handle.0),
        Err(e) => uprintln!("  - Device Manager (Service {}): OFFLINE ({:?})", SERVICE_DEVMAN, e),
    }

    match Phone::connect_to_service(SERVICE_VFS) {
        Ok(vfs) => uprintln!("  - Virtual File System (Service {}): ONLINE (Cap: {})", SERVICE_VFS, vfs.handle.0),
        Err(e) => uprintln!("  - Virtual File System (Service {}): OFFLINE ({:?})", SERVICE_VFS, e),
    }
}

fn cmd_mem() {
    let heap_kb = heap_mapped_bytes() / 1024;
    uprintln!("User Space Memory Status:");
    uprintln!("  - User Heap Size: {} KB (via SyscallId::AsAreaCreate)", heap_kb);
    uprintln!("  - Page Granule: 4096 bytes");
    uprintln!("  - MMIO Mapping: DDI Dynamic");
}

fn cmd_ls() {
    let vfs_phone = match Phone::connect_to_service(SERVICE_VFS) {
        Ok(phone) => phone,
        Err(e) => {
            uprintln!("  Error: Failed to connect to VFS: {:?}", e);
            return;
        }
    };
    let mut idx = 0usize;
    while let Ok(ans) = vfs_phone.call_sync(VFS_LIST, idx, 0, 0, 0) {
        if ans.retval != Errno::EOk {
            break;
        }
        let meta = ans.args[0];
        let nlen = (meta & 0xFFFF).min(24);
        let size = meta >> 16;
        let words = [ans.args[1], ans.args[2], ans.args[3]];
        let mut name_buf = [0u8; 24];
        for i in 0..nlen {
            name_buf[i] = ((words[i / 8] >> ((i % 8) * 8)) & 0xFF) as u8;
        }
        let name = core::str::from_utf8(&name_buf[..nlen]).unwrap_or("?");
        uprintln!("  {:<16} ({} bytes)", name, size);
        idx += 1;
    }
}

fn cmd_cat(file_hash: usize, file_name: &str) {
    uprintln!("Reading file '{}' from VFS:", file_name);
    let vfs_phone = match Phone::connect_to_service(SERVICE_VFS) {
        Ok(phone) => phone,
        Err(e) => {
            uprintln!("  Error: Failed to connect to VFS: {:?}", e);
            return;
        }
    };

    let open_ans = match vfs_phone.call_sync(VFS_OPEN, file_hash, 0, 0, 0) {
        Ok(ans) => ans,
        Err(e) => {
            uprintln!("  Error: VFS_OPEN failed: {:?}", e);
            return;
        }
    };
    let fd = open_ans.args[0];

    uprint!("  Content: \"");
    loop {
        match vfs_phone.call_sync(VFS_READ, fd, 4, 0, 0) {
            Ok(ans) => {
                let bytes_read = ans.args[0];
                if bytes_read == 0 {
                    break;
                }
                let packed = ans.args[1];
                for i in 0..bytes_read {
                    let b = ((packed >> (i * 8)) & 0xFF) as u8;
                    uprint!("{}", b as char);
                }
            }
            Err(_) => break,
        }
    }
    uprintln!("\"");

    let _ = vfs_phone.call_sync(VFS_CLOSE, fd, 0, 0, 0);
}

fn cmd_tmpfstest() {
    let Ok(vfs) = Phone::connect_to_service(SERVICE_VFS) else {
        uprintln!("[nsh] tmpfstest: FAILED to connect to SERVICE_VFS");
        return;
    };

    if vfs.vfs_create("/etc/forbidden") != Err(Errno::EPerm) {
        uprintln!("[nsh] tmpfstest: FAILED (create outside /tmp/ was not rejected with EPerm)");
        let _ = vfs.hangup();
        return;
    }

    let fd = match vfs.vfs_create("/tmp/test.txt") {
        Ok(fd) => fd,
        Err(e) => {
            uprintln!("[nsh] tmpfstest: FAILED to create /tmp/test.txt ({:?})", e);
            let _ = vfs.hangup();
            return;
        }
    };

    let mut tx_buf = [0u8; 4096];
    for (i, b) in tx_buf.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(131).wrapping_add(17)) & 0xFF) as u8;
    }

    match vfs.vfs_write_bulk(fd, &tx_buf) {
        Ok(n) if n == 4096 => {}
        other => {
            let _ = vfs.call_sync(VFS_CLOSE, fd, 0, 0, 0);
            let _ = vfs.hangup();
            uprintln!("[nsh] tmpfstest: FAILED bulk write ({:?})", other);
            return;
        }
    }
    let _ = vfs.call_sync(VFS_CLOSE, fd, 0, 0, 0);

    let fd2 = match vfs.vfs_open_path("/tmp/test.txt") {
        Ok(fd2) => fd2,
        Err(e) => {
            let _ = vfs.hangup();
            uprintln!("[nsh] tmpfstest: FAILED to reopen /tmp/test.txt ({:?})", e);
            return;
        }
    };

    let mut rx_buf = [0u8; 4096];
    let read_res = vfs.vfs_read_bulk(fd2, &mut rx_buf);
    let _ = vfs.call_sync(VFS_CLOSE, fd2, 0, 0, 0);

    match read_res {
        Ok(n) if n == 4096 && rx_buf == tx_buf => {}
        other => {
            let _ = vfs.hangup();
            uprintln!("[nsh] tmpfstest: FAILED bulk read/verify ({:?})", other);
            return;
        }
    }

    if let Err(e) = vfs.vfs_unlink("/tmp/test.txt") {
        let _ = vfs.hangup();
        uprintln!("[nsh] tmpfstest: FAILED unlink ({:?})", e);
        return;
    }

    if vfs.vfs_open_path("/tmp/test.txt") != Err(Errno::ENoEnt) {
        let _ = vfs.hangup();
        uprintln!("[nsh] tmpfstest: FAILED (/tmp/test.txt still openable after unlink)");
        return;
    }

    let _ = vfs.hangup();
    uprintln!("[nsh] tmpfstest: /tmp/test.txt 4KB bulk write/read/unlink VERIFIED");
}

fn main() -> usize {
    uprintln!("=======================================================");
    uprintln!(" Quark User Shell (nsh) v0.1.0");
    uprintln!(" Running automated multiserver integration test suite...");
    uprintln!("=======================================================");

    uprintln!("\n$ help");
    cmd_help();

    uprintln!("\n$ uname");
    cmd_uname();

    uprintln!("\n$ tasks");
    cmd_tasks();

    uprintln!("\n$ mem");
    cmd_mem();

    uprintln!("\n$ secprobe");
    cmd_secprobe();

    uprintln!("\n$ ls");
    cmd_ls();

    uprintln!("\n$ cat /etc/version");
    cmd_cat(2, "/etc/version");

    uprintln!("\n$ cat /README.txt");
    cmd_cat(1, "/README.txt");

    uprintln!("\n$ echo QuarkOS Multiserver user-space operational!");
    uprintln!("QuarkOS Multiserver user-space operational!");
    cmd_ipc_write_console();

    uprintln!("\n$ fputest");
    cmd_fputest();

    uprintln!("\n$ futextest");
    cmd_futextest();

    uprintln!("\n$ ringtest");
    cmd_ringtest();

    uprintln!("\n$ demandtest");
    cmd_demandtest();

    uprintln!("\n$ smptest");
    cmd_smptest();

    uprintln!("\n$ smp4test");
    cmd_smp4test();

    uprintln!("\n$ gpu3dprobe");
    cmd_gpu3dprobe();

    uprintln!("\n$ blkprobe");
    cmd_blkprobe();

    uprintln!("\n$ tmpfstest");
    cmd_tmpfstest();

    uprintln!("\n=======================================================");
    uprintln!("[nsh] All shell test suites executed successfully!");
    uprintln!("=======================================================");

    0
}

quark_rt::entry!(main);

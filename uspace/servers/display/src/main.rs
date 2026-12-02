//! QuarkOS Display Server (`display`) — Asynchronous Per-Window Swapchain + 60 Hz VSync Coalescing.
//!
//! Architecture:
//! - Maps `fb-drv` VRAM DMA (`FB_GET_SHM`) and high-speed SHM Command Ring (`FB_SETUP_RING`)
//! - Allocates independent double-buffered swapchain SHM buffers per `WindowInfo` (4KB header + Futex Release Fence)
//! - Main IPC thread accepts `DISPLAY_PUSH_INPUT` / `DISPLAY_UPDATE_WINDOW` asynchronously without blocking on `FB_FLUSH`
//! - Dedicated 60 Hz VSync compositor thread coalesces pending cursor moves + window dirty rects at 16.67 ms cadence,
//!   blits via 64-bit stores, releases SHM buffer fences via `SYS_FUTEX_WAKE`, and submits `GPU_CMD_FLUSH_RECT` on ring.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ptr::{addr_of_mut, read_volatile};
use quark_abi::ipc::{IPC_M_PHONE_HUNGUP, IPC_M_SHARE_IN, IPC_M_SHARE_OUT};
use quark_abi::types::{TaskId, VirtAddr};
use quark_abi::{AreaFlags, Errno};
use quark_gui::{COLOR_BLACK, Surface};
use quark_ipc::client::Phone;
use quark_ipc::protocol::{
    DISPLAY_CREATE_WINDOW, DISPLAY_DESTROY_WINDOW, DISPLAY_GET_EVENT, DISPLAY_GET_SHM,
    DISPLAY_PUSH_INPUT, DISPLAY_SET_INPUT_TASK, DISPLAY_UPDATE_WINDOW, FB_FLUSH, FB_GET_INFO,
    FB_GET_SHM, FB_SETUP_RING, GPU_CMD_FLUSH_RECT, GpuRingCmd, INPUT_EV_ABS, INPUT_EV_REL,
    INPUT_REGISTER_LISTENER, SERVICE_DISPLAY, SERVICE_FB, SERVICE_INPUT, SWAPCHAIN_HEADER_BYTES,
    SwapchainShmHeader,
};
use quark_ipc::ring::SpscShmRing;
use quark_ipc::server::{run_event_loop, Answerbox, IpcCallItem, IpcServer};
use quark_rt::sync::{FutexFence, FutexLock};
use quark_rt::syscall::{
    sys_as_area_create, sys_as_area_destroy, sys_clock_monotonic_ns, sys_ipc_share_out_for_call,
    sys_thread_create, sys_thread_usleep,
};
use quark_rt::uprintln;

const VSYNC_PERIOD_NS: u64 = 16_666_667; // 60 Hz VSync coalescing cadence
const MAX_WINDOWS: usize = 32;

#[allow(dead_code)]
struct WindowInfo {
    id: usize,
    owner_task_id: TaskId,
    x: isize,
    y: isize,
    w: usize,
    h: usize,
    shm_buffers: [Option<*mut u32>; 2],
    shm_bytes: usize,
    front_idx: usize,
    dirty_rect: Option<(usize, usize, usize, usize)>,
    pending_release: [bool; 2],
    active: bool,
}

impl WindowInfo {
    fn destroy_swapchain(&mut self) {
        for idx in 0..2 {
            if let Some(ptr) = self.shm_buffers[idx].take() {
                let _ = sys_as_area_destroy(VirtAddr(ptr as usize));
            }
        }
        self.shm_bytes = 0;
    }

    fn alloc_swapchain(&mut self) -> Result<(), Errno> {
        if self.shm_buffers[0].is_some() && self.shm_buffers[1].is_some() {
            return Ok(());
        }
        let px_bytes = self
            .w
            .checked_mul(self.h)
            .and_then(|px| px.checked_mul(4))
            .ok_or(Errno::EInval)?;
        let total_bytes = SWAPCHAIN_HEADER_BYTES
            .checked_add(px_bytes)
            .ok_or(Errno::EInval)?;
        let shm_bytes = total_bytes
            .checked_add(4095)
            .map(|v| (v / 4096) * 4096)
            .ok_or(Errno::EInval)?;
        for idx in 0..2 {
            if self.shm_buffers[idx].is_some() {
                continue;
            }
            match sys_as_area_create(
                VirtAddr(0),
                shm_bytes,
                AreaFlags::READ | AreaFlags::WRITE | AreaFlags::USER,
            ) {
                Ok(va) => {
                    let ptr = va.0 as *mut u32;
                    // SAFETY: `ptr` points to freshly mapped RW SHM area of `shm_bytes >= 4096`.
                    unsafe { SwapchainShmHeader::init(ptr, self.w, self.h, idx); }
                    self.shm_buffers[idx] = Some(ptr);
                }
                Err(err) => {
                    self.destroy_swapchain();
                    return Err(err);
                }
            }
        }
        self.shm_bytes = shm_bytes;
        Ok(())
    }

    fn merge_dirty(&mut self, dx: usize, dy: usize, dw: usize, dh: usize) {
        let rect = if dw == 0 || dh == 0 {
            (0, 0, self.w, self.h)
        } else {
            let cx = dx.min(self.w);
            let cy = dy.min(self.h);
            let cw = dw.min(self.w - cx);
            let ch = dh.min(self.h - cy);
            (cx, cy, cw, ch)
        };
        self.dirty_rect = Some(match self.dirty_rect {
            None => rect,
            Some((ax, ay, aw, ah)) => {
                let x0 = ax.min(rect.0);
                let y0 = ay.min(rect.1);
                let x1 = (ax + aw).max(rect.0 + rect.2);
                let y1 = (ay + ah).max(rect.1 + rect.3);
                (x0, y0, x1 - x0, y1 - y0)
            }
        });
    }
}

impl Drop for WindowInfo {
    fn drop(&mut self) {
        self.destroy_swapchain();
    }
}

#[derive(Clone, Copy)]
struct QueuedInput {
    kind: usize,
    code: usize,
    value: usize,
}

struct DisplayServer {
    fb_phone: Phone,
    vram_ptr: Option<*mut u32>,
    fb_ring: Option<SpscShmRing>,
    screen_w: usize,
    screen_h: usize,
    cursor_x: isize,
    cursor_y: isize,
    prev_cursor_x: isize,
    prev_cursor_y: isize,
    cursor_dirty: bool,
    frame_dirty: bool,
    windows: Vec<WindowInfo>,
    next_win_id: usize,
    input_queue: VecDeque<QueuedInput>,
    input_task_id: Option<TaskId>,
}

static STATE_LOCK: FutexLock = FutexLock::new();
static VSYNC_SIGNAL: FutexFence = FutexFence::new(0);
static mut DISP_STATE: Option<DisplayServer> = None;

impl DisplayServer {
    fn get_window_owned_mut(&mut self, win_id: usize, caller: TaskId) -> Result<&mut WindowInfo, Errno> {
        if win_id != 0 {
            let Some(pos) = self.windows.iter().position(|w| w.id == win_id) else {
                return Err(Errno::ENoEnt);
            };
            if self.windows[pos].owner_task_id != caller {
                return Err(Errno::EPerm);
            }
            return Ok(&mut self.windows[pos]);
        }
        if !self.windows.is_empty() {
            if self.windows[0].owner_task_id != caller {
                return Err(Errno::EPerm);
            }
            return Ok(&mut self.windows[0]);
        }
        if self.windows.len() >= MAX_WINDOWS {
            return Err(Errno::ENoMem);
        }
        let id = self.next_win_id;
        self.next_win_id += 1;
        let mut win = WindowInfo {
            id,
            owner_task_id: caller,
            x: 0,
            y: 0,
            w: self.screen_w,
            h: self.screen_h,
            shm_buffers: [None, None],
            shm_bytes: 0,
            front_idx: 0,
            dirty_rect: None,
            pending_release: [false, false],
            active: true,
        };
        win.alloc_swapchain()?;
        self.windows.push(win);
        Ok(self.windows.last_mut().unwrap())
    }

    fn composite_pending(&mut self) -> Option<(usize, usize, usize, usize)> {
        if !self.frame_dirty {
            return None;
        }
        self.frame_dirty = false;

        let mut merged: Option<(usize, usize, usize, usize)> = None;
        let merge_into = |target: &mut Option<(usize, usize, usize, usize)>,
                          rx: usize,
                          ry: usize,
                          rw: usize,
                          rh: usize| {
            let x0 = rx.min(self.screen_w);
            let y0 = ry.min(self.screen_h);
            let x1 = (rx + rw).min(self.screen_w);
            let y1 = (ry + rh).min(self.screen_h);
            if x1 <= x0 || y1 <= y0 {
                return;
            }
            *target = Some(match *target {
                None => (x0, y0, x1 - x0, y1 - y0),
                Some((mx, my, mw, mh)) => {
                    let nx0 = mx.min(x0);
                    let ny0 = my.min(y0);
                    let nx1 = (mx + mw).max(x1);
                    let ny1 = (my + mh).max(y1);
                    (nx0, ny0, nx1 - nx0, ny1 - ny0)
                }
            });
        };

        if let Some(vram) = self.vram_ptr {
            let mut drew_any = false;
            for win in &mut self.windows {
                if !win.active {
                    continue;
                }
                let base_ptr = win.shm_buffers[win.front_idx];
                if let Some(hdr_ptr) = base_ptr {
                    // SAFETY: Pixel payload starts immediately after `SWAPCHAIN_HEADER_BYTES`.
                    let src = unsafe { hdr_ptr.add(SWAPCHAIN_HEADER_BYTES / 4) };
                    if self.cursor_dirty {
                        let px = self.prev_cursor_x.max(0) as usize;
                        let py = self.prev_cursor_y.max(0) as usize;
                        let ix0 = (px as isize).max(win.x);
                        let iy0 = (py as isize).max(win.y);
                        let ix1 = ((px + 16) as isize).min(win.x + win.w as isize);
                        let iy1 = ((py + 16) as isize).min(win.y + win.h as isize);
                        if ix1 > ix0 && iy1 > iy0 {
                            let lrx = (ix0 - win.x) as usize;
                            let lry = (iy0 - win.y) as usize;
                            let lrw = (ix1 - ix0) as usize;
                            let lrh = (iy1 - iy0) as usize;
                            // SAFETY: Valid mapped SHM and VRAM buffers, clipped to window bounds.
                            unsafe {
                                Surface::blit_window_u64(
                                    src, win.w, win.h, vram, self.screen_w, self.screen_h,
                                    win.x, win.y, lrx, lry, lrw, lrh,
                                );
                            }
                            merge_into(&mut merged, ix0 as usize, iy0 as usize, lrw, lrh);
                        }
                    }
                    if let Some((rx, ry, rw, rh)) = win.dirty_rect.take() {
                        // SAFETY: Valid mapped SHM and VRAM buffers, pitch-aware window blit.
                        unsafe {
                            Surface::blit_window_u64(
                                src, win.w, win.h, vram, self.screen_w, self.screen_h,
                                win.x, win.y, rx, ry, rw, rh,
                            );
                        }
                        let sx0 = (win.x + rx as isize).max(0) as usize;
                        let sy0 = (win.y + ry as isize).max(0) as usize;
                        merge_into(&mut merged, sx0, sy0, rw, rh);
                        drew_any = true;
                    }
                    for b in 0..2 {
                        if win.pending_release[b] {
                            win.pending_release[b] = false;
                            if let Some(p) = win.shm_buffers[b] {
                                // SAFETY: Valid mapped SHM header with Futex Release Fence.
                                unsafe { SwapchainShmHeader::release_to_app(p); }
                            }
                        }
                    }
                }
            }
            if !drew_any && self.windows.is_empty() {
                // SAFETY: `vram` mapped for `screen_w * screen_h` 32bpp pixels.
                let mut vram_view = unsafe { Surface::from_raw(self.screen_w, self.screen_h, vram) };
                vram_view.clear(COLOR_BLACK);
                merge_into(&mut merged, 0, 0, self.screen_w, self.screen_h);
            }

            if self.cursor_dirty || merged.is_some() {
                // SAFETY: `vram` mapped for `screen_w * screen_h` 32bpp pixels.
                let mut vram_view = unsafe { Surface::from_raw(self.screen_w, self.screen_h, vram) };
                vram_view.draw_cursor(self.cursor_x, self.cursor_y);
                let cx = self.cursor_x.max(0) as usize;
                let cy = self.cursor_y.max(0) as usize;
                merge_into(&mut merged, cx, cy, 16, 16);
            }
        }
        self.prev_cursor_x = self.cursor_x;
        self.prev_cursor_y = self.cursor_y;
        self.cursor_dirty = false;
        merged
    }
}

extern "C" fn vsync_compositor_worker() -> ! {
    let _ = quark_rt::syscall::sys_apply_profile_cap();
    let mut last_flush_ns = 0u64;
    loop {
        VSYNC_SIGNAL.wait_while(0, 0);
        let now = sys_clock_monotonic_ns();
        if last_flush_ns != 0 {
            let dt = now.saturating_sub(last_flush_ns);
            if dt < VSYNC_PERIOD_NS {
                let rem_us = ((VSYNC_PERIOD_NS - dt) / 1000) as usize;
                if rem_us > 0 {
                    sys_thread_usleep(rem_us.min(16_666));
                }
            }
        }

        let (rect_opt, ring_opt, fb_phone) = {
            STATE_LOCK.lock();
            VSYNC_SIGNAL.reset(0);
            // SAFETY: Protected by `STATE_LOCK`.
            let res = unsafe {
                let disp = addr_of_mut!(DISP_STATE).as_mut().and_then(|o| o.as_mut()).unwrap();
                let r = disp.composite_pending();
                (r, disp.fb_ring, disp.fb_phone)
            };
            STATE_LOCK.unlock();
            res
        };

        if let Some((rx, ry, rw, rh)) = rect_opt {
            let mut pushed = false;
            if let Some(ring) = ring_opt {
                let cmd = GpuRingCmd {
                    opcode: GPU_CMD_FLUSH_RECT,
                    flags: 0,
                    x: rx as u32,
                    y: ry as u32,
                    w: rw as u32,
                    h: rh as u32,
                    arg0: 0,
                    arg1: 0,
                };
                pushed = ring.try_push(&cmd);
            }
            if !pushed {
                let packed_xy = (rx & 0xFFFF) | ((ry & 0xFFFF) << 16);
                let packed_wh = (rw & 0xFFFF) | ((rh & 0xFFFF) << 16);
                let _ = fb_phone.call_notify(FB_FLUSH, packed_xy, packed_wh, 0, 0);
            }
            last_flush_ns = sys_clock_monotonic_ns();
        }
    }
}

struct DisplayRpcHandler;

impl IpcServer for DisplayRpcHandler {
    fn handle_call(&mut self, call: &IpcCallItem, answerbox: &Answerbox) -> Result<(), Errno> {
        match call.method {
            DISPLAY_GET_SHM => {
                let idx = call.args[0].min(1);
                let win_id = call.args[1];
                STATE_LOCK.lock();
                // SAFETY: Protected by `STATE_LOCK`.
                let res = unsafe {
                    let disp = addr_of_mut!(DISP_STATE).as_mut().and_then(|o| o.as_mut()).unwrap();
                    let (sw, sh) = (disp.screen_w, disp.screen_h);
                    match disp.get_window_owned_mut(win_id, call.task_id) {
                        Ok(win) => match win.alloc_swapchain() {
                            Ok(()) => Ok((
                                win.shm_buffers[idx].or(win.shm_buffers[0]),
                                win.shm_bytes,
                                sw,
                                sh,
                            )),
                            Err(e) => Err(e),
                        },
                        Err(e) => Err(e),
                    }
                };
                STATE_LOCK.unlock();

                let (ptr_opt, bytes, sw, sh) = match res {
                    Ok(vals) => vals,
                    Err(err) => {
                        answerbox.answer_err(call.call_id, err);
                        return Err(err);
                    }
                };

                if let Some(ptr) = ptr_opt {
                    match sys_ipc_share_out_for_call(call.call_id, VirtAddr::new(ptr as usize), bytes) {
                        Ok(token) => {
                            answerbox.answer(call.call_id, Errno::EOk, token, sw, sh, 2);
                            return Ok(());
                        }
                        Err(err) => {
                            answerbox.answer_err(call.call_id, err);
                            return Err(err);
                        }
                    }
                }
                answerbox.answer_err(call.call_id, Errno::ENoEnt);
                Err(Errno::ENoEnt)
            }
            IPC_M_SHARE_IN | IPC_M_SHARE_OUT => {
                if !call.is_notification {
                    answerbox.answer_ok(call.call_id, 0, 0);
                }
                Ok(())
            }
            DISPLAY_CREATE_WINDOW => {
                let x = (call.args[0] & 0xFFFF) as u16 as i16 as isize;
                let y = ((call.args[0] >> 16) & 0xFFFF) as u16 as i16 as isize;
                let req_w = call.args[1] & 0xFFFF;
                let req_h = (call.args[1] >> 16) & 0xFFFF;
                STATE_LOCK.lock();
                // SAFETY: Protected by `STATE_LOCK`.
                let create_res = unsafe {
                    let disp = addr_of_mut!(DISP_STATE).as_mut().and_then(|o| o.as_mut()).unwrap();
                    if disp.windows.len() >= MAX_WINDOWS {
                        Err(Errno::ENoMem)
                    } else {
                        let id = disp.next_win_id;
                        disp.next_win_id += 1;
                        let mut win = WindowInfo {
                            id,
                            owner_task_id: call.task_id,
                            x,
                            y,
                            w: req_w.max(1).min(disp.screen_w),
                            h: req_h.max(1).min(disp.screen_h),
                            shm_buffers: [None, None],
                            shm_bytes: 0,
                            front_idx: 0,
                            dirty_rect: None,
                            pending_release: [false, false],
                            active: true,
                        };
                        match win.alloc_swapchain() {
                            Ok(()) => {
                                disp.windows.push(win);
                                Ok(id)
                            }
                            Err(e) => Err(e),
                        }
                    }
                };
                STATE_LOCK.unlock();
                match create_res {
                    Ok(id) => {
                        answerbox.answer_ok(call.call_id, id, 0);
                        Ok(())
                    }
                    Err(err) => {
                        answerbox.answer_err(call.call_id, err);
                        Err(err)
                    }
                }
            }
            DISPLAY_UPDATE_WINDOW => {
                let win_id = call.args[0];
                let dx = call.args[1] & 0xFFFF;
                let dy = (call.args[1] >> 16) & 0xFFFF;
                let dw = call.args[2] & 0xFFFF;
                let dh = (call.args[2] >> 16) & 0xFFFF;
                let buf_idx = call.args[3] & 1;

                STATE_LOCK.lock();
                // SAFETY: Protected by `STATE_LOCK`.
                let update_res = unsafe {
                    let disp = addr_of_mut!(DISP_STATE).as_mut().and_then(|o| o.as_mut()).unwrap();
                    let pos = if win_id != 0 {
                        disp.windows.iter().position(|w| w.id == win_id)
                    } else if !disp.windows.is_empty() {
                        Some(0)
                    } else {
                        None
                    };
                    if let Some(p) = pos {
                        if disp.windows[p].owner_task_id != call.task_id {
                            Err(Errno::EPerm)
                        } else {
                            let win = &mut disp.windows[p];
                            if win.shm_buffers[buf_idx].is_some() {
                                let prev_idx = win.front_idx;
                                if prev_idx != buf_idx && !win.pending_release[prev_idx] {
                                    if let Some(prev_p) = win.shm_buffers[prev_idx] {
                                        SwapchainShmHeader::release_to_app(prev_p);
                                    }
                                }
                                win.front_idx = buf_idx;
                                win.pending_release[buf_idx] = true;
                            }
                            win.merge_dirty(dx, dy, dw, dh);
                            disp.frame_dirty = true;
                            VSYNC_SIGNAL.signal(1);
                            Ok(())
                        }
                    } else {
                        Err(Errno::ENoEnt)
                    }
                };
                STATE_LOCK.unlock();

                match update_res {
                    Ok(()) => {
                        if !call.is_notification {
                            answerbox.answer_ok(call.call_id, 0, 0);
                        }
                        Ok(())
                    }
                    Err(err) => {
                        if !call.is_notification {
                            answerbox.answer_err(call.call_id, err);
                        }
                        Err(err)
                    }
                }
            }
            DISPLAY_DESTROY_WINDOW => {
                let win_id = call.args[0];
                STATE_LOCK.lock();
                // SAFETY: Protected by `STATE_LOCK`.
                let destroy_res = unsafe {
                    let disp = addr_of_mut!(DISP_STATE).as_mut().and_then(|o| o.as_mut()).unwrap();
                    if let Some(pos) = disp.windows.iter().position(|w| w.id == win_id) {
                        if disp.windows[pos].owner_task_id != call.task_id {
                            Err(Errno::EPerm)
                        } else {
                            let mut win = disp.windows.remove(pos);
                            win.destroy_swapchain();
                            disp.frame_dirty = true;
                            VSYNC_SIGNAL.signal(1);
                            Ok(())
                        }
                    } else {
                        Err(Errno::ENoEnt)
                    }
                };
                STATE_LOCK.unlock();
                match destroy_res {
                    Ok(()) => {
                        answerbox.answer_ok(call.call_id, 0, 0);
                        Ok(())
                    }
                    Err(err) => {
                        answerbox.answer_err(call.call_id, err);
                        Err(err)
                    }
                }
            }
            DISPLAY_SET_INPUT_TASK => {
                if (call.task_id.as_u64() != 1 && call.task_id.as_u64() != 2) || call.args[0] == 0 {
                    answerbox.answer_err(call.call_id, Errno::EPerm);
                    return Err(Errno::EPerm);
                }
                STATE_LOCK.lock();
                // SAFETY: Protected by `STATE_LOCK`.
                let set_res = unsafe {
                    let disp = addr_of_mut!(DISP_STATE).as_mut().and_then(|o| o.as_mut()).unwrap();
                    // Caller authorization is enforced above (only ns/init may bind or rebind input_drv).
                    disp.input_task_id = Some(TaskId::new(call.args[0] as u64));
                    Ok::<(), Errno>(())
                };
                STATE_LOCK.unlock();
                match set_res {
                    Ok(()) => {
                        answerbox.answer_ok(call.call_id, 0, 0);
                        Ok(())
                    }
                    Err(err) => {
                        answerbox.answer_err(call.call_id, err);
                        Err(err)
                    }
                }
            }
            IPC_M_PHONE_HUNGUP => {
                if call.task_id.as_u64() != 0 {
                    STATE_LOCK.lock();
                    // SAFETY: Protected by `STATE_LOCK`.
                    unsafe {
                        let disp = addr_of_mut!(DISP_STATE).as_mut().and_then(|o| o.as_mut()).unwrap();
                        let mut removed_any = false;
                        let mut i = 0usize;
                        while i < disp.windows.len() {
                            if disp.windows[i].owner_task_id == call.task_id {
                                let mut win = disp.windows.remove(i);
                                win.destroy_swapchain();
                                removed_any = true;
                            } else {
                                i += 1;
                            }
                        }
                        if removed_any {
                            disp.frame_dirty = true;
                            VSYNC_SIGNAL.signal(1);
                        }
                    }
                    STATE_LOCK.unlock();
                }
                if !call.is_notification {
                    answerbox.answer_ok(call.call_id, 0, 0);
                }
                Ok(())
            }
            DISPLAY_PUSH_INPUT => {
                let (kind, code, value) = (call.args[0], call.args[1], call.args[2]);
                STATE_LOCK.lock();
                // SAFETY: Protected by `STATE_LOCK`.
                let push_res = unsafe {
                    let disp = addr_of_mut!(DISP_STATE).as_mut().and_then(|o| o.as_mut()).unwrap();
                    let authorized = call.task_id.as_u64() != 0 && disp.input_task_id == Some(call.task_id);
                    if !authorized {
                        Err(Errno::EPerm)
                    } else {
                        if kind == INPUT_EV_ABS {
                            let clamped = value.min(32767);
                            if code == 0 {
                                disp.cursor_x = ((clamped * (disp.screen_w - 1)) / 32767) as isize;
                            } else if code == 1 {
                                disp.cursor_y = ((clamped * (disp.screen_h - 1)) / 32767) as isize;
                            }
                            disp.cursor_dirty = true;
                            disp.frame_dirty = true;
                            VSYNC_SIGNAL.signal(1);
                        } else if kind == INPUT_EV_REL {
                            if code == 0 {
                                disp.cursor_x = (disp.cursor_x + value as i32 as isize).clamp(0, disp.screen_w as isize - 1);
                            } else if code == 1 {
                                disp.cursor_y = (disp.cursor_y + value as i32 as isize).clamp(0, disp.screen_h as isize - 1);
                            }
                            disp.cursor_dirty = true;
                            disp.frame_dirty = true;
                            VSYNC_SIGNAL.signal(1);
                        } else if disp.input_queue.len() < 64 {
                            disp.input_queue.push_back(QueuedInput { kind, code, value });
                        }
                        Ok(())
                    }
                };
                STATE_LOCK.unlock();
                match push_res {
                    Ok(()) => {
                        if !call.is_notification {
                            answerbox.answer_ok(call.call_id, 0, 0);
                        }
                        Ok(())
                    }
                    Err(err) => {
                        if !call.is_notification {
                            answerbox.answer_err(call.call_id, err);
                        }
                        Err(err)
                    }
                }
            }
            DISPLAY_GET_EVENT => {
                STATE_LOCK.lock();
                // SAFETY: Protected by `STATE_LOCK`.
                let (ev_opt, cx, cy) = unsafe {
                    let disp = addr_of_mut!(DISP_STATE).as_mut().and_then(|o| o.as_mut()).unwrap();
                    (
                        disp.input_queue.pop_front(),
                        disp.cursor_x.max(0) as usize,
                        disp.cursor_y.max(0) as usize,
                    )
                };
                STATE_LOCK.unlock();
                if let Some(ev) = ev_opt {
                    let packed_xy = (cx & 0xFFFF) | ((cy & 0xFFFF) << 16);
                    answerbox.answer(call.call_id, Errno::EOk, ev.kind, ev.code, ev.value, packed_xy);
                } else {
                    answerbox.answer_ok(call.call_id, 0, 0);
                }
                Ok(())
            }
            _ => {
                if !call.is_notification {
                    answerbox.answer_err(call.call_id, Errno::ENotSup);
                }
                Err(Errno::ENotSup)
            }
        }
    }
}

fn main() -> usize {
    let _ = quark_rt::syscall::sys_apply_profile_cap();
    uprintln!("=======================================================");
    uprintln!("[display] Starting User-Space Display Server...");
    uprintln!("=======================================================");

    let fb_phone = match Phone::connect_to_service(SERVICE_FB) {
        Ok(phone) => phone,
        Err(e) => {
            uprintln!("[display] Failed to connect to SERVICE_FB: {:?}", e);
            return 1;
        }
    };

    let (screen_w, screen_h) = match fb_phone.call_sync(FB_GET_INFO, 0, 0, 0, 0) {
        Ok(ans) => (ans.args[0].max(1), ans.args[1].max(1)),
        Err(_) => (480, 640),
    };

    let vram_ptr = match fb_phone.call_sync(FB_GET_SHM, 0, 0, 0, 0) {
        Ok(ans) => {
            let shm_token = ans.args[0];
            fb_phone
                .share_in_with_flags(VirtAddr::new(0), shm_token, AreaFlags::WRITE_COMBINE)
                .ok()
                .map(|va| va as *mut u32)
        }
        Err(_) => None,
    };

    let fb_ring = match fb_phone.call_sync(FB_SETUP_RING, 0, 0, 0, 0) {
        Ok(ans) if ans.retval == Errno::EOk => {
            let tok = ans.args[0];
            let sz = ans.args[1];
            fb_phone.share_in(VirtAddr::new(0), tok).ok().and_then(|va| {
                // SAFETY: `va` mapped from `fb-drv` SHM Command Ring (`sz` bytes).
                unsafe { SpscShmRing::attach(va as *mut u8, sz) }
            })
        }
        _ => None,
    };

    let ns_phone = Phone::ns();
    let _ = ns_phone.register_service(SERVICE_DISPLAY);
    uprintln!(
        "[display] Registered SERVICE_DISPLAY ({}x{} via IPC SHM).",
        screen_w, screen_h
    );

    if let Ok(input_phone) = Phone::connect_to_service(SERVICE_INPUT) {
        let _ = input_phone.call_sync(INPUT_REGISTER_LISTENER, SERVICE_DISPLAY, 0, 0, 0);
    }

    // SAFETY: Single-threaded initialization prior to spawning VSync compositor worker.
    unsafe {
        let mut disp = DisplayServer {
            fb_phone,
            vram_ptr,
            fb_ring,
            screen_w,
            screen_h,
            cursor_x: (screen_w / 2) as isize,
            cursor_y: (screen_h / 2) as isize,
            prev_cursor_x: (screen_w / 2) as isize,
            prev_cursor_y: (screen_h / 2) as isize,
            cursor_dirty: false,
            frame_dirty: true,
            windows: Vec::new(),
            next_win_id: 1,
            input_queue: VecDeque::new(),
            input_task_id: None,
        };
        if let Some(r) = disp.composite_pending() {
            if let Some(ring) = disp.fb_ring {
                let _ = ring.try_push(&GpuRingCmd {
                    opcode: GPU_CMD_FLUSH_RECT,
                    flags: 0,
                    x: r.0 as u32,
                    y: r.1 as u32,
                    w: r.2 as u32,
                    h: r.3 as u32,
                    arg0: 0,
                    arg1: 0,
                });
            }
        }
        DISP_STATE = Some(disp);
        let _ = read_volatile(&raw const DISP_STATE);
    }

    let _ = sys_thread_create(vsync_compositor_worker as *const () as usize, 0);
    run_event_loop(DisplayRpcHandler);
}

quark_rt::entry!(main);

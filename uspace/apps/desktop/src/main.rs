//! QuarkOS Symbian S60 Desktop Environment (`desktop`).
//!
//! Pure user-space graphical application communicating strictly over IPC with
//! `servers/display` (which in turn composites onto `fb-drv` and receives events
//! from `input-drv`):
//! - Maps shared compositor surface via `DISPLAY_GET_SHM` (`IPC_M_SHARE_IN`)
//! - Renders the 480x640 Symbian OS (Nokia S60) portrait interface
//! - Handles interactive Terminal, Calculator, and Options Softkey events via `DISPLAY_GET_EVENT`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use quark_abi::types::VirtAddr;
use quark_gui::{
    Color, Surface, COLOR_BLACK, COLOR_CALC_DISPLAY, COLOR_LIGHT_GRAY,
    COLOR_SYMBIAN_BG_BOT, COLOR_SYMBIAN_BG_TOP, COLOR_SYMBIAN_BUTTON_BOT,
    COLOR_SYMBIAN_BUTTON_TOP, COLOR_SYMBIAN_CYAN, COLOR_SYMBIAN_GOLD,
    COLOR_SYMBIAN_GREEN, COLOR_SYMBIAN_HEADER_BOT, COLOR_SYMBIAN_HEADER_TOP,
    COLOR_TERMINAL_BG, COLOR_TERMINAL_FG, COLOR_WHITE,
};
use quark_ipc::client::Phone;
use quark_ipc::protocol::{
    DISPLAY_CREATE_WINDOW, DISPLAY_GET_EVENT, DISPLAY_GET_SHM, DISPLAY_UPDATE_WINDOW,
    INPUT_EV_BTN, INPUT_EV_CHAR, SERVICE_DISPLAY, SWAPCHAIN_HEADER_BYTES, SwapchainShmHeader,
};
use quark_rt::syscall::{sys_clock_monotonic_ns, sys_thread_usleep};
use quark_rt::uprintln;

const SCREEN_W: usize = 480;
const SCREEN_H: usize = 640;
const FRAME_PERIOD_NS: u64 = 16_666_667; // 60 FPS pacing

const TERM_X: isize = 8;
const TERM_Y: isize = 138;
const TERM_W: usize = 464;
const TERM_H: usize = 230;

const CALC_X: isize = 8;
const CALC_Y: isize = 374;
const CALC_W: usize = 228;
const CALC_H: usize = 224;

const SYS_X: isize = 244;
const SYS_Y: isize = 374;
const SYS_W: usize = 228;
const SYS_H: usize = 224;

const SOFTKEY_Y: isize = 602;
const SOFTKEY_H: usize = 38;

struct SymbianDesktop {
    disp_phone: Phone,
    canvas: Surface,
    shm_bufs: [Option<*mut u32>; 2],
    back_idx: usize,
    zero_copy: bool,
    term_win_id: usize,
    term_line: String,
    calc_val: String,
    options_open: bool,
}

impl SymbianDesktop {
    fn rebind_backbuffer(&mut self) {
        if self.zero_copy {
            if let Some(ptr) = self.shm_bufs[self.back_idx] {
                // SAFETY: Acquire release fence via Futex before writing pixels after `SWAPCHAIN_HEADER_BYTES`.
                unsafe {
                    SwapchainShmHeader::acquire_for_app(ptr, 50_000_000);
                    self.canvas.rebind_raw(ptr.add(SWAPCHAIN_HEADER_BYTES / 4), SCREEN_W * SCREEN_H);
                }
            }
        }
    }

    fn flush_rect(&mut self, dx: usize, dy: usize, dw: usize, dh: usize) {
        let presented_idx = self.back_idx;
        if let Some(ptr) = self.shm_bufs[presented_idx] {
            if !self.zero_copy {
                // SAFETY: Fallback copy into pixel payload past header.
                unsafe { self.canvas.copy_to_raw(ptr.add(SWAPCHAIN_HEADER_BYTES / 4), SCREEN_W * SCREEN_H); }
            }
            // SAFETY: Publish completed frame and mark ownership transferred to compositor.
            unsafe { SwapchainShmHeader::mark_submitted(ptr); }
        }
        let packed_xy = (dx & 0xFFFF) | ((dy & 0xFFFF) << 16);
        let packed_wh = (dw & 0xFFFF) | ((dh & 0xFFFF) << 16);
        let _ = self.disp_phone.call_notify(
            DISPLAY_UPDATE_WINDOW,
            self.term_win_id,
            packed_xy,
            packed_wh,
            presented_idx,
        );
        if self.shm_bufs[1].is_some() {
            self.back_idx ^= 1;
        }
    }

    fn render_symbian_ui(&mut self) {
        let c = &mut self.canvas;
        c.fill_gradient_v(0, 0, SCREEN_W, SCREEN_H, COLOR_SYMBIAN_BG_TOP, COLOR_SYMBIAN_BG_BOT);

        // 1. Top Status Bar
        c.fill_gradient_v(0, 0, SCREEN_W, 34, COLOR_SYMBIAN_HEADER_TOP, COLOR_SYMBIAN_HEADER_BOT);
        c.fill_rect(0, 33, SCREEN_W, 1, COLOR_SYMBIAN_CYAN);
        for (i, h) in [4, 6, 8, 10, 12, 14, 16].iter().enumerate() {
            c.fill_rect(8 + (i * 3) as isize, 25 - *h as isize, 2, *h, COLOR_SYMBIAN_GREEN);
        }
        c.draw_3d_bevel(32, 7, 34, 18, true);
        c.fill_rect(33, 8, 32, 16, Color(0xFF00_2850));
        c.draw_text(35, 9, "3.5G", COLOR_SYMBIAN_CYAN, None);
        c.draw_text(72, 9, "CellOS QuarkOS", COLOR_WHITE, None);
        c.draw_text(230, 9, "General", COLOR_LIGHT_GRAY, None);
        c.draw_3d_bevel(370, 8, 34, 17, false);
        for b in 0..5 {
            c.fill_rect(373 + (b * 5) as isize, 11, 4, 11, COLOR_SYMBIAN_GREEN);
        }
        c.fill_rect(404, 13, 3, 7, COLOR_LIGHT_GRAY);
        c.draw_text(418, 9, "16:20", COLOR_SYMBIAN_GOLD, None);

        // 2. Active Standby Banner
        c.fill_gradient_v(0, 35, SCREEN_W, 30, Color(0xFF07_2038), Color(0xFF03_1424));
        c.draw_text(12, 42, "Friday 27-Nov-2026 | No calendar entries", COLOR_LIGHT_GRAY, None);

        // 3. Quick App Shortcut Dock
        c.fill_gradient_v(0, 66, SCREEN_W, 66, Color(0xFF0B_2B48), Color(0xFF05_182A));
        for (glyph, label, ax) in [
            (">_", "Terminal", 14),
            ("+=", "Calc", 106),
            ("CPU", "SysInfo", 198),
            ("DIR", "Files", 290),
            ("APP", "Menu", 382),
        ] {
            c.fill_gradient_v(ax, 70, 80, 56, Color(0xFF1C_4C74), Color(0xFF0E_2B44));
            c.draw_3d_bevel(ax, 70, 80, 56, true);
            let gx = ax + (80 - (glyph.len() * 8) as isize) / 2;
            c.draw_text(gx, 76, glyph, COLOR_SYMBIAN_CYAN, None);
            let lx = ax + (80 - (label.len() * 8) as isize) / 2;
            c.draw_text(lx, 100, label, COLOR_WHITE, None);
        }

        // 4. Terminal Applet
        c.fill_gradient_v(TERM_X, TERM_Y, TERM_W, 24, Color(0xFF00_66B2), Color(0xFF00_3366));
        c.draw_3d_bevel(TERM_X, TERM_Y, TERM_W, 24, true);
        c.draw_text(TERM_X + 8, TERM_Y + 4, ">_ Terminal Shell - hsh (S60 v0.1)", COLOR_WHITE, None);
        c.fill_rect(TERM_X, TERM_Y + 24, TERM_W, TERM_H - 24, COLOR_TERMINAL_BG);
        c.draw_3d_bevel(TERM_X, TERM_Y, TERM_W, TERM_H, false);
        c.draw_text(TERM_X + 8, TERM_Y + 30, "Symbian OS (QuarkOS Microkernel S60 Port)", COLOR_TERMINAL_FG, Some(COLOR_TERMINAL_BG));
        c.draw_text(TERM_X + 8, TERM_Y + 48, "Drivers: fb-drv, input-drv (User DDI/IPC)", COLOR_TERMINAL_FG, Some(COLOR_TERMINAL_BG));
        c.draw_text(TERM_X + 8, TERM_Y + 66, "root@symbian:/# ", COLOR_SYMBIAN_CYAN, Some(COLOR_TERMINAL_BG));
        c.draw_text(TERM_X + 8 + 16 * 8, TERM_Y + 66, &self.term_line, COLOR_WHITE, Some(COLOR_TERMINAL_BG));
        let cur_x = TERM_X + 8 + ((16 + self.term_line.len()) * 8) as isize;
        c.fill_rect(cur_x, TERM_Y + 66, 8, 16, COLOR_SYMBIAN_GREEN);

        // 5. Phone Calculator Applet
        c.fill_gradient_v(CALC_X, CALC_Y, CALC_W, 22, Color(0xFF00_66B2), Color(0xFF00_3366));
        c.draw_3d_bevel(CALC_X, CALC_Y, CALC_W, 22, true);
        c.draw_text(CALC_X + 8, CALC_Y + 3, "Calculator", COLOR_WHITE, None);
        c.fill_rect(CALC_X, CALC_Y + 22, CALC_W, CALC_H - 22, Color(0xFF08_1E33));
        c.draw_3d_bevel(CALC_X, CALC_Y, CALC_W, CALC_H, false);
        c.fill_rect(CALC_X + 6, CALC_Y + 26, CALC_W - 12, 26, COLOR_CALC_DISPLAY);
        c.draw_3d_bevel(CALC_X + 6, CALC_Y + 26, CALC_W - 12, 26, false);
        let tx = (CALC_X + CALC_W as isize - 18) - (self.calc_val.len() * 8) as isize;
        c.draw_text(tx.max(CALC_X + 10), CALC_Y + 31, &self.calc_val, COLOR_BLACK, Some(COLOR_CALC_DISPLAY));

        let rows = [
            ["C", "(", ")", "/"],
            ["7", "8", "9", "*"],
            ["4", "5", "6", "-"],
            ["1", "2", "3", "+"],
            ["0", ".", "+/-", "="],
        ];
        for (r, row) in rows.iter().enumerate() {
            let by = 432 + (r * 28) as isize;
            for (col, label) in row.iter().enumerate() {
                let bx = 14 + (col * 54) as isize;
                c.fill_gradient_v(bx, by, 48, 24, COLOR_SYMBIAN_BUTTON_TOP, COLOR_SYMBIAN_BUTTON_BOT);
                c.draw_3d_bevel(bx, by, 48, 24, true);
                let lx = bx + (48 - (label.len() * 8) as isize) / 2;
                c.draw_text(lx, by + 4, label, COLOR_WHITE, None);
            }
        }

        // 6. Device Info Widget
        c.fill_gradient_v(SYS_X, SYS_Y, SYS_W, 22, Color(0xFF00_4E8C), Color(0xFF00_264A));
        c.draw_3d_bevel(SYS_X, SYS_Y, SYS_W, 22, true);
        c.draw_text(SYS_X + 8, SYS_Y + 3, "Device Info", COLOR_WHITE, None);
        c.fill_rect(SYS_X, SYS_Y + 22, SYS_W, SYS_H - 22, Color(0xFF08_1E33));
        c.draw_3d_bevel(SYS_X, SYS_Y, SYS_W, SYS_H, false);
        c.draw_text(SYS_X + 8, SYS_Y + 36, "Model: Nokia QuarkOS", COLOR_WHITE, None);
        c.draw_text(SYS_X + 8, SYS_Y + 60, "OS: Symbian S60/Rust", COLOR_SYMBIAN_CYAN, None);
        c.draw_text(SYS_X + 8, SYS_Y + 84, "Kernel: True Microkernel", COLOR_SYMBIAN_GREEN, None);
        c.draw_text(SYS_X + 8, SYS_Y + 108, "Display: 480x640 IPC", COLOR_LIGHT_GRAY, None);
        c.draw_text(SYS_X + 8, SYS_Y + 132, "Modem: 3.5G HSPA Active", COLOR_SYMBIAN_CYAN, None);

        // 7. Bottom Softkey Bar
        c.fill_gradient_v(0, SOFTKEY_Y, SCREEN_W, SOFTKEY_H, Color(0xFF0E_3050), Color(0xFF05_182A));
        for (bx, label, col) in [(8, "Options", COLOR_WHITE), (180, "Menu", COLOR_SYMBIAN_CYAN), (352, "Exit", COLOR_WHITE)] {
            c.fill_gradient_v(bx, SOFTKEY_Y + 4, 120, 28, Color(0xFF19_456C), Color(0xFF0D_2942));
            c.draw_3d_bevel(bx, SOFTKEY_Y + 4, 120, 28, true);
            let lx = bx + (120 - (label.len() * 8) as isize) / 2;
            c.draw_text(lx, SOFTKEY_Y + 10, label, col, None);
        }

        if self.options_open {
            c.draw_3d_bevel(8, 416, 210, 180, true);
            c.fill_rect(10, 418, 206, 176, Color(0xFF09_1F36));
            c.fill_gradient_v(11, 419, 204, 22, Color(0xFF00_66B2), Color(0xFF00_3366));
            c.draw_text(16, 422, "Symbian Menu", COLOR_WHITE, None);
            c.draw_text(18, 448, ">_ 1. Terminal Shell", COLOR_WHITE, None);
            c.draw_text(18, 472, "[=] 2. Calculator", COLOR_WHITE, None);
            c.draw_text(18, 496, "[i] 3. Device Info", COLOR_WHITE, None);
            c.draw_text(18, 520, "[x] 4. Close Menu", COLOR_SYMBIAN_CYAN, None);
        }
    }

    fn handle_calc_button(&mut self, label: &str) {
        match label {
            "C" => {
                self.calc_val.clear();
                self.calc_val.push('0');
            }
            "=" => {
                if let Some(res) = eval_simple_expr(&self.calc_val) {
                    self.calc_val.clear();
                    push_i64(&mut self.calc_val, res);
                }
            }
            "+/-" => {
                if self.calc_val.starts_with('-') {
                    self.calc_val.remove(0);
                } else if self.calc_val != "0" {
                    self.calc_val.insert(0, '-');
                }
            }
            _ => {
                if self.calc_val == "0" || self.calc_val == "3.1415926" {
                    self.calc_val.clear();
                }
                if self.calc_val.len() < 18 {
                    self.calc_val.push_str(label);
                }
            }
        }
    }

    fn handle_click(&mut self, cx: isize, cy: isize) {
        if cy >= SOFTKEY_Y {
            if (8..=128).contains(&cx) || (180..=300).contains(&cx) {
                self.options_open = !self.options_open;
            } else if (352..=472).contains(&cx) {
                self.options_open = false;
            }
            return;
        }
        if (382..=462).contains(&cx) && (70..=126).contains(&cy) {
            self.options_open = !self.options_open;
            return;
        }
        if self.options_open {
            if (10..=216).contains(&cx) && (515..=545).contains(&cy) || !(8..=218).contains(&cx) || !(416..=596).contains(&cy) {
                self.options_open = false;
            }
            return;
        }
        let rows = [
            ["C", "(", ")", "/"],
            ["7", "8", "9", "*"],
            ["4", "5", "6", "-"],
            ["1", "2", "3", "+"],
            ["0", ".", "+/-", "="],
        ];
        for (r, row) in rows.iter().enumerate() {
            let by = 432 + (r * 28) as isize;
            if cy >= by && cy < by + 24 {
                for (col, label) in row.iter().enumerate() {
                    let bx = 14 + (col * 54) as isize;
                    if cx >= bx && cx < bx + 48 {
                        self.handle_calc_button(label);
                        return;
                    }
                }
            }
        }
    }
}

fn push_i64(out: &mut String, mut val: i64) {
    if val == 0 {
        out.push('0');
        return;
    }
    if val < 0 {
        out.push('-');
        val = val.wrapping_neg();
    }
    let mut digits = [0u8; 20];
    let mut len = 0usize;
    while val > 0 && len < digits.len() {
        digits[len] = b'0' + (val % 10) as u8;
        val /= 10;
        len += 1;
    }
    for i in (0..len).rev() {
        out.push(digits[i] as char);
    }
}

fn eval_simple_expr(expr: &str) -> Option<i64> {
    for op in ['+', '-', '*', '/'] {
        if let Some(pos) = expr[1..].find(op) {
            let split = pos + 1;
            let lhs: i64 = expr[..split].trim().parse().ok()?;
            let rhs: i64 = expr[split + 1..].trim().parse().ok()?;
            return match op {
                '+' => Some(lhs.saturating_add(rhs)),
                '-' => Some(lhs.saturating_sub(rhs)),
                '*' => Some(lhs.saturating_mul(rhs)),
                '/' => if rhs != 0 { Some(lhs / rhs) } else { None },
                _ => None,
            };
        }
    }
    expr.trim().parse().ok()
}

fn main() -> usize {
    let _ = quark_rt::syscall::sys_apply_profile_cap();
    uprintln!("=======================================================");
    uprintln!("[desktop] Launching Symbian S60 User-Space Desktop...");
    uprintln!("=======================================================");

    let disp_phone = match Phone::connect_to_service(SERVICE_DISPLAY) {
        Ok(phone) => phone,
        Err(e) => {
            uprintln!("[desktop] Failed to connect to SERVICE_DISPLAY: {:?}", e);
            return 1;
        }
    };

    let term_win_id = disp_phone
        .call_sync(DISPLAY_CREATE_WINDOW, 0, SCREEN_W | (SCREEN_H << 16), 0, 0)
        .map(|a| a.args[0])
        .unwrap_or(1);

    let shm0 = match disp_phone.call_sync(DISPLAY_GET_SHM, 0, term_win_id, 0, 0) {
        Ok(ans) => {
            let token = ans.args[0];
            disp_phone
                .share_in(VirtAddr::new(0), token)
                .ok()
                .map(|va| va as *mut u32)
        }
        Err(_) => None,
    };
    let shm1 = match disp_phone.call_sync(DISPLAY_GET_SHM, 1, term_win_id, 0, 0) {
        Ok(ans) => {
            let token = ans.args[0];
            disp_phone
                .share_in(VirtAddr::new(0), token)
                .ok()
                .map(|va| va as *mut u32)
        }
        Err(_) => None,
    };

    let (canvas, zero_copy) = if let Some(ptr0) = shm0 {
        // SAFETY: `shm0` mapped with 4KB `SwapchainShmHeader` followed by `SCREEN_W * SCREEN_H` 32bpp pixels.
        (unsafe { Surface::from_raw(SCREEN_W, SCREEN_H, ptr0.add(SWAPCHAIN_HEADER_BYTES / 4)) }, true)
    } else {
        (Surface::new(SCREEN_W, SCREEN_H), false)
    };

    let mut app = SymbianDesktop {
        disp_phone,
        canvas,
        shm_bufs: [shm0, shm1],
        back_idx: 0,
        zero_copy,
        term_win_id,
        term_line: String::from("uname -a"),
        calc_val: String::from("3.1415926"),
        options_open: false,
    };

    let t_start = sys_clock_monotonic_ns();
    app.render_symbian_ui();
    app.flush_rect(0, 0, SCREEN_W, SCREEN_H);
    let render_us = (sys_clock_monotonic_ns().saturating_sub(t_start)) / 1000;

    // Seed second swapchain buffer pixel area with initial frame so subsequent dirty-rect updates match.
    if let (Some(p0), Some(p1)) = (app.shm_bufs[0], app.shm_bufs[1]) {
        // SAFETY: Both swapchain SHM pixel spans past `SWAPCHAIN_HEADER_BYTES` are non-overlapping.
        unsafe {
            core::ptr::copy_nonoverlapping(
                p0.add(SWAPCHAIN_HEADER_BYTES / 4),
                p1.add(SWAPCHAIN_HEADER_BYTES / 4),
                SCREEN_W * SCREEN_H,
            );
        }
    }

    uprintln!("[desktop] QuarkOS Symbian S60 GUI rendered via pure IPC!");
    uprintln!(
        "[desktop] Benchmark: zero-copy swapchain frame0={} us ({})",
        render_us,
        if zero_copy { "SHM direct" } else { "fallback" }
    );

    // 60 FPS paced interactive IPC event loop
    loop {
        let frame_start = sys_clock_monotonic_ns();
        let mut dirty_rect: Option<(usize, usize, usize, usize)> = None;

        for _ in 0..8 {
            let Ok(ans) = app.disp_phone.call_sync(DISPLAY_GET_EVENT, 0, 0, 0, 0) else {
                break;
            };
            let kind = ans.args[0];
            if kind == 0 {
                break;
            }
            if kind == INPUT_EV_CHAR {
                let ch = ans.args[2] as u8;
                if ch == 8 || ch == 127 {
                    app.term_line.pop();
                } else if ch == 13 || ch == 10 {
                    app.term_line.clear();
                } else if (32..=126).contains(&ch) && app.term_line.len() < 32 {
                    app.term_line.push(ch as char);
                }
                dirty_rect = Some(match dirty_rect {
                    Some(_) => (0, 0, SCREEN_W, SCREEN_H),
                    None => (TERM_X as usize, TERM_Y as usize, TERM_W, TERM_H),
                });
            } else if kind == INPUT_EV_BTN && ans.args[2] == 1 {
                let cx = (ans.args[3] & 0xFFFF) as isize;
                let cy = ((ans.args[3] >> 16) & 0xFFFF) as isize;
                app.handle_click(cx, cy);
                dirty_rect = Some((0, 0, SCREEN_W, SCREEN_H));
            }
        }

        if let Some((dx, dy, dw, dh)) = dirty_rect {
            app.rebind_backbuffer();
            app.render_symbian_ui();
            app.flush_rect(dx, dy, dw, dh);
        }

        let elapsed = sys_clock_monotonic_ns().saturating_sub(frame_start);
        if elapsed < FRAME_PERIOD_NS {
            let rem_us = ((FRAME_PERIOD_NS - elapsed) / 1000) as usize;
            if rem_us > 0 {
                sys_thread_usleep(rem_us.min(16_666));
            }
        }
    }
}

quark_rt::entry!(main);

//! GUI Widgets: Taskbar, Terminal, and Calculator.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use crate::color::{
    COLOR_BLACK, COLOR_CALC_DISPLAY, COLOR_GOLD_TEXT,
    COLOR_LIGHT_GRAY, COLOR_TASKBAR_BG, COLOR_TERMINAL_BG,
    COLOR_TERMINAL_FG,
};
use crate::font::{FONT_HEIGHT, FONT_WIDTH};
use crate::surface::Surface;

/// Bottom desktop taskbar.
pub struct Taskbar {
    pub screen_width: usize,
    pub screen_height: usize,
    pub height: usize,
    pub time_str: String,
}

impl Taskbar {
    pub fn new(screen_width: usize, screen_height: usize) -> Self {
        Self {
            screen_width,
            screen_height,
            height: 28,
            time_str: String::from("16:20"),
        }
    }

    pub fn draw(&self, target: &mut Surface) {
        let bar_y = self.screen_height.saturating_sub(self.height) as isize;

        // 1. Taskbar background
        target.fill_rect(0, bar_y, self.screen_width, self.height, COLOR_TASKBAR_BG);
        target.draw_line(
            0,
            bar_y,
            self.screen_width as isize - 1,
            bar_y,
            COLOR_LIGHT_GRAY,
        );

        // 2. Start / QuarkOS button
        let btn_x = 4;
        let btn_y = bar_y + 3;
        let btn_w = 84;
        let btn_h = 22;
        target.fill_rect(btn_x, btn_y, btn_w, btn_h, COLOR_LIGHT_GRAY);
        target.draw_3d_bevel(btn_x, btn_y, btn_w, btn_h, true);
        target.draw_text(
            btn_x + 8,
            btn_y + 4,
            "QuarkOS",
            COLOR_BLACK,
            Some(COLOR_LIGHT_GRAY),
        );

        // 3. Taskbar Window Tabs
        let tab_w = 110;
        let tab_h = 22;

        // Terminal tab (Active)
        let tab1_x = btn_x + btn_w as isize + 6;
        target.fill_rect(tab1_x, btn_y, tab_w, tab_h, COLOR_LIGHT_GRAY);
        target.draw_3d_bevel(tab1_x, btn_y, tab_w, tab_h, false); // recessed
        target.draw_text(
            tab1_x + 8,
            btn_y + 4,
            ">_ Terminal",
            COLOR_BLACK,
            Some(COLOR_LIGHT_GRAY),
        );

        // Calculator tab
        let tab2_x = tab1_x + tab_w as isize + 4;
        target.fill_rect(tab2_x, btn_y, tab_w, tab_h, COLOR_LIGHT_GRAY);
        target.draw_3d_bevel(tab2_x, btn_y, tab_w, tab_h, true);
        target.draw_text(
            tab2_x + 8,
            btn_y + 4,
            "Calculator",
            COLOR_BLACK,
            Some(COLOR_LIGHT_GRAY),
        );

        // 4. System Tray Clock (Right-aligned recessed box)
        let clock_w = 60;
        let clock_h = 22;
        let clock_x = self.screen_width as isize - clock_w as isize - 6;
        target.fill_rect(clock_x, btn_y, clock_w, clock_h, COLOR_TASKBAR_BG);
        target.draw_3d_bevel(clock_x, btn_y, clock_w, clock_h, false);
        target.draw_text(
            clock_x + 10,
            btn_y + 4,
            &self.time_str,
            COLOR_GOLD_TEXT,
            Some(COLOR_TASKBAR_BG),
        );
    }
}

/// Terminal Widget rendering an interactive-like shell window.
pub struct TerminalWidget {
    pub lines: Vec<String>,
    pub prompt: String,
}

impl TerminalWidget {
    pub fn new() -> Self {
        Self {
            lines: Vec::new(),
            prompt: String::from("root@quarkos:/# "),
        }
    }

    pub fn draw(&self, target: &mut Surface, x: isize, y: isize, w: usize, h: usize) {
        // Inner recessed border
        target.draw_3d_bevel(x, y, w, h, false);
        target.fill_rect(x + 2, y + 2, w.saturating_sub(4), h.saturating_sub(4), COLOR_TERMINAL_BG);

        let start_x = x + 8;
        let mut cur_y = y + 8;

        // Render previous output lines
        for line in &self.lines {
            if (cur_y + FONT_HEIGHT as isize) > (y + h as isize - 10) {
                break;
            }
            target.draw_text(start_x, cur_y, line, COLOR_TERMINAL_FG, Some(COLOR_TERMINAL_BG));
            cur_y += FONT_HEIGHT as isize + 2;
        }

        // Render active prompt line with cursor
        if (cur_y + FONT_HEIGHT as isize) <= (y + h as isize - 10) {
            target.draw_text(start_x, cur_y, &self.prompt, COLOR_GOLD_TEXT, Some(COLOR_TERMINAL_BG));
            let cursor_x = start_x + (self.prompt.len() * FONT_WIDTH) as isize;
            target.fill_rect(cursor_x, cur_y, 8, FONT_HEIGHT, COLOR_TERMINAL_FG);
        }
    }
}

/// Retro Calculator Widget with LCD display and 3D buttons.
pub struct CalculatorWidget {
    pub display_val: String,
}

impl CalculatorWidget {
    pub fn new(initial: &str) -> Self {
        Self {
            display_val: String::from(initial),
        }
    }

    pub fn draw(&self, target: &mut Surface, x: isize, y: isize, w: usize, h: usize) {
        target.fill_rect(x, y, w, h, COLOR_LIGHT_GRAY);

        // 1. LCD display recessed box
        let lcd_x = x + 8;
        let lcd_y = y + 8;
        let lcd_w = w.saturating_sub(16);
        let lcd_h = 32;
        target.fill_rect(lcd_x, lcd_y, lcd_w, lcd_h, COLOR_CALC_DISPLAY);
        target.draw_3d_bevel(lcd_x, lcd_y, lcd_w, lcd_h, false);

        // Right-align LCD text
        let text_len_px = (self.display_val.len() * FONT_WIDTH) as isize;
        let text_x = lcd_x + lcd_w as isize - text_len_px - 8;
        let text_y = lcd_y + 8;
        target.draw_text(
            text_x,
            text_y,
            &self.display_val,
            COLOR_BLACK,
            Some(COLOR_CALC_DISPLAY),
        );

        // 2. Buttons Grid
        let btn_rows = [
            ["C", "(", ")", "/"],
            ["7", "8", "9", "*"],
            ["4", "5", "6", "-"],
            ["1", "2", "3", "+"],
            ["0", ".", "+/-", "="],
        ];

        let start_grid_y = lcd_y + lcd_h as isize + 10;
        let cell_w = (lcd_w.saturating_sub(12)) / 4;
        let cell_h = 24;

        for (r, row) in btn_rows.iter().enumerate() {
            let by = start_grid_y + (r * (cell_h + 4)) as isize;
            for (c, label) in row.iter().enumerate() {
                let bx = lcd_x + (c * (cell_w + 4)) as isize;
                target.fill_rect(bx, by, cell_w, cell_h, COLOR_LIGHT_GRAY);
                target.draw_3d_bevel(bx, by, cell_w, cell_h, true);

                let label_x = bx + (cell_w as isize - (label.len() * FONT_WIDTH) as isize) / 2;
                let label_y = by + 4;
                target.draw_text(label_x, label_y, label, COLOR_BLACK, Some(COLOR_LIGHT_GRAY));
            }
        }
    }
}

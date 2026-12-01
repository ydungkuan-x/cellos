//! Desktop Window abstraction and frame rendering.

extern crate alloc;

use alloc::string::String;
use crate::color::{
    Color, COLOR_BLACK, COLOR_DARK_GRAY, COLOR_LIGHT_GRAY, COLOR_TITLEBAR_ACTIVE,
    COLOR_TITLEBAR_TEXT,
};
use crate::surface::Surface;

pub const TITLEBAR_HEIGHT: usize = 20;
pub const BORDER_WIDTH: usize = 3;

/// Window with classic 3D borders, title bar, and client area.
pub struct Window {
    pub title: String,
    pub x: isize,
    pub y: isize,
    pub width: usize,
    pub height: usize,
    pub active: bool,
    pub bg_color: Color,
}

impl Window {
    pub fn new(title: &str, x: isize, y: isize, width: usize, height: usize, bg_color: Color) -> Self {
        Self {
            title: String::from(title),
            x,
            y,
            width,
            height,
            active: true,
            bg_color,
        }
    }

    /// Returns the (x, y, width, height) of the usable client content area.
    pub fn client_rect(&self) -> (isize, isize, usize, usize) {
        let cx = self.x + BORDER_WIDTH as isize;
        let cy = self.y + TITLEBAR_HEIGHT as isize + 1;
        let cw = self.width.saturating_sub(BORDER_WIDTH * 2);
        let ch = self.height.saturating_sub(TITLEBAR_HEIGHT + BORDER_WIDTH + 1);
        (cx, cy, cw, ch)
    }

    /// Renders the window frame, title bar, buttons, and client area onto the target surface.
    pub fn draw(&self, target: &mut Surface) {
        if self.width < 10 || self.height < 25 {
            return;
        }

        // 1. Draw outer 3D raised border
        target.draw_3d_bevel(self.x, self.y, self.width, self.height, true);

        // 2. Fill background of title bar & client area
        let client_bg = self.bg_color;
        let (cx, cy, cw, ch) = self.client_rect();
        target.fill_rect(cx, cy, cw, ch, client_bg);

        // 3. Draw Title Bar
        let title_bg = if self.active {
            COLOR_TITLEBAR_ACTIVE
        } else {
            COLOR_DARK_GRAY
        };
        let tb_x = self.x + BORDER_WIDTH as isize;
        let tb_y = self.y + BORDER_WIDTH as isize;
        let tb_w = self.width.saturating_sub(BORDER_WIDTH * 2);
        let tb_h = TITLEBAR_HEIGHT - BORDER_WIDTH;
        target.fill_rect(tb_x, tb_y, tb_w, tb_h, title_bg);

        // 4. Draw Title Text
        target.draw_text(
            tb_x + 6,
            tb_y + 2,
            &self.title,
            COLOR_TITLEBAR_TEXT,
            Some(title_bg),
        );

        // 5. Draw Close Button [X] at top-right
        let btn_size = 14;
        let btn_x = tb_x + tb_w as isize - btn_size as isize - 3;
        let btn_y = tb_y + 1;
        target.fill_rect(btn_x, btn_y, btn_size, btn_size, COLOR_LIGHT_GRAY);
        target.draw_3d_bevel(btn_x, btn_y, btn_size, btn_size, true);
        target.draw_char(btn_x + 3, btn_y, 'x', COLOR_BLACK, None);
    }
}

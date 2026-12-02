//! 2D Graphics Surface and Drawing Primitives.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use crate::color::{Color, COLOR_BORDER_SHADOW, COLOR_DARK_GRAY, COLOR_LIGHT_GRAY, COLOR_WHITE};
use crate::font::{FONT_HEIGHT, FONT_WIDTH, get_glyph};

enum PixelBacking {
    Owned(Vec<u32>),
    External { ptr: *mut u32, len: usize },
}

/// 2D Pixel Surface supporting 32-bit ARGB/XRGB color (owned or zero-copy SHM backing).
pub struct Surface {
    pub width: usize,
    pub height: usize,
    pub pitch: usize,
    backing: PixelBacking,
}

impl Surface {
    /// Creates a new owned surface filled with black.
    pub fn new(width: usize, height: usize) -> Self {
        let size = width * height;
        Self {
            width,
            height,
            pitch: width,
            backing: PixelBacking::Owned(vec![0xFF00_0000; size]),
        }
    }

    /// Creates a zero-copy surface backed directly by external SHM/VRAM memory.
    ///
    /// # Safety
    /// Caller must ensure `ptr` is valid and mapped for `width * height` `u32` elements
    /// for the lifetime of this `Surface` or until `rebind_raw` is called.
    pub unsafe fn from_raw(width: usize, height: usize, ptr: *mut u32) -> Self {
        Self {
            width,
            height,
            pitch: width,
            backing: PixelBacking::External {
                ptr,
                len: width.saturating_mul(height),
            },
        }
    }

    /// Rebinds a zero-copy surface to another mapped swapchain buffer in-place.
    ///
    /// # Safety
    /// Caller must ensure `ptr` stays valid for `len` `u32` elements.
    #[inline]
    pub unsafe fn rebind_raw(&mut self, ptr: *mut u32, len: usize) {
        self.backing = PixelBacking::External { ptr, len };
    }

    #[inline]
    pub fn as_slice(&self) -> &[u32] {
        match &self.backing {
            PixelBacking::Owned(v) => v.as_slice(),
            PixelBacking::External { ptr, len } => unsafe { core::slice::from_raw_parts(*ptr, *len) },
        }
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u32] {
        match &mut self.backing {
            PixelBacking::Owned(v) => v.as_mut_slice(),
            PixelBacking::External { ptr, len } => unsafe { core::slice::from_raw_parts_mut(*ptr, *len) },
        }
    }

    /// Clears the entire surface with a solid color.
    pub fn clear(&mut self, color: Color) {
        self.as_mut_slice().fill(color.raw());
    }

    /// Draws a single pixel with bounds checking.
    #[inline]
    pub fn draw_pixel(&mut self, x: isize, y: isize, color: Color) {
        if x >= 0 && (x as usize) < self.width && y >= 0 && (y as usize) < self.height {
            let idx = (y as usize) * self.pitch + (x as usize);
            let px = self.as_mut_slice();
            if idx < px.len() {
                px[idx] = color.raw();
            }
        }
    }

    /// Fills a solid rectangle.
    pub fn fill_rect(&mut self, x: isize, y: isize, w: usize, h: usize, color: Color) {
        let x0 = x.max(0) as usize;
        let y0 = y.max(0) as usize;
        let x1 = ((x + w as isize).max(0) as usize).min(self.width);
        let y1 = ((y + h as isize).max(0) as usize).min(self.height);

        if x0 >= x1 || y0 >= y1 {
            return;
        }

        let c = color.raw();
        let pitch = self.pitch;
        let px = self.as_mut_slice();
        for cy in y0..y1 {
            let row_start = cy * pitch + x0;
            let row_end = cy * pitch + x1;
            px[row_start..row_end].fill(c);
        }
    }

    /// Fills a rectangle with a smooth vertical RGB gradient.
    pub fn fill_gradient_v(&mut self, x: isize, y: isize, w: usize, h: usize, top: Color, bot: Color) {
        let r0 = ((top.0 >> 16) & 0xFF) as i32;
        let g0 = ((top.0 >> 8) & 0xFF) as i32;
        let b0 = (top.0 & 0xFF) as i32;
        let r1 = ((bot.0 >> 16) & 0xFF) as i32;
        let g1 = ((bot.0 >> 8) & 0xFF) as i32;
        let b1 = (bot.0 & 0xFF) as i32;
        let denom = h.max(1) as i32;

        for row in 0..h {
            let r = (r0 + ((r1 - r0) * row as i32) / denom).clamp(0, 255) as u32;
            let g = (g0 + ((g1 - g0) * row as i32) / denom).clamp(0, 255) as u32;
            let b = (b0 + ((b1 - b0) * row as i32) / denom).clamp(0, 255) as u32;
            self.fill_rect(x, y + row as isize, w, 1, Color(0xFF00_0000 | (r << 16) | (g << 8) | b));
        }
    }

    /// Draws the 16x16 white/black outlined arrow cursor.
    pub fn draw_cursor(&mut self, x: isize, y: isize) {
        const OUTLINE: [u16; 16] = [
            0b1100_0000_0000_0000, 0b1110_0000_0000_0000, 0b1111_0000_0000_0000, 0b1111_1000_0000_0000,
            0b1111_1100_0000_0000, 0b1111_1110_0000_0000, 0b1111_1111_0000_0000, 0b1111_1111_1000_0000,
            0b1111_1111_1100_0000, 0b1111_1111_1110_0000, 0b1111_1111_0000_0000, 0b1110_1111_0000_0000,
            0b1100_0111_1000_0000, 0b1000_0011_1100_0000, 0b0000_0001_1100_0000, 0b0000_0000_1100_0000,
        ];
        const FILL: [u16; 16] = [
            0b0000_0000_0000_0000, 0b0100_0000_0000_0000, 0b0110_0000_0000_0000, 0b0111_0000_0000_0000,
            0b0111_1000_0000_0000, 0b0111_1100_0000_0000, 0b0111_1110_0000_0000, 0b0111_1111_0000_0000,
            0b0111_1111_1000_0000, 0b0111_1100_0000_0000, 0b0110_1100_0000_0000, 0b0100_0110_0000_0000,
            0b0000_0011_0000_0000, 0b0000_0001_1000_0000, 0b0000_0000_1000_0000, 0b0000_0000_0000_0000,
        ];
        for row in 0..16 {
            for col in 0..16 {
                let mask = 0x8000 >> col;
                if (FILL[row] & mask) != 0 {
                    self.draw_pixel(x + col as isize, y + row as isize, COLOR_WHITE);
                } else if (OUTLINE[row] & mask) != 0 {
                    self.draw_pixel(x + col as isize, y + row as isize, Color(0xFF00_0000));
                }
            }
        }
    }

    /// Copies the surface pixels into an external raw framebuffer buffer.
    pub unsafe fn copy_to_raw(&self, dst: *mut u32, max_pixels: usize) {
        let src = self.as_slice();
        let n = src.len().min(max_pixels);
        core::ptr::copy_nonoverlapping(src.as_ptr(), dst, n);
    }

    /// Blits a clipped dirty rectangle from `src` to `dst` using 64-bit aligned copies where possible.
    ///
    /// # Safety
    /// `src` and `dst` must both remain valid for `pitch * screen_h` 32bpp pixels.
    pub unsafe fn blit_rect_u64(
        src: *const u32,
        dst: *mut u32,
        pitch: usize,
        screen_h: usize,
        x: usize,
        y: usize,
        w: usize,
        h: usize,
    ) {
        let x0 = x.min(pitch);
        let y0 = y.min(screen_h);
        let x1 = x.saturating_add(w).min(pitch);
        let y1 = y.saturating_add(h).min(screen_h);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        for row in y0..y1 {
            let row_off = row * pitch;
            let mut col = x0;
            if col < x1
                && (((src.add(row_off + col) as usize) & 7) != 0
                    || ((dst.add(row_off + col) as usize) & 7) != 0)
            {
                core::ptr::write_volatile(dst.add(row_off + col), *src.add(row_off + col));
                col += 1;
            }
            while col + 2 <= x1
                && ((src.add(row_off + col) as usize) & 7) == 0
                && ((dst.add(row_off + col) as usize) & 7) == 0
            {
                let pair = *(src.add(row_off + col) as *const u64);
                core::ptr::write_volatile(dst.add(row_off + col) as *mut u64, pair);
                col += 2;
            }
            while col < x1 {
                core::ptr::write_volatile(dst.add(row_off + col), *src.add(row_off + col));
                col += 1;
            }
        }
    }

    /// Blits a rectangle `(rx, ry, rw, rh)` from a window surface `src` (`src_w` x `src_h`)
    /// into destination `dst` (`dst_w` x `dst_h`) at window origin `(win_x, win_y)`.
    ///
    /// # Safety
    /// `src` must be valid for `src_w * src_h` pixels and `dst` for `dst_w * dst_h` pixels.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn blit_window_u64(
        src: *const u32,
        src_w: usize,
        src_h: usize,
        dst: *mut u32,
        dst_w: usize,
        dst_h: usize,
        win_x: isize,
        win_y: isize,
        rx: usize,
        ry: usize,
        rw: usize,
        rh: usize,
    ) {
        let sx0 = rx.min(src_w);
        let sy0 = ry.min(src_h);
        let sx1 = rx.saturating_add(rw).min(src_w);
        let sy1 = ry.saturating_add(rh).min(src_h);
        let max_sx = if (dst_w as isize) > win_x {
            (dst_w as isize - win_x) as usize
        } else {
            0
        };
        let sx1 = sx1.min(max_sx);
        for srow in sy0..sy1 {
            let dy = win_y + srow as isize;
            if dy < 0 || (dy as usize) >= dst_h {
                continue;
            }
            let mut scol = sx0;
            if win_x + (scol as isize) < 0 {
                scol = scol.saturating_add((-(win_x + scol as isize)) as usize);
            }
            if scol >= sx1 {
                continue;
            }
            let dcol = (win_x + scol as isize) as usize;
            let count = sx1 - scol;
            let s_ptr = src.add(srow * src_w + scol);
            let d_ptr = dst.add((dy as usize) * dst_w + dcol);
            let mut i = 0usize;
            if i < count
                && (((s_ptr.add(i) as usize) & 7) != 0 || ((d_ptr.add(i) as usize) & 7) != 0)
            {
                core::ptr::write_volatile(d_ptr.add(i), *s_ptr.add(i));
                i += 1;
            }
            while i + 2 <= count
                && ((s_ptr.add(i) as usize) & 7) == 0
                && ((d_ptr.add(i) as usize) & 7) == 0
            {
                let pair = *(s_ptr.add(i) as *const u64);
                core::ptr::write_volatile(d_ptr.add(i) as *mut u64, pair);
                i += 2;
            }
            while i < count {
                core::ptr::write_volatile(d_ptr.add(i), *s_ptr.add(i));
                i += 1;
            }
        }
    }

    /// Draws an outlined rectangle.
    pub fn draw_rect(&mut self, x: isize, y: isize, w: usize, h: usize, color: Color) {
        if w == 0 || h == 0 {
            return;
        }
        let w_isize = w as isize;
        let h_isize = h as isize;
        // Top and bottom horizontal lines
        for cx in 0..w_isize {
            self.draw_pixel(x + cx, y, color);
            self.draw_pixel(x + cx, y + h_isize - 1, color);
        }
        // Left and right vertical lines
        for cy in 0..h_isize {
            self.draw_pixel(x, y + cy, color);
            self.draw_pixel(x + w_isize - 1, y + cy, color);
        }
    }

    /// Draws a line using Bresenham's algorithm.
    pub fn draw_line(&mut self, mut x0: isize, mut y0: isize, x1: isize, y1: isize, color: Color) {
        let dx = (x1 - x0).abs();
        let sx = if x0 < x1 { 1 } else { -1 };
        let dy = -(y1 - y0).abs();
        let sy = if y0 < y1 { 1 } else { -1 };
        let mut err = dx + dy;

        loop {
            self.draw_pixel(x0, y0, color);
            if x0 == x1 && y0 == y1 {
                break;
            }
            let e2 = 2 * err;
            if e2 >= dy {
                err += dy;
                x0 += sx;
            }
            if e2 <= dx {
                err += dx;
                y0 += sy;
            }
        }
    }

    /// Draws classic 3D beveled borders (raised for buttons/windows, recessed for textboxes).
    pub fn draw_3d_bevel(&mut self, x: isize, y: isize, w: usize, h: usize, raised: bool) {
        if w < 2 || h < 2 {
            return;
        }
        let (top_left_outer, top_left_inner, bot_right_outer, bot_right_inner) = if raised {
            (COLOR_WHITE, COLOR_LIGHT_GRAY, COLOR_BORDER_SHADOW, COLOR_DARK_GRAY)
        } else {
            (COLOR_BORDER_SHADOW, COLOR_DARK_GRAY, COLOR_WHITE, COLOR_LIGHT_GRAY)
        };

        let w_isize = w as isize;
        let h_isize = h as isize;

        // Outer Top and Left
        for cx in 0..w_isize {
            self.draw_pixel(x + cx, y, top_left_outer);
        }
        for cy in 0..h_isize {
            self.draw_pixel(x, y + cy, top_left_outer);
        }

        // Inner Top and Left
        for cx in 1..(w_isize - 1) {
            self.draw_pixel(x + cx, y + 1, top_left_inner);
        }
        for cy in 1..(h_isize - 1) {
            self.draw_pixel(x + 1, y + cy, top_left_inner);
        }

        // Inner Bottom and Right
        for cx in 1..(w_isize - 1) {
            self.draw_pixel(x + cx, y + h_isize - 2, bot_right_inner);
        }
        for cy in 1..(h_isize - 1) {
            self.draw_pixel(x + w_isize - 2, y + cy, bot_right_inner);
        }

        // Outer Bottom and Right
        for cx in 0..w_isize {
            self.draw_pixel(x + cx, y + h_isize - 1, bot_right_outer);
        }
        for cy in 0..h_isize {
            self.draw_pixel(x + w_isize - 1, y + cy, bot_right_outer);
        }
    }

    /// Draws a single character glyph.
    pub fn draw_char(&mut self, x: isize, y: isize, c: char, fg: Color, bg: Option<Color>) {
        let glyph = get_glyph(c);
        for row in 0..FONT_HEIGHT {
            let bits = glyph[row];
            for col in 0..FONT_WIDTH {
                let px = x + col as isize;
                let py = y + row as isize;
                if (bits & (0x80 >> col)) != 0 {
                    self.draw_pixel(px, py, fg);
                } else if let Some(bg_color) = bg {
                    self.draw_pixel(px, py, bg_color);
                }
            }
        }
    }

    /// Draws a null-terminated string or string slice.
    pub fn draw_text(&mut self, mut x: isize, y: isize, text: &str, fg: Color, bg: Option<Color>) {
        for c in text.chars() {
            if c == '\n' {
                break;
            }
            self.draw_char(x, y, c, fg, bg);
            x += FONT_WIDTH as isize;
        }
    }

    /// Blits a sub-rectangle from another surface.
    pub fn blit(&mut self, src: &Surface, src_x: usize, src_y: usize, dst_x: isize, dst_y: isize, w: usize, h: usize) {
        let src_px = src.as_slice();
        let src_w = src.width;
        let src_h = src.height;
        let src_pitch = src.pitch;
        let dst_w = self.width;
        let dst_h = self.height;
        let dst_pitch = self.pitch;
        let dst_px = self.as_mut_slice();
        for row in 0..h {
            let sy = src_y + row;
            let dy = dst_y + row as isize;
            if sy >= src_h || dy < 0 || dy as usize >= dst_h {
                continue;
            }
            for col in 0..w {
                let sx = src_x + col;
                let dx = dst_x + col as isize;
                if sx >= src_w || dx < 0 || dx as usize >= dst_w {
                    continue;
                }
                let src_idx = sy * src_pitch + sx;
                let dst_idx = (dy as usize) * dst_pitch + (dx as usize);
                dst_px[dst_idx] = src_px[src_idx];
            }
        }
    }
}

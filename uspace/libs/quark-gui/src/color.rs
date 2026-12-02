//! QuarkOS GUI Color Palette Definitions.

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Color(pub u32);

impl Color {
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self(0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32))
    }

    pub const fn argb(a: u8, r: u8, g: u8, b: u8) -> Self {
        Self(((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32))
    }

    pub const fn raw(self) -> u32 {
        self.0
    }
}

// Authentic QuarkOS color palette
pub const COLOR_DESKTOP_BG: Color = Color::rgb(0x00, 0x16, 0x20); // QuarkOS dark petrol blue
pub const COLOR_DESKTOP_BANNER: Color = Color::rgb(0x00, 0x28, 0x38);
pub const COLOR_GOLD_TEXT: Color = Color::rgb(0xF3, 0xCF, 0x65); // QuarkOS warm gold
pub const COLOR_WHITE: Color = Color::rgb(0xFF, 0xFF, 0xFF);
pub const COLOR_BLACK: Color = Color::rgb(0x00, 0x00, 0x00);
pub const COLOR_LIGHT_GRAY: Color = Color::rgb(0xD4, 0xD0, 0xC8); // Bevel / button gray
pub const COLOR_DARK_GRAY: Color = Color::rgb(0x80, 0x80, 0x80);
pub const COLOR_BORDER_SHADOW: Color = Color::rgb(0x40, 0x40, 0x40);
pub const COLOR_TITLEBAR_ACTIVE: Color = Color::rgb(0x0A, 0x24, 0x6A); // Deep navy blue
pub const COLOR_TITLEBAR_TEXT: Color = Color::rgb(0xFF, 0xFF, 0xFF);
pub const COLOR_TASKBAR_BG: Color = Color::rgb(0x2B, 0x2B, 0x36);
pub const COLOR_TERMINAL_BG: Color = Color::rgb(0x0C, 0x0C, 0x0C);
pub const COLOR_TERMINAL_FG: Color = Color::rgb(0x00, 0xFF, 0x66); // Retro phosphor green
pub const COLOR_CALC_DISPLAY: Color = Color::rgb(0xDF, 0xF0, 0xE0); // LCD greenish white

// Symbian S60 Signature Palette (480x640 Portrait Theme)
pub const COLOR_SYMBIAN_BG_TOP: Color = Color(0xFF09_1F36);
pub const COLOR_SYMBIAN_BG_BOT: Color = Color(0xFF00_0E1C);
pub const COLOR_SYMBIAN_HEADER_TOP: Color = Color(0xFF00_4B87);
pub const COLOR_SYMBIAN_HEADER_BOT: Color = Color(0xFF00_2044);
pub const COLOR_SYMBIAN_CYAN: Color = Color(0xFF00_D2FF);
pub const COLOR_SYMBIAN_GOLD: Color = Color(0xFFFF_D034);
pub const COLOR_SYMBIAN_GREEN: Color = Color(0xFF00_E676);
pub const COLOR_SYMBIAN_PANEL_BG: Color = Color(0xFF09_1826);
pub const COLOR_SYMBIAN_PANEL_BORDER: Color = Color(0xFF1B_4B72);
pub const COLOR_SYMBIAN_BUTTON_TOP: Color = Color(0xFF1C_4970);
pub const COLOR_SYMBIAN_BUTTON_BOT: Color = Color(0xFF0F_2B44);

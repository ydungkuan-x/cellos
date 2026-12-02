//! QuarkOS User-space GUI Framework (`quark-gui`).
//!
//! Provides color management, bitmap fonts, 2D surface rasterization,
//! 3D beveled windows, and classic widgets (Taskbar, Terminal, Calculator).

#![no_std]

extern crate alloc;

pub mod color;
pub mod font;
pub mod surface;
pub mod widgets;
pub mod window;

pub use color::*;
pub use font::*;
pub use surface::Surface;
pub use widgets::*;
pub use window::Window;

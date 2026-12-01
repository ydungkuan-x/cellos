//! User-space console I/O formatting with per-line atomic syscall flushing.

use core::fmt::{self, Write};
use crate::syscall::sys_kio_write;

/// Writes a plain string directly to the kernel debug console.
pub fn print_str(s: &str) {
    sys_kio_write(s);
}

pub struct UserConsoleWriter {
    buf: [u8; 512],
    len: usize,
}

impl UserConsoleWriter {
    const fn new() -> Self {
        Self {
            buf: [0; 512],
            len: 0,
        }
    }

    fn flush(&mut self) {
        if self.len > 0 {
            if let Ok(s) = core::str::from_utf8(&self.buf[..self.len]) {
                sys_kio_write(s);
            }
            self.len = 0;
        }
    }
}

impl Drop for UserConsoleWriter {
    fn drop(&mut self) {
        self.flush();
    }
}

impl Write for UserConsoleWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > self.buf.len() {
            self.flush();
        }
        if bytes.len() > self.buf.len() {
            sys_kio_write(s);
        } else {
            self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
        }
        Ok(())
    }
}

pub fn _uprint(args: fmt::Arguments) {
    let mut writer = UserConsoleWriter::new();
    let _ = writer.write_fmt(args);
}

#[macro_export]
macro_rules! uprint {
    ($($arg:tt)*) => ($crate::io::_uprint(format_args!($($arg)*)));
}

#[macro_export]
macro_rules! uprintln {
    () => ($crate::uprint!("\n"));
    ($($arg:tt)*) => ($crate::uprint!("{}\n", format_args!($($arg)*)));
}

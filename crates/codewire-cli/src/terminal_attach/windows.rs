//! Win32 Console API wrappers for terminal size and raw mode on Windows.
//!
//! All unsafe FFI to `kernel32` stays in this small module behind safe helpers.

use std::io;
use std::time::Duration;

const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6; // (DWORD)-10
const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5; // (DWORD)-11
const INVALID_HANDLE_VALUE: isize = -1;

// Input console mode flags.
const ENABLE_PROCESSED_INPUT: u32 = 0x0001;
const ENABLE_LINE_INPUT: u32 = 0x0002;
const ENABLE_ECHO_INPUT: u32 = 0x0004;
const ENABLE_VIRTUAL_TERMINAL_INPUT: u32 = 0x0200;

// Output console mode flags.
const ENABLE_PROCESSED_OUTPUT: u32 = 0x0001;
const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;

/// How often Windows polls the console buffer for window size changes
/// (Windows has no POSIX `SIGWINCH` signal).
pub(super) const RESIZE_POLL_INTERVAL: Duration = Duration::from_millis(200);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Coord {
    x: i16,
    y: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SmallRect {
    left: i16,
    top: i16,
    right: i16,
    bottom: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ConsoleScreenBufferInfo {
    size: Coord,
    cursor_position: Coord,
    attributes: u16,
    window: SmallRect,
    maximum_window_size: Coord,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetStdHandle(std_handle: u32) -> isize;
    fn GetConsoleMode(console_handle: isize, mode: *mut u32) -> i32;
    fn SetConsoleMode(console_handle: isize, mode: u32) -> i32;
    fn GetConsoleScreenBufferInfo(
        console_output: isize,
        screen_buffer_info: *mut ConsoleScreenBufferInfo,
    ) -> i32;
}

fn std_handle(kind: u32) -> io::Result<isize> {
    // SAFETY: `GetStdHandle` accepts a standard handle selector and returns a
    // borrowed process handle, 0, or INVALID_HANDLE_VALUE.
    let handle = unsafe { GetStdHandle(kind) };
    if handle == 0 || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

fn get_console_mode(handle: isize) -> io::Result<u32> {
    let mut mode: u32 = 0;
    // SAFETY: `mode` is a valid aligned writable `u32` for the call's duration.
    if unsafe { GetConsoleMode(handle, &mut mode) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(mode)
}

fn set_console_mode(handle: isize, mode: u32) -> io::Result<()> {
    // SAFETY: `handle` was returned by `GetStdHandle` and validated non-null/valid.
    if unsafe { SetConsoleMode(handle, mode) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The active Windows console window's size as `(columns, rows)`.
pub(super) fn terminal_size() -> anyhow::Result<(u16, u16)> {
    let handle = std_handle(STD_OUTPUT_HANDLE)?;
    let mut info = ConsoleScreenBufferInfo::default();
    // SAFETY: `info` is a valid writable `ConsoleScreenBufferInfo` matching the Win32 ABI.
    if unsafe { GetConsoleScreenBufferInfo(handle, &mut info) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    super::console_rect_size(
        info.window.left,
        info.window.top,
        info.window.right,
        info.window.bottom,
    )
    .ok_or_else(|| anyhow::anyhow!("Windows console reported an empty window size"))
}

pub(super) struct WindowsRawMode {
    input_handle: isize,
    input_mode: u32,
    output_saved: Option<(isize, u32)>,
}

impl WindowsRawMode {
    pub(super) fn enable() -> anyhow::Result<Self> {
        let input_handle = std_handle(STD_INPUT_HANDLE)?;
        let input_mode = get_console_mode(input_handle)?;
        let raw_input = (input_mode
            & !(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT))
            | ENABLE_VIRTUAL_TERMINAL_INPUT;
        // Older Windows consoles may reject ENABLE_VIRTUAL_TERMINAL_INPUT; fall
        // back to raw input without VT input so interactive sessions still work.
        if let Err(first_error) = set_console_mode(input_handle, raw_input) {
            let fallback = raw_input & !ENABLE_VIRTUAL_TERMINAL_INPUT;
            set_console_mode(input_handle, fallback).map_err(|_| first_error)?;
        }

        let output_saved = std_handle(STD_OUTPUT_HANDLE)
            .ok()
            .and_then(|handle| get_console_mode(handle).ok().map(|mode| (handle, mode)));
        if let Some((output_handle, output_mode)) = output_saved {
            let vt_output =
                output_mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
            // Best-effort: older consoles without VT output still accept plain text.
            let _ = set_console_mode(output_handle, vt_output);
        }

        Ok(Self {
            input_handle,
            input_mode,
            output_saved,
        })
    }
}

impl Drop for WindowsRawMode {
    fn drop(&mut self) {
        // Best-effort restore during Drop: failing to restore cannot be propagated.
        let _ = set_console_mode(self.input_handle, self.input_mode);
        if let Some((output_handle, output_mode)) = self.output_saved {
            let _ = set_console_mode(output_handle, output_mode);
        }
    }
}

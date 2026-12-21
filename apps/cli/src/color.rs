//! Whether text for the terminal may carry colour escape codes.
//!
//! Colour is an extra: every status is also a glyph and a word. It is used only
//! when standard output is a terminal, NO_COLOR is unset or empty, TERM is not
//! "dumb", and on Windows only when the console already interprets escape codes.
//! The console mode is read, never changed, so the shell that started the program
//! is left exactly as it was.

use std::io::IsTerminal;

pub(crate) fn color_output() -> bool {
    std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
        && std::env::var_os("TERM").is_none_or(|value| value != "dumb")
        && console_interprets_escapes()
}

#[cfg(not(windows))]
fn console_interprets_escapes() -> bool {
    true
}

#[cfg(windows)]
#[allow(
    unsafe_code,
    reason = "Windows has no safe call that reads the console mode"
)]
fn console_interprets_escapes() -> bool {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        CONSOLE_MODE, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle,
        STD_OUTPUT_HANDLE,
    };
    // SAFETY: GetStdHandle takes a constant and returns a handle owned by the
    // process, which is not closed here. GetConsoleMode writes one integer into a
    // local that outlives the call, and fails without side effects on a non-console.
    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut mode: CONSOLE_MODE = 0;
        GetConsoleMode(handle, &mut mode) != 0 && mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0
    }
}

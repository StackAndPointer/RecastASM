// SPDX-FileCopyrightText: 2026 StackAndPointer
// SPDX-License-Identifier: MIT

#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;

fn main() {
    if let Err(error) = app::run() {
        show_startup_error(&error);
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn show_startup_error(error: &str) {
    use windows::{
        Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW},
        core::PCWSTR,
    };

    let text: Vec<_> = format!("{error}\0").encode_utf16().collect();
    let title: Vec<_> = "RecastASM\0".encode_utf16().collect();
    unsafe {
        MessageBoxW(
            None,
            PCWSTR(text.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(not(windows))]
fn show_startup_error(error: &str) {
    eprintln!("RecastASM GUI failed to start: {error}");
}

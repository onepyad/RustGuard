use std::{ffi::c_void, ptr::null_mut};
use windows_sys::{
    Win32::{
        Foundation::HWND,
        Graphics::Gdi::{GetDC, GetDeviceCaps, LOGPIXELSX, ReleaseDC},
        System::LibraryLoader::{GetModuleHandleW, GetProcAddress},
        UI::HiDpi::{DPI_AWARENESS_CONTEXT, DPI_AWARENESS_CONTEXT_SYSTEM_AWARE},
    },
    core::{BOOL, w},
};

const DEFAULT_DPI: u32 = 96;

/// Dynamically looks up a symbol in `user32.dll` without creating a static import.
unsafe fn user32_proc(name: &std::ffi::CStr) -> Option<unsafe extern "system" fn() -> isize> {
    // SAFETY: `user32.dll` is already mapped into any GUI/GDI process.
    let module = unsafe { GetModuleHandleW(w!("user32.dll")) };
    if module.is_null() {
        return None;
    }
    // SAFETY: `name` is a valid NUL-terminated ASCII C string.
    unsafe { GetProcAddress(module, name.as_ptr().cast()) }
}

/// Enables system DPI awareness on Windows 7 through Windows 11 without static Win10 imports.
pub fn enable_dpi_awareness() {
    type SetDpiContextFn = unsafe extern "system" fn(DPI_AWARENESS_CONTEXT) -> BOOL;
    type SetDpiAwareFn = unsafe extern "system" fn() -> BOOL;

    // SAFETY: Function pointer signatures match Win32 `SetProcessDpiAwarenessContext`
    // and `SetProcessDPIAware` exports in `user32.dll`.
    unsafe {
        if let Some(proc) = user32_proc(c"SetProcessDpiAwarenessContext") {
            let f: SetDpiContextFn = std::mem::transmute(proc);
            let _ = f(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);
            return;
        }
        if let Some(proc) = user32_proc(c"SetProcessDPIAware") {
            let f: SetDpiAwareFn = std::mem::transmute(proc);
            let _ = f();
        }
    }
}

fn fallback_gdi_dpi() -> u32 {
    // SAFETY: Screen DC acquisition and release follow Win32 GDI rules.
    unsafe {
        let dc = GetDC(null_mut());
        if dc.is_null() {
            return DEFAULT_DPI;
        }
        let dpi = GetDeviceCaps(dc, LOGPIXELSX as i32);
        ReleaseDC(null_mut(), dc);
        if dpi > 0 { dpi as u32 } else { DEFAULT_DPI }
    }
}

/// Returns the system DPI using `GetDpiForSystem` when available (Win10 1607+),
/// falling back to GDI `GetDeviceCaps(LOGPIXELSX)` on Windows 7 / Server 2008 R2 / 2012.
pub fn system_dpi() -> u32 {
    type GetDpiForSystemFn = unsafe extern "system" fn() -> u32;

    // SAFETY: Function pointer signature matches Win32 `GetDpiForSystem`.
    unsafe {
        if let Some(proc) = user32_proc(c"GetDpiForSystem") {
            let f: GetDpiForSystemFn = std::mem::transmute(proc);
            let dpi = f();
            if dpi > 0 {
                return dpi;
            }
        }
    }
    fallback_gdi_dpi()
}

/// Returns the DPI for `hwnd` using `GetDpiForWindow` when available (Win10 1607+),
/// falling back to `system_dpi()` when unavailable or when `hwnd` is null.
pub fn window_dpi(hwnd: HWND) -> u32 {
    if hwnd.is_null() {
        return system_dpi();
    }
    type GetDpiForWindowFn = unsafe extern "system" fn(*mut c_void) -> u32;

    // SAFETY: Function pointer signature matches Win32 `GetDpiForWindow`.
    unsafe {
        if let Some(proc) = user32_proc(c"GetDpiForWindow") {
            let f: GetDpiForWindowFn = std::mem::transmute(proc);
            let dpi = f(hwnd);
            if dpi > 0 {
                return dpi;
            }
        }
    }
    system_dpi()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_and_window_dpi_return_sensible_values() {
        enable_dpi_awareness();
        let sys = system_dpi();
        assert!(sys >= DEFAULT_DPI, "expected DPI >= 96, got {sys}");
        assert!(sys <= 960, "expected DPI <= 960, got {sys}");

        let fallback = fallback_gdi_dpi();
        assert!(fallback >= DEFAULT_DPI, "expected GDI DPI >= 96, got {fallback}");

        assert_eq!(window_dpi(null_mut()), sys);
    }
}

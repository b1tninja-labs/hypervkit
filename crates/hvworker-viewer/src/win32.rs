//! The only `unsafe` in this crate: hand-written `extern "system"` declarations for the handful of user32, gdi32 and
//! kernel32 calls the window needs, and one safe entry point, [`run`].
//!
//! No dependency: the declarations below are written from the Win32 documentation on Microsoft Learn (x64 layouts;
//! `HWND`, `HDC` and the like are pointer-sized integers here). The window procedure never panics: it uses
//! `try_borrow*` on its thread-local state and skips the work if the state is already borrowed, because a panic cannot
//! cross an `extern "system"` boundary.
#![allow(
    unsafe_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::too_many_lines
)]

use crate::ppm::Image;
use std::cell::RefCell;
use std::ffi::c_void;
use std::ptr::null;

type Hwnd = isize;
type Hdc = isize;
type Wparam = usize;
type Lparam = isize;
type Lresult = isize;

#[repr(C)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct Msg {
    hwnd: Hwnd,
    message: u32,
    wparam: Wparam,
    lparam: Lparam,
    time: u32,
    pt: Point,
    l_private: u32,
}

type WndProc = unsafe extern "system" fn(Hwnd, u32, Wparam, Lparam) -> Lresult;

#[repr(C)]
struct WndClassW {
    style: u32,
    lpfn_wnd_proc: Option<WndProc>,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: isize,
    h_icon: isize,
    h_cursor: isize,
    hbr_background: isize,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
}

#[repr(C)]
struct PaintStruct {
    hdc: Hdc,
    f_erase: i32,
    rc_paint: Rect,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

#[repr(C)]
struct BitmapInfoHeader {
    size: u32,
    width: i32,
    height: i32,
    planes: u16,
    bit_count: u16,
    compression: u32,
    size_image: u32,
    x_pels_per_meter: i32,
    y_pels_per_meter: i32,
    clr_used: u32,
    clr_important: u32,
}

#[repr(C)]
struct BitmapInfo {
    header: BitmapInfoHeader,
    colors: [u32; 1],
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> isize;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassW(class: *const WndClassW) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        title: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: Hwnd,
        menu: isize,
        instance: isize,
        param: *const c_void,
    ) -> Hwnd;
    fn ShowWindow(hwnd: Hwnd, cmd: i32) -> i32;
    fn UpdateWindow(hwnd: Hwnd) -> i32;
    fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> Lresult;
    fn DefWindowProcW(hwnd: Hwnd, msg: u32, w: Wparam, l: Lparam) -> Lresult;
    fn PostQuitMessage(code: i32);
    fn DestroyWindow(hwnd: Hwnd) -> i32;
    fn InvalidateRect(hwnd: Hwnd, rect: *const Rect, erase: i32) -> i32;
    fn SetTimer(hwnd: Hwnd, id: usize, ms: u32, func: *const c_void) -> usize;
    fn KillTimer(hwnd: Hwnd, id: usize) -> i32;
    fn BeginPaint(hwnd: Hwnd, ps: *mut PaintStruct) -> Hdc;
    fn EndPaint(hwnd: Hwnd, ps: *const PaintStruct) -> i32;
    fn GetClientRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    fn AdjustWindowRect(rect: *mut Rect, style: u32, menu: i32) -> i32;
    fn SetWindowTextW(hwnd: Hwnd, text: *const u16) -> i32;
    fn LoadCursorW(instance: isize, name: *const u16) -> isize;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn StretchDIBits(
        hdc: Hdc,
        x_dest: i32,
        y_dest: i32,
        w_dest: i32,
        h_dest: i32,
        x_src: i32,
        y_src: i32,
        w_src: i32,
        h_src: i32,
        bits: *const c_void,
        info: *const BitmapInfo,
        usage: u32,
        rop: u32,
    ) -> i32;
    fn SetStretchBltMode(hdc: Hdc, mode: i32) -> i32;
    fn PatBlt(hdc: Hdc, x: i32, y: i32, w: i32, h: i32, rop: u32) -> i32;
}

const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000F;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_KEYDOWN: u32 = 0x0100;
const WM_TIMER: u32 = 0x0113;
const VK_ESCAPE: usize = 0x1B;
const CS_HREDRAW_VREDRAW: u32 = 0x0003;
const WS_OVERLAPPEDWINDOW_VISIBLE: u32 = 0x00CF_0000 | 0x1000_0000;
const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
const CW_USEDEFAULT: i32 = i32::MIN;
const SW_SHOW: i32 = 5;
const IDC_ARROW: usize = 32512;
const BI_RGB: u32 = 0;
const DIB_RGB_COLORS: u32 = 0;
const SRCCOPY: u32 = 0x00CC_0020;
const BLACKNESS: u32 = 0x0000_0042;
const COLORONCOLOR: i32 = 3;
const TIMER_WATCH: usize = 1;
const TIMER_EXIT: usize = 2;

/// What a watch tick can ask the window to do.
pub struct Update {
    /// A new picture, or `None` to keep the current one.
    pub image: Option<Image>,
    /// A new window title.
    pub title: String,
}

/// The window's settings.
pub struct Config {
    /// First title.
    pub title: String,
    /// First picture.
    pub image: Image,
    /// Call `on_tick` every this many milliseconds.
    pub watch_ms: Option<u32>,
    /// Close the window by itself after this many milliseconds.
    pub exit_after_ms: Option<u32>,
}

/// What a finished run reports.
pub struct Outcome {
    /// How many times the picture was drawn.
    pub paints: u32,
}

type Tick = Box<dyn FnMut() -> Option<Update>>;

struct State {
    image: Image,
    paints: u32,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
    static TICK: RefCell<Option<Tick>> = const { RefCell::new(None) };
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn clamp_i32(v: u32) -> i32 {
    i32::try_from(v).unwrap_or(i32::MAX)
}

/// The largest rectangle of the picture's aspect ratio that fits the client area, centred.
fn fit(client_w: i32, client_h: i32, w: u32, h: u32) -> (i32, i32, i32, i32) {
    let (cw, ch) = (i64::from(client_w.max(1)), i64::from(client_h.max(1)));
    let (iw, ih) = (i64::from(w.max(1)), i64::from(h.max(1)));
    let (dw, dh) = if cw * ih <= ch * iw {
        (cw, (cw * ih / iw).max(1))
    } else {
        ((ch * iw / ih).max(1), ch)
    };
    (
        ((cw - dw) / 2) as i32,
        ((ch - dh) / 2) as i32,
        dw as i32,
        dh as i32,
    )
}

fn paint(hwnd: Hwnd) {
    let mut ps = PaintStruct {
        hdc: 0,
        f_erase: 0,
        rc_paint: Rect::default(),
        f_restore: 0,
        f_inc_update: 0,
        rgb_reserved: [0; 32],
    };
    // SAFETY: `ps` is a live, writable PAINTSTRUCT and `hwnd` is the window this procedure was called for.
    let hdc = unsafe { BeginPaint(hwnd, &raw mut ps) };
    if hdc != 0 {
        let mut rc = Rect::default();
        // SAFETY: `rc` is a live, writable RECT.
        unsafe { GetClientRect(hwnd, &raw mut rc) };
        let (cw, ch) = (rc.right - rc.left, rc.bottom - rc.top);
        // SAFETY: `hdc` came from BeginPaint above and is released by EndPaint below.
        unsafe { PatBlt(hdc, 0, 0, cw, ch, BLACKNESS) };
        STATE.with(|s| {
            let Ok(mut guard) = s.try_borrow_mut() else {
                return;
            };
            let Some(st) = guard.as_mut() else { return };
            let img = &st.image;
            // The buffer length is the invariant of `Image`; check it again where a wrong one would be read out of bounds.
            if img.bgra.len() != img.width as usize * img.height as usize * 4 {
                return;
            }
            let (x, y, w, h) = fit(cw, ch, img.width, img.height);
            let info = BitmapInfo {
                header: BitmapInfoHeader {
                    size: 40,
                    width: clamp_i32(img.width),
                    // Negative: the rows are top-down.
                    height: -clamp_i32(img.height),
                    planes: 1,
                    bit_count: 32,
                    compression: BI_RGB,
                    size_image: 0,
                    x_pels_per_meter: 0,
                    y_pels_per_meter: 0,
                    clr_used: 0,
                    clr_important: 0,
                },
                colors: [0],
            };
            // SAFETY: `hdc` is valid; `bits` points to exactly width*height*4 bytes (checked above) that `img` keeps
            // alive for the call, and `info` describes that layout (32-bit BI_RGB, top-down, no palette).
            unsafe {
                SetStretchBltMode(hdc, COLORONCOLOR);
                StretchDIBits(
                    hdc,
                    x,
                    y,
                    w,
                    h,
                    0,
                    0,
                    clamp_i32(img.width),
                    clamp_i32(img.height),
                    img.bgra.as_ptr().cast(),
                    &raw const info,
                    DIB_RGB_COLORS,
                    SRCCOPY,
                );
            }
            st.paints += 1;
        });
    }
    // SAFETY: matches the BeginPaint above with the same window and PAINTSTRUCT.
    unsafe { EndPaint(hwnd, &raw const ps) };
}

fn tick(hwnd: Hwnd) {
    // Take the callback out while it runs so a re-entrant message cannot find it borrowed.
    let Some(mut f) = TICK.with(|t| t.try_borrow_mut().ok().and_then(|mut g| g.take())) else {
        return;
    };
    let update = f();
    TICK.with(|t| {
        if let Ok(mut g) = t.try_borrow_mut() {
            *g = Some(f);
        }
    });
    let Some(update) = update else { return };
    if let Some(image) = update.image {
        STATE.with(|s| {
            if let Ok(mut g) = s.try_borrow_mut() {
                if let Some(st) = g.as_mut() {
                    st.image = image;
                }
            }
        });
    }
    let title = wide(&update.title);
    // SAFETY: `title` is NUL-terminated and outlives the call; `hwnd` is our window. The state borrow is released above
    // because SetWindowTextW sends messages to the window procedure.
    unsafe {
        SetWindowTextW(hwnd, title.as_ptr());
        InvalidateRect(hwnd, null(), 0);
    }
}

unsafe extern "system" fn wnd_proc(hwnd: Hwnd, msg: u32, w: Wparam, l: Lparam) -> Lresult {
    match msg {
        WM_PAINT => {
            paint(hwnd);
            0
        }
        WM_ERASEBKGND => 1,
        WM_KEYDOWN if w == VK_ESCAPE => {
            // SAFETY: `hwnd` is the window being served.
            unsafe { DestroyWindow(hwnd) };
            0
        }
        WM_TIMER if w == TIMER_WATCH => {
            tick(hwnd);
            0
        }
        WM_TIMER if w == TIMER_EXIT => {
            // SAFETY: `hwnd` is the window being served.
            unsafe { DestroyWindow(hwnd) };
            0
        }
        WM_DESTROY => {
            // SAFETY: no arguments to validate; ends the message loop of this thread.
            unsafe { PostQuitMessage(0) };
            0
        }
        // SAFETY: forwards the arguments this procedure received, unchanged.
        _ => unsafe { DefWindowProcW(hwnd, msg, w, l) },
    }
}

/// Open the window, run its message loop until it closes, and report how many paints happened.
///
/// # Errors
/// A message naming the call that failed.
pub fn run(config: Config, on_tick: Option<Tick>) -> Result<Outcome, String> {
    let class_name = wide("HvworkerViewerWindow");
    let title = wide(&config.title);
    // Client size: the picture, shrunk to fit 1280 x 800 and never below 160 x 120.
    let (iw, ih) = (config.image.width, config.image.height);
    let scale = f64::min(
        1.0,
        f64::min(1280.0 / f64::from(iw.max(1)), 800.0 / f64::from(ih.max(1))),
    );
    let cw = ((f64::from(iw) * scale) as i32).max(160);
    let ch = ((f64::from(ih) * scale) as i32).max(120);
    STATE.with(|s| {
        *s.borrow_mut() = Some(State {
            image: config.image,
            paints: 0,
        });
    });
    TICK.with(|t| *t.borrow_mut() = on_tick);

    // SAFETY: a null module name asks for the calling process's own module; no pointer is retained.
    let instance = unsafe { GetModuleHandleW(null()) };
    // SAFETY: IDC_ARROW is a predefined resource id passed as a MAKEINTRESOURCE pseudo-pointer, as the API requires.
    let cursor = unsafe { LoadCursorW(0, IDC_ARROW as *const u16) };
    let class = WndClassW {
        style: CS_HREDRAW_VREDRAW,
        lpfn_wnd_proc: Some(wnd_proc),
        cb_cls_extra: 0,
        cb_wnd_extra: 0,
        h_instance: instance,
        h_icon: 0,
        h_cursor: cursor,
        hbr_background: 0,
        lpsz_menu_name: null(),
        lpsz_class_name: class_name.as_ptr(),
    };
    // SAFETY: `class` is fully initialised and its name pointer stays valid for the call.
    if unsafe { RegisterClassW(&raw const class) } == 0 {
        return Err("RegisterClassW failed".into());
    }
    let mut frame = Rect {
        left: 0,
        top: 0,
        right: cw,
        bottom: ch,
    };
    // SAFETY: `frame` is a live, writable RECT.
    unsafe { AdjustWindowRect(&raw mut frame, WS_OVERLAPPEDWINDOW, 0) };
    // SAFETY: the class was registered above; `class_name` and `title` are NUL-terminated and outlive the call; no
    // parent, menu or creation parameter is passed.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            frame.right - frame.left,
            frame.bottom - frame.top,
            0,
            0,
            instance,
            null(),
        )
    };
    if hwnd == 0 {
        return Err("CreateWindowExW failed".into());
    }
    // SAFETY: `hwnd` is the window just created on this thread; no timer callback pointer is passed (WM_TIMER is posted).
    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        if let Some(ms) = config.watch_ms {
            if SetTimer(hwnd, TIMER_WATCH, ms, null()) == 0 {
                DestroyWindow(hwnd);
                return Err("SetTimer failed".into());
            }
        }
        if let Some(ms) = config.exit_after_ms {
            if SetTimer(hwnd, TIMER_EXIT, ms, null()) == 0 {
                DestroyWindow(hwnd);
                return Err("SetTimer failed".into());
            }
        }
    }
    let mut msg = Msg {
        hwnd: 0,
        message: 0,
        wparam: 0,
        lparam: 0,
        time: 0,
        pt: Point { x: 0, y: 0 },
        l_private: 0,
    };
    loop {
        // SAFETY: `msg` is a live, writable MSG; a zero window handle takes this thread's messages.
        let got = unsafe { GetMessageW(&raw mut msg, 0, 0, 0) };
        if got <= 0 {
            break;
        }
        // SAFETY: `msg` was just filled in by GetMessageW.
        unsafe {
            TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }
    }
    // SAFETY: the window is already destroyed when the loop ends; KillTimer on a dead window just fails harmlessly.
    unsafe {
        KillTimer(hwnd, TIMER_WATCH);
        KillTimer(hwnd, TIMER_EXIT);
    }
    let paints = STATE.with(|s| {
        s.try_borrow()
            .ok()
            .and_then(|g| g.as_ref().map(|st| st.paints))
    });
    Ok(Outcome {
        paints: paints.unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::fit;

    #[test]
    fn fit_letterboxes_and_never_returns_zero() {
        assert_eq!(fit(200, 100, 100, 100), (50, 0, 100, 100));
        assert_eq!(fit(100, 200, 100, 100), (0, 50, 100, 100));
        assert_eq!(fit(100, 100, 100, 100), (0, 0, 100, 100));
        let (_, _, w, h) = fit(0, 0, 1920, 1);
        assert!(w >= 1 && h >= 1);
    }
}

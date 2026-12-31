//! Shows that Riven is using the computer, and lets Esc stop it.
//!
//! The windows here take no input and are left out of screenshots. They live on
//! a thread of their own, because Windows ties both windows and keyboard hooks
//! to the thread that made them.

use super::paint::{self, Canvas, Labels, Mask};
use super::win::size;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, Once};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForMonitor, MDT_EFFECTIVE_DPI, SetThreadDpiAwarenessContext,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_CONTROL, VK_ESCAPE, VK_LWIN, VK_MENU, VK_SHIFT};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

/// Without anything new for this long, Riven is busy with something else.
const IDLE: Duration = Duration::from_secs(45);
const RING: f32 = 0.55;

struct Scene {
    area: RECT,
    status: String,
    stop: CancellationToken,
    since: Instant,
}

#[derive(Default)]
struct Shared {
    scene: Option<Scene>,
    rings: Vec<Instant>,
}

static SHARED: Mutex<Shared> = Mutex::new(Shared { scene: None, rings: vec![] });
static WAKE: Condvar = Condvar::new();
/// Take the windows off the screen for a moment, for a screenshot.
static VEIL: AtomicBool = AtomicBool::new(false);
/// Windows leaves them out of screenshots by itself. Old versions do not.
static UNSEEN: AtomicBool = AtomicBool::new(false);
static UP: AtomicBool = AtomicBool::new(false);

/// Say what is going on, on this monitor.
pub fn show(area: RECT, status: &str, stop: &CancellationToken) {
    static START: Once = Once::new();
    START.call_once(|| drop(std::thread::Builder::new().name("overlay".into()).spawn(main)));
    let mut s = SHARED.lock().unwrap();
    s.scene = Some(Scene { area, status: status.into(), stop: stop.clone(), since: Instant::now() });
    WAKE.notify_all();
}

/// Rings around the pointer, for a click.
pub fn ripple() {
    SHARED.lock().unwrap().rings.push(Instant::now());
}

pub fn hide() {
    SHARED.lock().unwrap().scene = None;
}

/// Run something that must not see the overlay.
pub fn unseen<T>(f: impl FnOnce() -> T) -> T {
    if UNSEEN.load(Ordering::SeqCst) || !UP.load(Ordering::SeqCst) {
        return f();
    }
    VEIL.store(true, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(90));
    let r = f();
    VEIL.store(false, Ordering::SeqCst);
    r
}

fn main() {
    unsafe { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    let Some(mut o) = Overlay::new() else { return };
    loop {
        drop(WAKE.wait_while(SHARED.lock().unwrap(), |s| s.scene.is_none()).unwrap());
        o.perform();
    }
}

/// Esc, pressed by a person and not by Riven, stops the turn whichever program
/// is in front.
unsafe extern "system" fn on_key(n: i32, w: WPARAM, l: LPARAM) -> LRESULT {
    if n == HC_ACTION as i32 && matches!(w as u32, WM_KEYDOWN | WM_SYSKEYDOWN) {
        let k = unsafe { &*(l as *const KBDLLHOOKSTRUCT) };
        // Ctrl+Shift+Esc and the like mean something else.
        let alone = [VK_CONTROL, VK_SHIFT, VK_MENU, VK_LWIN].iter().all(|k| unsafe { GetAsyncKeyState(*k as i32) } >= 0);
        if k.vkCode == VK_ESCAPE as u32
            && k.flags & LLKHF_INJECTED == 0
            && alone
            && let Ok(mut s) = SHARED.lock()
            && let Some(s) = s.scene.as_mut()
        {
            s.stop.cancel();
            s.status = "Stopping".into();
            return 1;
        }
    }
    unsafe { CallNextHookEx(null_mut(), n, w, l) }
}

unsafe extern "system" fn on_message(h: HWND, m: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    unsafe { DefWindowProcW(h, m, w, l) }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// A bitmap that Windows can show as it is.
struct Surface {
    dc: HDC,
    bmp: HBITMAP,
    bits: *mut u32,
    w: usize,
    h: usize,
}

impl Surface {
    fn new(w: usize, h: usize) -> Option<Surface> {
        unsafe {
            let dc = CreateCompatibleDC(null_mut());
            let mut i: BITMAPINFO = std::mem::zeroed();
            i.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
            i.bmiHeader.biWidth = w as i32;
            i.bmiHeader.biHeight = -(h as i32);
            i.bmiHeader.biPlanes = 1;
            i.bmiHeader.biBitCount = 32;
            let mut bits = null_mut();
            let bmp = CreateDIBSection(dc, &i, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
            if bmp.is_null() || bits.is_null() {
                DeleteDC(dc);
                return None;
            }
            SelectObject(dc, bmp);
            Some(Surface { dc, bmp, bits: bits.cast(), w, h })
        }
    }

    fn pixels(&mut self) -> &mut [u32] {
        // The section has exactly this many 32-bit pixels.
        unsafe { std::slice::from_raw_parts_mut(self.bits, self.w * self.h) }
    }
}

impl Drop for Surface {
    fn drop(&mut self) {
        unsafe {
            DeleteDC(self.dc);
            DeleteObject(self.bmp);
        }
    }
}

struct Pane {
    window: HWND,
    surface: Option<Surface>,
}

impl Pane {
    fn draw(&mut self, c: &Canvas, at: (i32, i32), alpha: f32) {
        if c.w == 0 || c.h == 0 {
            return;
        }
        if self.surface.as_ref().is_none_or(|s| (s.w, s.h) != (c.w, c.h)) {
            self.surface = Surface::new(c.w, c.h);
        }
        let Some(s) = &mut self.surface else { return };
        s.pixels().copy_from_slice(&c.px);
        let (at, size, from) = (POINT { x: at.0, y: at.1 }, SIZE { cx: c.w as i32, cy: c.h as i32 }, POINT { x: 0, y: 0 });
        let blend = BLENDFUNCTION {
            BlendOp: AC_SRC_OVER as u8,
            BlendFlags: 0,
            SourceConstantAlpha: (alpha.clamp(0.0, 1.0) * 255.0) as u8,
            AlphaFormat: AC_SRC_ALPHA as u8,
        };
        unsafe { UpdateLayeredWindow(self.window, null_mut(), &at, &size, s.dc, &from, 0, &blend, ULW_ALPHA) };
    }

    fn visible(&self, on: bool) {
        unsafe { ShowWindow(self.window, if on { SW_SHOWNOACTIVATE } else { SW_HIDE }) };
    }
}

/// Text as a mask, drawn by Windows so that it has the system's font.
fn text(s: &str, height: f32, bold: bool) -> Mask {
    let s: Vec<u16> = s.encode_utf16().collect();
    if s.is_empty() {
        return Mask::default();
    }
    unsafe {
        let dc = CreateCompatibleDC(null_mut());
        let face = wide("Segoe UI");
        let weight = if bold { FW_SEMIBOLD } else { FW_NORMAL } as i32;
        let quality = ANTIALIASED_QUALITY as u32;
        let font = CreateFontW(-(height.round() as i32), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, quality, 0, face.as_ptr());
        let old = SelectObject(dc, font);
        let mut z = SIZE { cx: 0, cy: 0 };
        GetTextExtentPoint32W(dc, s.as_ptr(), s.len() as i32, &mut z);
        let (w, h) = (z.cx.max(1) as usize, z.cy.max(1) as usize);
        let mut m = Mask { w, h, a: vec![0; w * h] };
        if let Some(mut to) = Surface::new(w, h) {
            SelectObject(to.dc, font);
            SetBkMode(to.dc, TRANSPARENT as i32);
            SetTextColor(to.dc, 0x00ff_ffff);
            TextOutW(to.dc, 0, 0, s.as_ptr(), s.len() as i32);
            GdiFlush();
            m.a = to.pixels().iter().map(|p| (p >> 8 & 0xff) as u8).collect();
        }
        SelectObject(dc, old);
        DeleteDC(dc);
        DeleteObject(font);
        m
    }
}

fn scale_of(r: &RECT) -> f32 {
    let (mut x, mut y) = (96, 96);
    unsafe { GetDpiForMonitor(MonitorFromRect(r, MONITOR_DEFAULTTONEAREST), MDT_EFFECTIVE_DPI, &mut x, &mut y) };
    x.max(96) as f32 / 96.0
}

/// The bottom of the screen above the task bar.
fn floor(r: &RECT) -> i32 {
    let mut i: MONITORINFO = unsafe { std::mem::zeroed() };
    i.cbSize = size_of::<MONITORINFO>() as u32;
    let ok = unsafe { GetMonitorInfoW(MonitorFromRect(r, MONITOR_DEFAULTTONEAREST), &mut i) };
    if ok != 0 { i.rcWork.bottom } else { r.bottom }
}

struct Overlay {
    /// Top, bottom, left and right.
    edges: [Pane; 4],
    halo: Pane,
    pill: Pane,
}

impl Overlay {
    fn new() -> Option<Overlay> {
        let class = wide("RivenOverlay");
        let mut hidden = true;
        let mut pane = || unsafe {
            let style = WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
            let app = GetModuleHandleW(null());
            let window =
                CreateWindowExW(style, class.as_ptr(), null(), WS_POPUP, 0, 0, 1, 1, null_mut(), null_mut(), app, null());
            hidden &= SetWindowDisplayAffinity(window, WDA_EXCLUDEFROMCAPTURE) != 0;
            (!window.is_null()).then_some(Pane { window, surface: None })
        };
        unsafe {
            let mut c: WNDCLASSW = std::mem::zeroed();
            c.lpfnWndProc = Some(on_message);
            c.hInstance = GetModuleHandleW(null());
            c.lpszClassName = class.as_ptr();
            RegisterClassW(&c);
        }
        let o = Overlay { edges: [pane()?, pane()?, pane()?, pane()?], halo: pane()?, pill: pane()? };
        UNSEEN.store(hidden, Ordering::SeqCst);
        Some(o)
    }

    fn panes(&self) -> impl Iterator<Item = &Pane> {
        self.edges.iter().chain([&self.pill, &self.halo])
    }

    /// Everything from fading in to fading out.
    fn perform(&mut self) {
        let hook = unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(on_key), GetModuleHandleW(null()), 0) };
        let born = Instant::now();
        let (mut alpha, mut last) = (0.0f32, born);
        let (mut edges_at, mut pill_at, mut top_at) = (None::<Instant>, None::<Instant>, None::<Instant>);
        let (mut area, mut status, mut scale) = (RECT { left: 0, top: 0, right: 0, bottom: 0 }, String::new(), 0.0);
        let (mut labels, mut tag) = (None, Mask::default());
        let (mut halo, mut halo_at) = (Canvas::new(0, 0), None::<Instant>);
        let mut shown = false;
        loop {
            let now = Instant::now();
            let t = born.elapsed().as_secs_f32();
            let (on, rings) = {
                let mut s = SHARED.lock().unwrap();
                if s.scene.as_ref().is_some_and(|s| s.since.elapsed() > IDLE) {
                    s.scene = None;
                }
                s.rings.retain(|r| r.elapsed().as_secs_f32() < RING);
                if let Some(x) = &s.scene {
                    if size(&x.area) != size(&area) || (x.area.left, x.area.top) != (area.left, area.top) {
                        (area, scale, edges_at) = (x.area, scale_of(&x.area), None);
                        tag = text("Riven", 12.5 * scale, true);
                        labels = None;
                    }
                    if labels.is_none() || status != x.status {
                        status = x.status.clone();
                        labels = Some(Labels {
                            head: text("Riven is using your computer", 14.0 * scale, true),
                            status: text(&status, 13.5 * scale, false),
                            key: text("Esc", 11.5 * scale, true),
                            stop: text("to stop", 12.5 * scale, false),
                        });
                        pill_at = None;
                    }
                }
                let rings: Vec<f32> = s.rings.iter().map(|r| r.elapsed().as_secs_f32() / RING).collect();
                (s.scene.is_some(), rings)
            };
            let step = now.duration_since(last).as_secs_f32() / 0.22;
            last = now;
            alpha = if on { (alpha + step).min(1.0) } else { alpha - step };
            if alpha <= 0.0 && !on {
                break;
            }
            let fading = alpha < 1.0;
            let due = |at: Option<Instant>, ms: u64| fading || at.is_none_or(|a| a.elapsed() >= Duration::from_millis(ms));
            if due(edges_at, 85) {
                self.draw_edges(&area, scale, t, alpha);
                edges_at = Some(now);
            }
            if let Some(l) = labels.as_ref().filter(|_| due(pill_at, 70)) {
                let c = paint::pill(scale, t, l);
                let x = area.left + (size(&area).0 as i32 - c.w as i32) / 2;
                // Rises into place.
                let rise = ((1.0 - alpha) * 16.0 * scale) as i32;
                self.pill.draw(&c, (x, floor(&area) - c.h as i32 + rise), alpha);
                pill_at = Some(now);
            }
            let mut p = POINT { x: 0, y: 0 };
            unsafe { GetCursorPos(&mut p) };
            let (_, hot) = paint::halo_size(scale, &tag);
            // It follows the pointer in every frame, but glows more slowly.
            if due(halo_at, if rings.is_empty() { 60 } else { 15 }) {
                halo = paint::halo(scale, t, &tag, &rings);
                halo_at = Some(now);
            }
            self.halo.draw(&halo, (p.x - hot.0, p.y - hot.1), alpha);
            let show = !VEIL.load(Ordering::SeqCst);
            if show != shown {
                self.panes().for_each(|p| p.visible(show));
                UP.store(show, Ordering::SeqCst);
                shown = show;
            }
            // Other windows that stay on top would cover it.
            if top_at.is_none_or(|a| a.elapsed() > Duration::from_secs(1)) {
                let flags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE;
                for p in self.panes() {
                    unsafe { SetWindowPos(p.window, HWND_TOPMOST, 0, 0, 0, 0, flags) };
                }
                top_at = Some(now);
            }
            pump(Duration::from_millis(16).saturating_sub(now.elapsed()));
        }
        self.panes().for_each(|p| p.visible(false));
        UP.store(false, Ordering::SeqCst);
        if !hook.is_null() {
            unsafe { UnhookWindowsHookEx(hook) };
        }
    }

    fn draw_edges(&mut self, area: &RECT, scale: f32, t: f32, alpha: f32) {
        let (w, h) = size(area);
        let (w, h) = (w as usize, h as usize);
        let n = paint::edge_width(scale).min(w / 2).min(h / 2);
        let parts = [(0, 0, w, n), (0, h - n, w, n), (0, n, n, h - 2 * n), (w - n, n, n, h - 2 * n)];
        for (p, (x, y, w1, h1)) in self.edges.iter_mut().zip(parts) {
            let mut c = Canvas::new(w1, h1);
            paint::edge(&mut c, (x, y), (w, h), scale, t);
            p.draw(&c, (area.left + x as i32, area.top + y as i32), alpha);
        }
    }
}

/// Wait, but answer Windows at once: every key on the computer passes the hook.
fn pump(d: Duration) {
    let until = Instant::now() + d;
    loop {
        unsafe {
            let mut m: MSG = std::mem::zeroed();
            while PeekMessageW(&mut m, null_mut(), 0, 0, PM_REMOVE) != 0 {
                DispatchMessageW(&m);
            }
            let left = until.saturating_duration_since(Instant::now()).as_millis() as u32;
            if left == 0 {
                return;
            }
            MsgWaitForMultipleObjects(0, null(), 0, left, QS_ALLINPUT);
        }
    }
}

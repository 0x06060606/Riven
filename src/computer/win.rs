//! Screen, mouse and keyboard through the Windows API.

use super::{Action, Button, Point, View, overlay};
use crate::picture;
use anyhow::{Result, anyhow, bail};
use image::RgbImage;
use std::collections::HashSet;
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::Foundation::{CloseHandle, HWND, LPARAM, POINT, RECT};
use windows_sys::Win32::Graphics::Dwm::{DWMWA_CLOAKED, DwmGetWindowAttribute};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::Console::GetConsoleWindow;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::HiDpi::{DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetThreadDpiAwarenessContext};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

/// Longest side of a screenshot. Larger ones cost more and are scaled down by
/// many models anyway, which would make every click miss.
const SHOT: u32 = 1568;
/// Time for the screen to react before the next screenshot.
const SETTLE: Duration = Duration::from_millis(500);

static VIEW: Mutex<Option<View>> = Mutex::new(None);
/// Processes that own the window Riven runs in.
static OWN: Mutex<Option<HashSet<u32>>> = Mutex::new(None);

pub fn run(action: Action, cancel: &CancellationToken) -> Result<String> {
    // Coordinates are real pixels only for a thread that says so.
    unsafe { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    alive(cancel)?;
    let all = monitors();
    if all.is_empty() {
        bail!("there is no screen to use");
    }
    let now = VIEW.lock().unwrap().and_then(|v| all.get(v.screen - 1).map(|r| (v, *r)));
    let screen = match (&action, now) {
        (Action::Screenshot { screen: Some(n) }, _) => {
            if *n > all.len() {
                bail!("there is no screen {n}; there are {}", all.len());
            }
            *n
        }
        (_, Some((v, _))) => v.screen,
        _ => 1,
    };
    let area = all[screen - 1];
    overlay::show(area, &action.say(), cancel);
    // A monitor that was moved or resized makes the old coordinates wrong.
    let view = now.filter(|(v, r)| v.origin == (r.left, r.top) && v.size == size(r)).map(|n| n.0);
    let real = |p: Point| view.ok_or_else(|| anyhow!("take a screenshot first"))?.real(p);
    let done = match &action {
        Action::Windows => return Ok(windows()),
        Action::Zoom { from, to } => {
            let (a, b) = (real(*from)?, real(*to)?);
            let part = capture(RECT { left: a.0, top: a.1, right: b.0 + 1, bottom: b.1 + 1 })?;
            let part = enlarge(part);
            let m = picture::keep_screen(&part)?;
            return Ok(format!(
                "{}, {} to {}, {} enlarged. Coordinates for actions still refer to the last full screenshot.\n{m}",
                from.0, from.1, to.0, to.1
            ));
        }
        Action::Screenshot { .. } => String::new(),
        Action::Wait { seconds } => {
            sleep(Duration::from_secs_f32(*seconds), cancel)?;
            String::new()
        }
        Action::Focus { window } => format!("{} is in front\n", focus(window)?),
        Action::Move { at } => {
            glide(real(*at)?, cancel)?;
            String::new()
        }
        Action::Click { at, button, count, hold } => {
            let at = real(*at)?;
            let hold = hold.iter().map(|k| code(k).map(|c| c.0)).collect::<Result<Vec<u16>>>()?;
            glide(at, cancel)?;
            not_own_point(at)?;
            overlay::ripple();
            let _held = Held::press(&hold)?;
            for _ in 0..*count {
                mouse(down(*button), 0)?;
                std::thread::sleep(Duration::from_millis(30));
                mouse(up(*button), 0)?;
                std::thread::sleep(Duration::from_millis(50));
            }
            String::new()
        }
        Action::Drag { from, to } => {
            let (from, to) = (real(*from)?, real(*to)?);
            not_own_point(to)?;
            glide(from, cancel)?;
            not_own_point(from)?;
            overlay::ripple();
            mouse(down(Button::Left), 0)?;
            std::thread::sleep(Duration::from_millis(120));
            let r = glide(to, cancel);
            std::thread::sleep(Duration::from_millis(120));
            // Also when it was interrupted: a button must not stay down.
            mouse(up(Button::Left), 0)?;
            r?;
            String::new()
        }
        Action::Scroll { at, right, down } => {
            let at = real(*at)?;
            glide(at, cancel)?;
            not_own_point(at)?;
            for (n, flag, sign) in [(*down, MOUSEEVENTF_WHEEL, -1), (*right, MOUSEEVENTF_HWHEEL, 1)] {
                for _ in 0..n.abs() {
                    alive(cancel)?;
                    mouse(flag, sign * n.signum() * WHEEL_DELTA as i32)?;
                    std::thread::sleep(Duration::from_millis(15));
                }
            }
            String::new()
        }
        Action::Type { text } => {
            type_text(text, cancel)?;
            String::new()
        }
        Action::Key { keys, times } => {
            for _ in 0..*times {
                alive(cancel)?;
                chord(keys)?;
                std::thread::sleep(Duration::from_millis(30));
            }
            String::new()
        }
    };
    if !action.only_looks() {
        sleep(SETTLE, cancel)?;
    }
    let (view, marker) = shoot(screen, area)?;
    *VIEW.lock().unwrap() = Some(view);
    let which = if all.len() > 1 { format!("screen {screen} of {}\n", all.len()) } else { String::new() };
    let front = title(unsafe { GetForegroundWindow() });
    let front = if front.is_empty() { String::new() } else { format!("in front: {front:?}\n") };
    Ok(format!("{done}{which}{front}{marker}"))
}

fn alive(cancel: &CancellationToken) -> Result<()> {
    if cancel.is_cancelled() {
        bail!("stopped by the analyst");
    }
    Ok(())
}

fn sleep(d: Duration, cancel: &CancellationToken) -> Result<()> {
    let t = Instant::now();
    while t.elapsed() < d {
        alive(cancel)?;
        std::thread::sleep(Duration::from_millis(20).min(d));
    }
    alive(cancel)
}

// ---- seeing ----------------------------------------------------------------

pub fn size(r: &RECT) -> (u32, u32) {
    ((r.right - r.left).max(0) as u32, (r.bottom - r.top).max(0) as u32)
}

/// Every monitor, the main one first.
fn monitors() -> Vec<RECT> {
    unsafe extern "system" fn add(_: HMONITOR, _: HDC, r: *mut RECT, out: LPARAM) -> i32 {
        unsafe { (*(out as *mut Vec<RECT>)).push(*r) };
        1
    }
    let mut v: Vec<RECT> = vec![];
    unsafe { EnumDisplayMonitors(null_mut(), null(), Some(add), &mut v as *mut _ as LPARAM) };
    // The main monitor is the one at the origin.
    v.sort_by_key(|r| ((r.left, r.top) != (0, 0), r.left, r.top));
    v
}

fn capture(r: RECT) -> Result<RgbImage> {
    let (w, h) = size(&r);
    if w == 0 || h == 0 {
        bail!("there is nothing to see there");
    }
    let mut px = vec![0u8; w as usize * h as usize * 4];
    let ok = overlay::unseen(|| unsafe {
        let screen = GetDC(null_mut());
        let mem = CreateCompatibleDC(screen);
        let bmp = CreateCompatibleBitmap(screen, w as i32, h as i32);
        let old = SelectObject(mem, bmp);
        let copied = BitBlt(mem, 0, 0, w as i32, h as i32, screen, r.left, r.top, SRCCOPY);
        SelectObject(mem, old);
        let mut info: BITMAPINFO = std::mem::zeroed();
        info.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
        info.bmiHeader.biWidth = w as i32;
        info.bmiHeader.biHeight = -(h as i32); // from the top down
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        let rows = GetDIBits(mem, bmp, 0, h, px.as_mut_ptr().cast(), &mut info, DIB_RGB_COLORS);
        DeleteObject(bmp);
        DeleteDC(mem);
        ReleaseDC(null_mut(), screen);
        copied != 0 && rows == h as i32
    });
    if !ok {
        bail!(
            "Windows does not let Riven see the screen right now. It may be locked, or showing a question about administrator rights that only the analyst can answer."
        );
    }
    let rgb = px.as_chunks::<4>().0.iter().flat_map(|p| [p[2], p[1], p[0]]).collect();
    RgbImage::from_raw(w, h, rgb).ok_or_else(|| anyhow!("the screenshot is incomplete"))
}

fn shoot(screen: usize, area: RECT) -> Result<(View, String)> {
    let i = capture(area)?;
    let side = i.width().max(i.height());
    let small = if side > SHOT {
        let fit = |n: u32| (n as u64 * SHOT as u64 / side as u64).max(1) as u32;
        image::imageops::resize(&i, fit(i.width()), fit(i.height()), image::imageops::FilterType::Triangle)
    } else {
        i
    };
    let shot = small.dimensions();
    let view = View { screen, origin: (area.left, area.top), size: size(&area), shot };
    Ok((view, picture::keep_screen(&small)?))
}

/// Small parts are easier to read when they are larger.
fn enlarge(i: RgbImage) -> RgbImage {
    let side = i.width().max(i.height());
    let by = (SHOT / side.max(1)).clamp(1, 4);
    if by > 1 {
        image::imageops::resize(&i, i.width() * by, i.height() * by, image::imageops::FilterType::CatmullRom)
    } else if side > SHOT {
        let fit = |n: u32| (n as u64 * SHOT as u64 / side as u64).max(1) as u32;
        image::imageops::resize(&i, fit(i.width()), fit(i.height()), image::imageops::FilterType::Triangle)
    } else {
        i
    }
}

// ---- windows ---------------------------------------------------------------

fn title(w: HWND) -> String {
    let mut b = [0u16; 300];
    let n = unsafe { GetWindowTextW(w, b.as_mut_ptr(), b.len() as i32) };
    String::from_utf16_lossy(&b[..n.max(0) as usize])
}

fn pid(w: HWND) -> u32 {
    let mut p = 0;
    unsafe { GetWindowThreadProcessId(w, &mut p) };
    p
}

fn program(pid: u32) -> String {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return "?".into();
        }
        let (mut b, mut n) = ([0u16; 600], 600u32);
        let ok = QueryFullProcessImageNameW(h, 0, b.as_mut_ptr(), &mut n);
        CloseHandle(h);
        if ok == 0 {
            return "?".into();
        }
        let path = String::from_utf16_lossy(&b[..n as usize]);
        path.rsplit('\\').next().unwrap_or("?").to_string()
    }
}

/// Windows a person would find in Alt+Tab, front to back.
fn list() -> Vec<HWND> {
    unsafe extern "system" fn add(w: HWND, out: LPARAM) -> i32 {
        unsafe { (*(out as *mut Vec<HWND>)).push(w) };
        1
    }
    let mut v: Vec<HWND> = vec![];
    unsafe { EnumWindows(Some(add), &mut v as *mut _ as LPARAM) };
    v.retain(|w| unsafe {
        let mut cloaked = 0u32;
        DwmGetWindowAttribute(*w, DWMWA_CLOAKED as u32, (&mut cloaked as *mut u32).cast(), 4);
        let tool = GetWindowLongPtrW(*w, GWL_EXSTYLE) as u32 & WS_EX_TOOLWINDOW != 0;
        IsWindowVisible(*w) != 0 && cloaked == 0 && !tool && !title(*w).is_empty()
    });
    v
}

fn windows() -> String {
    let front = unsafe { GetForegroundWindow() };
    let line = |w: &HWND| {
        let mut marks = String::new();
        if *w == front {
            marks.push_str("  in front");
        }
        if unsafe { IsIconic(*w) } != 0 {
            marks.push_str("  minimised");
        }
        if is_own(*w) {
            marks.push_str("  Riven runs in this program; out of reach");
        }
        format!("{:#x}  {:?}  {}{marks}", *w as usize, title(*w), program(pid(*w)))
    };
    let v = list();
    format!("{}\n[{} windows]", v.iter().take(80).map(line).collect::<Vec<_>>().join("\n"), v.len())
}

fn focus(which: &str) -> Result<String> {
    let v = list();
    let id = crate::re::parse_num(which).filter(|_| which.trim().starts_with("0x"));
    let low = which.trim().to_lowercase();
    let hits: Vec<HWND> = match id {
        Some(n) => v.into_iter().filter(|w| *w as usize as u64 == n).collect(),
        None => v.into_iter().filter(|w| title(*w).to_lowercase().contains(&low)).collect(),
    };
    let w = match hits[..] {
        [] => bail!("no window matches `{which}`; `windows` lists them"),
        [w] => w,
        _ => {
            let l: Vec<String> = hits.iter().take(8).map(|w| format!("{:#x} {:?}", *w as usize, title(*w))).collect();
            bail!("several windows match; use an id: {}", l.join(", "));
        }
    };
    if is_own(w) {
        bail!("{OUT_OF_REACH}");
    }
    unsafe {
        if IsIconic(w) != 0 {
            ShowWindow(w, SW_RESTORE);
        }
        // Windows lets only the program that had the last input change the
        // window in front. Moving the mouse by nothing counts as input.
        send(&[mouse_input(0, 0, MOUSEEVENTF_MOVE, 0)])?;
        SetForegroundWindow(w);
    }
    for _ in 0..25 {
        if unsafe { GetForegroundWindow() } == w {
            return Ok(format!("{:?}", title(w)));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    bail!("Windows did not bring {:?} to the front; click on it instead", title(w))
}

// ---- Riven's own window ----------------------------------------------------

const OUT_OF_REACH: &str = "that is the window Riven runs in, which is out of reach. Bring the other program to the front with `focus`, or ask the analyst to move Riven aside";

pub fn mark_own_window() {
    let p = pid(unsafe { GetForegroundWindow() });
    if p != 0 {
        own(|v| v.insert(p));
    }
}

fn own<T>(f: impl FnOnce(&mut HashSet<u32>) -> T) -> T {
    let mut g = OWN.lock().unwrap();
    f(g.get_or_insert_with(|| {
        // Under Windows Terminal the console window is a hidden one that
        // belongs to the real one.
        let w = unsafe { GetConsoleWindow() };
        let root = unsafe { GetAncestor(w, GA_ROOTOWNER) };
        [w, root].into_iter().filter(|w| !w.is_null()).map(pid).chain([unsafe { GetCurrentProcessId() }]).collect()
    }))
}

fn is_own(w: HWND) -> bool {
    let root = unsafe { GetAncestor(w, GA_ROOTOWNER) };
    let p = [pid(w), pid(root)];
    own(|v| p.iter().any(|p| *p != 0 && v.contains(p)))
}

fn not_own_point(p: Point) -> Result<()> {
    // The overlay lets clicks through, so this finds what is below it.
    let w = unsafe { WindowFromPoint(POINT { x: p.0, y: p.1 }) };
    if !w.is_null() && is_own(w) {
        bail!("{OUT_OF_REACH}");
    }
    Ok(())
}

/// Keys go to the window in front, whichever that is by now.
fn not_own_focus() -> Result<()> {
    if is_own(unsafe { GetForegroundWindow() }) {
        bail!("{OUT_OF_REACH}");
    }
    Ok(())
}

// ---- mouse and keyboard ----------------------------------------------------

fn send(v: &[INPUT]) -> Result<()> {
    let n = unsafe { SendInput(v.len() as u32, v.as_ptr(), size_of::<INPUT>() as i32) };
    if n as usize != v.len() {
        bail!(
            "Windows refused the input. The program in front probably runs as administrator, which Riven cannot control; ask the analyst to do this step"
        );
    }
    Ok(())
}

fn mouse_input(x: i32, y: i32, flags: MOUSE_EVENT_FLAGS, data: i32) -> INPUT {
    let mi = MOUSEINPUT { dx: x, dy: y, mouseData: data as u32, dwFlags: flags, time: 0, dwExtraInfo: 0 };
    INPUT { r#type: INPUT_MOUSE, Anonymous: INPUT_0 { mi } }
}

fn key_input(vk: u16, unicode: u16, flags: KEYBD_EVENT_FLAGS) -> INPUT {
    let ki = KEYBDINPUT { wVk: vk, wScan: unicode, dwFlags: flags, time: 0, dwExtraInfo: 0 };
    INPUT { r#type: INPUT_KEYBOARD, Anonymous: INPUT_0 { ki } }
}

fn mouse(flags: MOUSE_EVENT_FLAGS, data: i32) -> Result<()> {
    send(&[mouse_input(0, 0, flags, data)])
}

/// Windows swaps the buttons of left-handed people after this point.
fn physical(b: Button) -> Button {
    match (b, unsafe { GetSystemMetrics(SM_SWAPBUTTON) } != 0) {
        (Button::Left, true) => Button::Right,
        (Button::Right, true) => Button::Left,
        (b, _) => b,
    }
}

fn down(b: Button) -> MOUSE_EVENT_FLAGS {
    match physical(b) {
        Button::Left => MOUSEEVENTF_LEFTDOWN,
        Button::Right => MOUSEEVENTF_RIGHTDOWN,
        Button::Middle => MOUSEEVENTF_MIDDLEDOWN,
    }
}

fn up(b: Button) -> MOUSE_EVENT_FLAGS {
    match physical(b) {
        Button::Left => MOUSEEVENTF_LEFTUP,
        Button::Right => MOUSEEVENTF_RIGHTUP,
        Button::Middle => MOUSEEVENTF_MIDDLEUP,
    }
}

fn pointer() -> Point {
    let mut p = POINT { x: 0, y: 0 };
    unsafe { GetCursorPos(&mut p) };
    (p.x, p.y)
}

fn put_pointer(p: Point) -> Result<()> {
    let m = |i| unsafe { GetSystemMetrics(i) };
    let (x, y) = (m(SM_XVIRTUALSCREEN), m(SM_YVIRTUALSCREEN));
    let (w, h) = (m(SM_CXVIRTUALSCREEN).max(2), m(SM_CYVIRTUALSCREEN).max(2));
    let part = |v: i32, from: i32, n: i32| ((v - from) as i64 * 65535 / (n - 1) as i64) as i32;
    // Real input, so that programs notice the way there as well.
    let flags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
    send(&[mouse_input(part(p.0, x, w), part(p.1, y, h), flags, 0)])?;
    // That is exact to about a pixel; this is exact.
    unsafe { SetCursorPos(p.0, p.1) };
    Ok(())
}

/// Move the pointer the way a hand does, so that the analyst can follow it.
fn glide(to: Point, cancel: &CancellationToken) -> Result<()> {
    let from = pointer();
    let (dx, dy) = ((to.0 - from.0) as f32, (to.1 - from.1) as f32);
    let far = dx.hypot(dy);
    if far > 2.0 {
        let time = (160.0 + far * 0.28).min(620.0) / 1000.0;
        let t = Instant::now();
        loop {
            alive(cancel)?;
            let k = t.elapsed().as_secs_f32() / time;
            if k >= 1.0 {
                break;
            }
            put_pointer(super::paint::path(from, to, k))?;
            std::thread::sleep(Duration::from_millis(7));
        }
    }
    put_pointer(to)
}

/// Keys that are held down until this is dropped, whatever happens.
struct Held(Vec<u16>);

impl Held {
    fn press(v: &[u16]) -> Result<Held> {
        let mut h = Held(vec![]);
        for k in v {
            send(&[key_input(*k, 0, extended(*k))])?;
            h.0.push(*k);
        }
        Ok(h)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        for k in self.0.iter().rev() {
            let _ = send(&[key_input(*k, 0, extended(*k) | KEYEVENTF_KEYUP)]);
        }
    }
}

/// Keys that share a code with the number pad.
fn extended(vk: u16) -> KEYBD_EVENT_FLAGS {
    let far = [
        VK_UP,
        VK_DOWN,
        VK_LEFT,
        VK_RIGHT,
        VK_HOME,
        VK_END,
        VK_PRIOR,
        VK_NEXT,
        VK_INSERT,
        VK_DELETE,
        VK_LWIN,
        VK_APPS,
        VK_SNAPSHOT,
    ];
    if far.contains(&vk) { KEYEVENTF_EXTENDEDKEY } else { 0 }
}

/// The code of a key, and whether it needs Shift.
fn code(name: &str) -> Result<(u16, bool)> {
    let vk = match name {
        "ctrl" | "control" => VK_CONTROL,
        "shift" => VK_SHIFT,
        "alt" | "option" => VK_MENU,
        "win" | "windows" | "super" | "meta" | "cmd" => VK_LWIN,
        "enter" | "return" => VK_RETURN,
        "esc" | "escape" => VK_ESCAPE,
        "tab" => VK_TAB,
        "space" => VK_SPACE,
        "backspace" => VK_BACK,
        "delete" | "del" => VK_DELETE,
        "insert" | "ins" => VK_INSERT,
        "home" => VK_HOME,
        "end" => VK_END,
        "pageup" | "page_up" | "pgup" => VK_PRIOR,
        "pagedown" | "page_down" | "pgdn" => VK_NEXT,
        "up" | "arrowup" => VK_UP,
        "down" | "arrowdown" => VK_DOWN,
        "left" | "arrowleft" => VK_LEFT,
        "right" | "arrowright" => VK_RIGHT,
        "menu" | "apps" => VK_APPS,
        "printscreen" => VK_SNAPSHOT,
        "capslock" => VK_CAPITAL,
        _ => {
            if let Some(n) = name.strip_prefix('f').and_then(|n| n.parse::<u16>().ok()).filter(|n| (1..=24).contains(n)) {
                return Ok((VK_F1 + n - 1, false));
            }
            let mut c = name.encode_utf16();
            let (Some(c), None) = (c.next(), c.next()) else { bail!("there is no key `{name}`") };
            let v = unsafe { VkKeyScanW(c) };
            // The upper half says which other keys it takes on this keyboard.
            if v == -1 || v >> 8 & !1 != 0 {
                bail!("this keyboard has no single key for `{name}`; use `type`");
            }
            return Ok((v as u16 & 0xff, v >> 8 & 1 != 0));
        }
    };
    Ok((vk, false))
}

fn chord(names: &[String]) -> Result<()> {
    let mut v = vec![];
    for n in names {
        let (vk, shift) = code(n)?;
        if shift && !v.contains(&VK_SHIFT) {
            v.push(VK_SHIFT);
        }
        v.push(vk);
    }
    not_own_focus()?;
    let held = Held::press(&v)?;
    std::thread::sleep(Duration::from_millis(25));
    drop(held);
    Ok(())
}

fn type_text(text: &str, cancel: &CancellationToken) -> Result<()> {
    let text = text.replace("\r\n", "\n");
    // Short texts are typed at a pace one can follow, long ones faster.
    let pause = Duration::from_millis(if text.len() < 200 { 14 } else { 3 });
    for (n, c) in text.chars().enumerate() {
        // The window in front can change at any time while typing.
        let ok = alive(cancel).and_then(|()| not_own_focus());
        let ok = ok.and_then(|()| match c {
            '\n' | '\r' => tap(VK_RETURN),
            '\t' => tap(VK_TAB),
            c => {
                let mut b = [0; 2];
                let v: Vec<INPUT> = c
                    .encode_utf16(&mut b)
                    .iter()
                    .flat_map(|u| [KEYEVENTF_UNICODE, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP].map(|f| key_input(0, *u, f)))
                    .collect();
                send(&v)
            }
        });
        ok.map_err(|e| anyhow!("{e} ({n} characters were typed)"))?;
        std::thread::sleep(pause);
    }
    Ok(())
}

fn tap(vk: u16) -> Result<()> {
    send(&[key_input(vk, 0, 0), key_input(vk, 0, KEYEVENTF_KEYUP)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_have_codes() {
        assert_eq!(code("ctrl").unwrap(), (VK_CONTROL, false));
        assert_eq!(code("f12").unwrap(), (VK_F12, false));
        assert_eq!(code("a").unwrap(), (VK_A, false));
        assert!(code("hyper").is_err() && code("f25").is_err());
    }

    #[test]
    fn small_parts_are_enlarged() {
        assert_eq!(enlarge(RgbImage::new(100, 50)).dimensions(), (400, 200));
        assert_eq!(enlarge(RgbImage::new(3136, 100)).dimensions(), (1568, 50));
    }
}

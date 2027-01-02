//! The panel beside the conversation: a browsable view of the target.

use super::highlight;
use super::text::{bytes, chop, clean, fit, fuzzy, width};
use super::theme::{Theme, c, mix};
use crate::re::Binary;
use crate::re::analysis::Function;
use crate::re::analysis::Str;
use crate::re::disasm::Insn;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Files,
    Map,
    Functions,
    Strings,
    Code,
    Hex,
    Findings,
}

pub const TABS: [(Tab, &str); 7] = [
    (Tab::Files, "Files"),
    (Tab::Map, "Map"),
    (Tab::Functions, "Functions"),
    (Tab::Strings, "Strings"),
    (Tab::Code, "Code"),
    (Tab::Hex, "Hex"),
    (Tab::Findings, "Findings"),
];

/// A scrolling list position.
#[derive(Clone, Copy, Debug, Default)]
pub struct Cursor {
    pub at: usize,
    pub top: usize,
}

impl Cursor {
    pub fn step(&mut self, by: isize, len: usize) {
        self.at = self.at.saturating_add_signed(by).min(len.saturating_sub(1));
    }
    pub fn show(&mut self, h: usize, len: usize) {
        self.at = self.at.min(len.saturating_sub(1));
        if self.at < self.top {
            self.top = self.at;
        } else if h > 0 && self.at >= self.top + h {
            self.top = self.at + 1 - h;
        }
        self.top = self.top.min(len.saturating_sub(h));
    }
}

struct Edge {
    from: usize,
    to: usize,
    lane: usize,
}

struct Code {
    start: u64,
    /// False when showing raw disassembly outside any known function.
    known: bool,
    insns: Vec<Insn>,
    edges: Vec<Edge>,
    lanes: usize,
    cur: Cursor,
}

const MAX_LANES: usize = 6;
const MAX_INSNS: usize = 20_000;

pub struct Inspector {
    pub tab: Tab,
    /// Move along with what the agent looks at.
    pub follow: bool,
    /// Typing goes to the filter.
    pub filtering: bool,
    fns: (String, Option<Vec<Function>>, Cursor, bool),
    strs: (String, Option<Vec<Str>>, Cursor),
    code: Option<Code>,
    back: Vec<u64>,
    hex: u64,
    finds: Cursor,
    map_top: usize,
    /// Screen row -> list index, for the mouse.
    body: Rect,
    tab_x: Vec<(u16, u16)>,
}

/// What a key or click asks the app to do.
#[derive(Debug, PartialEq)]
pub enum Ask {
    Nothing,
    Leave,
    Xrefs(u64),
    Rename(u64),
    /// Put a mention of this place in the message box.
    Mention(u64),
    Copy(String),
}

impl Default for Inspector {
    fn default() -> Self {
        Inspector {
            tab: Tab::Map,
            follow: true,
            filtering: false,
            fns: (String::new(), None, Cursor::default(), false),
            strs: (String::new(), None, Cursor::default()),
            code: None,
            back: vec![],
            hex: 0,
            finds: Cursor::default(),
            map_top: 0,
            body: Rect::default(),
            tab_x: vec![],
        }
    }
}

impl Inspector {
    /// Names changed, so anything printed with them is stale.
    pub fn refresh(&mut self, b: &Arc<Binary>) {
        self.fns.1 = None;
        if let Some(c) = self.code.take() {
            let at = c.insns.get(c.cur.at).map_or(c.start, |i| i.addr);
            let top = c.cur.top;
            self.load(b, at);
            if let Some(c) = &mut self.code {
                c.cur.top = top;
            }
        }
    }

    fn load(&mut self, b: &Arc<Binary>, va: u64) -> bool {
        if let Some(c) = &mut self.code
            && let Some(i) = c.insns.iter().position(|i| va >= i.addr && va < i.addr + i.len as u64)
        {
            c.cur.at = i;
            return true;
        }
        let f = b.function_at(va);
        let insns = match f {
            Some(f) => b.disasm(f.addr, (f.end - f.addr) as usize, MAX_INSNS),
            None if b.img.is_exec(va) => b.disasm(va, 4096, 512),
            None => return false,
        };
        if insns.is_empty() {
            return false;
        }
        let at = insns.iter().position(|i| va < i.addr + i.len as u64).unwrap_or(0);
        let (edges, lanes) = edges(&insns);
        let start = insns[0].addr;
        self.code = Some(Code { start, known: f.is_some(), insns, edges, lanes, cur: Cursor { at, top: at.saturating_sub(4) } });
        true
    }

    /// Show an address in the most useful view. Returns false if it is not mapped.
    pub fn goto(&mut self, b: &Arc<Binary>, va: u64) -> bool {
        if b.img.section_at(va).is_none() {
            return false;
        }
        if let Some(h) = self.here() {
            self.back.push(h);
            if self.back.len() > 200 {
                self.back.remove(0);
            }
        }
        self.show(b, va);
        true
    }

    fn show(&mut self, b: &Arc<Binary>, va: u64) {
        if b.img.is_exec(va) && self.load(b, va) {
            self.tab = Tab::Code;
        } else {
            self.hex = va;
            self.tab = Tab::Hex;
        }
    }

    fn here(&self) -> Option<u64> {
        match self.tab {
            Tab::Code => self.code.as_ref().and_then(|c| c.insns.get(c.cur.at)).map(|i| i.addr),
            Tab::Hex => Some(self.hex),
            _ => None,
        }
    }

    /// The address under the cursor.
    pub fn selected(&mut self, b: &Arc<Binary>) -> Option<u64> {
        match self.tab {
            Tab::Functions => {
                let at = self.fns.2.at;
                self.functions(b).get(at).map(|f| f.addr)
            }
            Tab::Strings => {
                let at = self.strs.2.at;
                self.strings(b).get(at).map(|s| s.va)
            }
            Tab::Findings => {
                let n = b.notes.read().unwrap();
                n.findings.iter().map(|f| f.addr).chain(n.names.keys().map(|a| Some(*a))).nth(self.finds.at).flatten()
            }
            Tab::Files => None,
            Tab::Map => b.img.entry,
            _ => self.here(),
        }
    }

    fn functions(&mut self, b: &Arc<Binary>) -> &[Function] {
        let (q, list, _, by_size) = &mut self.fns;
        list.get_or_insert_with(|| {
            let mut v: Vec<(i32, Function)> =
                b.an.functions
                    .iter()
                    .filter_map(|f| if q.is_empty() { Some((0, *f)) } else { fuzzy(q, &b.label(f.addr)?).map(|s| (s, *f)) })
                    .collect();
            if *by_size {
                v.sort_by_key(|f| std::cmp::Reverse(f.1.end - f.1.addr));
            } else if !q.is_empty() {
                v.sort_by_key(|f| std::cmp::Reverse(f.0));
            }
            v.into_iter().map(|f| f.1).collect()
        })
    }

    fn strings(&mut self, b: &Arc<Binary>) -> &[Str] {
        let (q, list, _) = &mut self.strs;
        list.get_or_insert_with(|| {
            let q = q.to_lowercase();
            b.an.strings.iter().filter(|s| q.is_empty() || b.text(**s).to_lowercase().contains(&q)).copied().collect()
        })
    }

    pub fn move_by(&mut self, b: &Arc<Binary>, by: isize) {
        match self.tab {
            Tab::Files => {}
            Tab::Map => self.map_top = self.map_top.saturating_add_signed(by),
            Tab::Functions => {
                let n = self.functions(b).len();
                self.fns.2.step(by, n)
            }
            Tab::Strings => {
                let n = self.strings(b).len();
                self.strs.2.step(by, n)
            }
            Tab::Code => {
                if let Some(c) = &mut self.code {
                    c.cur.step(by, c.insns.len())
                }
            }
            Tab::Hex => {
                let to = self.hex.saturating_add_signed(by as i64 * 16);
                if b.img.bytes(to, 1).is_some() {
                    self.hex = to;
                }
            }
            Tab::Findings => {
                let n = b.notes.read().unwrap();
                self.finds.step(by, n.findings.len() + n.names.len())
            }
        }
    }

    pub fn key(&mut self, b: &Arc<Binary>, k: KeyEvent) -> Ask {
        if self.filtering {
            let q = if self.tab == Tab::Strings { &mut self.strs.0 } else { &mut self.fns.0 };
            match k.code {
                KeyCode::Esc => {
                    q.clear();
                    self.filtering = false;
                }
                KeyCode::Enter | KeyCode::Down | KeyCode::Up | KeyCode::Tab => {
                    self.filtering = false;
                    return Ask::Nothing;
                }
                KeyCode::Backspace => drop(q.pop()),
                KeyCode::Char(c) if !k.modifiers.contains(KeyModifiers::CONTROL) => q.push(c),
                _ => return Ask::Nothing,
            }
            if self.tab == Tab::Strings {
                (self.strs.1, self.strs.2) = (None, Cursor::default());
            } else {
                (self.fns.1, self.fns.2) = (None, Cursor::default());
            }
            return Ask::Nothing;
        }
        let page = self.body.height.saturating_sub(2).max(1) as isize;
        match k.code {
            KeyCode::Esc => return Ask::Leave,
            KeyCode::Char(d @ '1'..='7') => self.tab = TABS[d as usize - '1' as usize].0,
            KeyCode::Left | KeyCode::Right | KeyCode::Char('h' | 'l') => {
                let i = TABS.iter().position(|t| t.0 == self.tab).unwrap_or(0);
                let next = matches!(k.code, KeyCode::Right | KeyCode::Char('l'));
                self.tab = TABS[(i + if next { 1 } else { TABS.len() - 1 }) % TABS.len()].0;
            }
            KeyCode::Up | KeyCode::Char('k') => self.move_by(b, -1),
            KeyCode::Down | KeyCode::Char('j') => self.move_by(b, 1),
            KeyCode::PageUp => self.move_by(b, -page),
            KeyCode::PageDown | KeyCode::Char(' ') => self.move_by(b, page),
            KeyCode::Home | KeyCode::Char('g') if self.tab != Tab::Hex => self.move_by(b, isize::MIN / 2),
            KeyCode::End | KeyCode::Char('G') if self.tab != Tab::Hex => self.move_by(b, isize::MAX / 2),
            KeyCode::Char('/') => {
                if !matches!(self.tab, Tab::Functions | Tab::Strings) {
                    self.tab = Tab::Functions;
                }
                self.filtering = true;
            }
            KeyCode::Char('s') if self.tab == Tab::Functions => {
                self.fns.3 = !self.fns.3;
                (self.fns.1, self.fns.2) = (None, Cursor::default());
            }
            KeyCode::Char('f') => self.follow = !self.follow,
            KeyCode::Enter => self.enter(b),
            KeyCode::Backspace | KeyCode::Char('b') => {
                if let Some(a) = self.back.pop() {
                    self.show(b, a);
                }
            }
            KeyCode::Char(c @ ('x' | 'n' | 'a' | 'y' | 'd')) => {
                let Some(va) = self.selected(b) else { return Ask::Nothing };
                match c {
                    'x' => return Ask::Xrefs(va),
                    'n' => return Ask::Rename(va),
                    'a' => return Ask::Mention(va),
                    'y' => return Ask::Copy(format!("{va:#x}")),
                    _ => {
                        self.hex = va;
                        self.tab = Tab::Hex;
                    }
                }
            }
            _ => {}
        }
        Ask::Nothing
    }

    /// Follow whatever is selected.
    fn enter(&mut self, b: &Arc<Binary>) {
        let to = match (self.tab, &self.code) {
            (Tab::Code, Some(c)) => c.insns.get(c.cur.at).and_then(|i| i.target),
            (Tab::Hex, _) => b.img.ptr(self.hex),
            _ => self.selected(b),
        };
        if let Some(to) = to {
            self.goto(b, to);
        }
    }

    pub fn click(&mut self, b: Option<&Arc<Binary>>, x: u16, y: u16) {
        if y < self.body.y {
            if let Some(i) = self.tab_x.iter().position(|(lo, hi)| x >= *lo && x < *hi) {
                self.tab = TABS[i].0;
            }
            return;
        }
        let Some(b) = b else { return };
        let row = (y - self.body.y) as usize;
        let cur = match self.tab {
            Tab::Functions => &mut self.fns.2,
            Tab::Strings => &mut self.strs.2,
            Tab::Findings => &mut self.finds,
            Tab::Code => match &mut self.code {
                Some(c) => &mut c.cur,
                None => return,
            },
            _ => return,
        };
        // A click on the selected row opens it.
        let head = usize::from(self.tab != Tab::Findings);
        let Some(row) = row.checked_sub(head) else { return };
        if cur.at == cur.top + row {
            self.enter(b);
        } else {
            cur.at = cur.top + row;
        }
    }

    // ---- drawing -----------------------------------------------------------

    /// Draw the row of tabs and work out where the body goes.
    pub fn tabs(&mut self, buf: &mut Buffer, area: Rect, t: &Theme, focus: bool) {
        self.tab_x.clear();
        let mut x = area.x + 1;
        let short = area.width < 58;
        for (tab, name) in TABS {
            let name = if short && tab != self.tab { &name[..name.len().min(4)] } else { name };
            let on = tab == self.tab;
            let st = if on { t.bold() } else { t.f() };
            self.tab_x.push((x, x + name.len() as u16 + 2));
            if x + name.len() as u16 + 2 > area.right() {
                break;
            }
            buf.set_string(x + 1, area.y, name, st);
            for i in 0..name.len() as u16 + 2 {
                let lit = if focus { t.ramp_at(i as f32 / (name.len() as f32 + 2.0)) } else { t.dim };
                let (ch, col) = if on { ("━", lit) } else { ("─", t.line) };
                buf.set_string(x + i, area.y + 1, ch, t.fg(col));
            }
            x += name.len() as u16 + 2;
        }
        for i in x..area.right() {
            buf.set_string(i, area.y + 1, "─", t.fg(t.line));
        }
        let body = Rect { x: area.x + 1, y: area.y + 2, width: area.width - 2, height: area.height - 2 };
        self.body = body;
    }

    pub fn body(&self) -> Rect {
        self.body
    }

    /// Paint lines into the body, filling selected rows to the edge.
    pub fn paint(buf: &mut Buffer, body: Rect, lines: &[Line]) {
        for (i, l) in lines.iter().take(body.height as usize).enumerate() {
            let y = body.y + i as u16;
            buf.set_line(body.x, y, l, body.width);
            if let Some(bg) = l.style.bg {
                buf.set_style(Rect { y, height: 1, ..body }, Style::new().bg(bg));
            }
        }
    }

    /// What the selected instruction refers to.
    pub fn code_target(&self) -> Option<u64> {
        let c = self.code.as_ref().filter(|_| self.tab == Tab::Code)?;
        c.insns.get(c.cur.at)?.target
    }

    pub fn can_go_back(&self) -> bool {
        !self.back.is_empty()
    }

    pub fn draw(&mut self, buf: &mut Buffer, area: Rect, t: &Theme, b: Option<&Arc<Binary>>, focus: bool) {
        buf.set_style(area, Style::new().bg(c(t.panel)));
        if area.width < 20 || area.height < 4 {
            return;
        }
        self.tabs(buf, area, t, focus);
        let body = self.body;
        let Some(b) = b else {
            let msg = ["No target open.", "", "Type /open and a path, or", "drop a file on the terminal."];
            for (i, m) in msg.iter().enumerate().take(body.height as usize) {
                buf.set_stringn(body.x + 1, body.y + 1 + i as u16, m, body.width as usize, t.f());
            }
            return;
        };
        let (w, h) = (body.width as usize, body.height as usize);
        let lines = match self.tab {
            Tab::Files => vec![], // drawn by the app, which owns the file list
            Tab::Map => self.map(b, w, h, t),
            Tab::Functions => self.fn_lines(b, w, h, t, focus),
            Tab::Strings => self.str_lines(b, w, h, t, focus),
            Tab::Code => self.code_lines(b, w, h, t, focus),
            Tab::Hex => self.hex_lines(b, w, h, t),
            Tab::Findings => self.find_lines(b, w, h, t, focus),
        };
        Self::paint(buf, body, &lines);
    }

    fn filter_line(&self, q: &str, n: usize, all: usize, extra: &str, t: &Theme) -> Line<'static> {
        let mut l = vec![];
        if self.filtering || !q.is_empty() {
            l.push(Span::styled("/", t.a()));
            l.push(Span::styled(q.to_string(), t.t()));
            if self.filtering {
                l.push(Span::styled("▍", t.a()));
            }
            l.push(Span::styled(format!("  {n} of {all}"), t.f()));
        } else {
            l.push(Span::styled(format!("{all}{extra}"), t.f()));
        }
        Line::from(l)
    }

    fn fn_lines(&mut self, b: &Arc<Binary>, w: usize, h: usize, t: &Theme, focus: bool) -> Vec<Line<'static>> {
        let n = self.functions(b).len();
        self.fns.2.show(h.saturating_sub(1), n);
        let cur = self.fns.2;
        let hint = if self.fns.3 { " functions, largest first" } else { " functions   / filter   s by size" };
        let mut out = vec![self.filter_line(&self.fns.0.clone(), n, b.an.functions.len(), hint, t)];
        let aw = addr_width(b);
        let ported: std::collections::HashSet<u64> = b.notes.read().unwrap().ports.keys().copied().collect();
        for (i, f) in self.functions(b).iter().enumerate().skip(cur.top).take(h) {
            let (size, refs) = (f.end - f.addr, b.xrefs_to(f.addr, f.addr + 1).len());
            let known = b.is_named(f.addr);
            let nw = w.saturating_sub(aw + 16);
            let tick = if ported.contains(&f.addr) { "✓ " } else { "" };
            let name = fit(&format!("{tick}{}", clean(&b.label(f.addr).unwrap_or_default())), nw);
            let pad = nw - width(&name);
            let l = Line::from(vec![
                Span::styled(format!("{:<aw$} ", format!("{:#x}", f.addr)), t.fg(t.addr)),
                Span::styled(
                    name,
                    if !tick.is_empty() {
                        t.fg(t.ok)
                    } else if known {
                        t.t()
                    } else {
                        t.d()
                    },
                ),
                Span::raw(" ".repeat(pad)),
                Span::styled(
                    format!("{:>8}", bytes(size).replace(" KiB", "K").replace(" MiB", "M").replace(" B", "")),
                    heat(size as f32 / 4000.0, t),
                ),
                Span::styled(format!("{:>6}", if refs > 0 { format!("×{refs}") } else { String::new() }), t.f()),
            ]);
            out.push(mark(l, i == cur.at, focus, t));
        }
        out
    }

    fn str_lines(&mut self, b: &Arc<Binary>, w: usize, h: usize, t: &Theme, focus: bool) -> Vec<Line<'static>> {
        let n = self.strings(b).len();
        self.strs.2.show(h.saturating_sub(1), n);
        let cur = self.strs.2;
        let mut out = vec![self.filter_line(&self.strs.0.clone(), n, b.an.strings.len(), " strings   / filter   x xrefs", t)];
        let aw = addr_width(b);
        for (i, s) in self.strings(b).iter().enumerate().skip(cur.top).take(h) {
            let used = !b.xrefs_to(s.va, s.va.checked_add(s.len as u64).unwrap_or(s.va)).is_empty();
            let q = b.quoted(*s, w);
            let l = Line::from(vec![
                Span::styled(format!("{:<aw$} ", format!("{:#x}", s.va)), t.fg(t.addr)),
                Span::styled(if used { "• " } else { "  " }, t.a()),
                Span::styled(fit(&q, w.saturating_sub(aw + 3)), if used { t.fg(t.string) } else { t.d() }),
            ]);
            out.push(mark(l, i == cur.at, focus, t));
        }
        out
    }

    fn code_lines(&mut self, b: &Arc<Binary>, w: usize, h: usize, t: &Theme, focus: bool) -> Vec<Line<'static>> {
        if self.code.is_none()
            && let Some(e) = b.img.entry.or_else(|| b.an.functions.first().map(|f| f.addr))
        {
            self.load(b, e);
        }
        let Some(code) = &mut self.code else {
            return vec![Line::styled(format!("No disassembly for {}.", b.img.arch_name), t.f())];
        };
        let rows = h.saturating_sub(1);
        code.cur.show(rows, code.insns.len());
        let cur = code.cur;
        let name = if code.known { b.label(code.start).unwrap_or_default() } else { b.place(code.start) };
        let calls = b.callers(code.start).len();
        let mut out = vec![Line::from(vec![
            Span::styled(fit(&clean(&name), w / 2), t.bold()),
            Span::styled(format!("  {} instructions · {calls} callers", code.insns.len()), t.f()),
            Span::styled(if self.follow { "  ◉ following" } else { "" }, t.a()),
        ])];
        let aw = addr_width(b);
        let lanes = if w > 60 { code.lanes } else { 0 };
        let targets: std::collections::HashSet<usize> = code.edges.iter().map(|e| e.to).collect();
        for (i, ins) in code.insns.iter().enumerate().skip(cur.top).take(rows) {
            let mut l = vec![Span::styled(
                format!("{:<aw$} ", format!("{:#x}", ins.addr)),
                if targets.contains(&i) { t.fg(t.addr) } else { t.f() },
            )];
            if lanes > 0 {
                l.extend(gutter(&code.edges, lanes, i, cur.at, t));
            }
            let text = match &ins.comment {
                Some(c) => format!("{}  ; {}", clean(&ins.text), clean(c)),
                None => clean(&ins.text),
            };
            l.extend(highlight::asm(&text, t));
            let l = chop(l, w).swap_remove(0);
            out.push(mark(Line::from(l), i == cur.at, focus, t));
        }
        out
    }

    fn hex_lines(&mut self, b: &Arc<Binary>, w: usize, h: usize, t: &Theme) -> Vec<Line<'static>> {
        if b.img.section_at(self.hex).is_none() {
            self.hex = b.img.sections.first().map_or(0, |s| s.va);
        }
        let aw = addr_width(b);
        let per = if w >= aw + 68 { 16 } else { 8 };
        let sec = b.img.section_at(self.hex).map(|s| s.name.clone()).unwrap_or_default();
        let mut out =
            vec![Line::from(vec![Span::styled(clean(&sec), t.bold()), Span::styled(format!("  {}", b.place(self.hex)), t.f())])];
        let class = |v: u8| match v {
            0 => t.fg(t.line),
            0xff => t.fg(t.err),
            0x20..0x7f => t.fg(t.string),
            _ => t.d(),
        };
        let Some(d) = b.img.bytes(self.hex, per * h) else {
            out.push(Line::styled("No bytes in the file here (zero-filled at run time).", t.f()));
            return out;
        };
        for (i, row) in d.chunks(per).enumerate().take(h - 1) {
            let mut l = vec![Span::styled(format!("{:<aw$} ", format!("{:#x}", self.hex + (i * per) as u64)), t.fg(t.addr))];
            for k in 0..per {
                let gap = if k == 8 { "  " } else { " " };
                l.push(Span::raw(gap));
                l.push(row.get(k).map_or(Span::raw("  "), |v| Span::styled(format!("{v:02x}"), class(*v))));
            }
            l.push(Span::raw("  "));
            for v in row {
                let ch = if (0x20..0x7f).contains(v) { *v as char } else { '·' };
                l.push(Span::styled(ch.to_string(), class(*v)));
            }
            out.push(Line::from(l));
        }
        out
    }

    fn map(&mut self, b: &Arc<Binary>, w: usize, h: usize, t: &Theme) -> Vec<Line<'static>> {
        let i = &b.img;
        let head = |s: &str| Line::from(vec![Span::styled(s.to_string(), t.a().add_modifier(Modifier::BOLD))]);
        let kv = |k: &str, v: String| {
            Line::from(vec![Span::styled(format!("{k:<11}"), t.f()), Span::styled(fit(&clean(&v), w.saturating_sub(11)), t.t())])
        };
        let mut o = vec![
            Line::from(vec![Span::styled(fit(&clean(&i.file_name()), w), t.bold())]),
            Line::from(vec![Span::styled(format!("{} · {}", i.kind, bytes(i.data.len() as u64)), t.d())]),
            Line::default(),
            kv("sha256", i.sha256.clone()),
        ];
        if let Some(e) = i.entry {
            o.push(kv("entry", format!("{e:#x}")));
        }
        o.extend(i.facts.iter().map(|(k, v)| kv(k, v.clone())));
        o.push(kv(
            "analysis",
            format!(
                "{} functions, {} strings, {} xrefs in {}",
                b.an.functions.len(),
                b.an.strings.len(),
                b.an.to.len(),
                super::text::duration(b.took)
            ),
        ));
        if !i.hardening.is_empty() {
            o.push(Line::default());
            o.push(head("Hardening"));
            let mut l: Vec<Span> = vec![];
            let mut used = 0;
            for (n, on) in &i.hardening {
                if used + n.len() + 5 > w {
                    o.push(Line::from(std::mem::take(&mut l)));
                    used = 0;
                }
                l.push(Span::styled(if *on { "✓ " } else { "✗ " }, t.fg(if *on { t.ok } else { t.err })));
                l.push(Span::styled(format!("{n}   "), if *on { t.t() } else { t.d() }));
                used += n.len() + 5;
            }
            o.push(Line::from(l));
        }
        o.push(Line::default());
        o.push(head("Sections"));
        let bar = w.saturating_sub(41).clamp(6, 40);
        for s in &i.sections {
            let d = s.file_bytes(&i.data).unwrap_or(&[]);
            let mut l =
                vec![Span::styled(format!("{:<15}", fit(&clean(s.name.rsplit(',').next().unwrap_or(&s.name)), 14)), t.t())];
            for k in 0..bar {
                let part = &d[k * d.len() / bar..(k + 1) * d.len() / bar];
                let part = &part[..part.len().min(4096)];
                let e = if part.is_empty() {
                    0.0
                } else {
                    crate::re::image::entropy(part) / (part.len() as f32).log2().clamp(1.0, 8.0)
                };
                let glyph = ["▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"][((e * 8.0) as usize).min(7)];
                l.push(Span::styled(glyph, t.fg(mix(t.line, t.ramp_at(1.0 - e), 0.3 + e * 0.7))));
            }
            l.push(Span::styled(format!(" {:.2}", s.entropy), if s.entropy > 7.2 { t.fg(t.warn) } else { t.f() }));
            l.push(Span::styled(format!(" {:>10}", bytes(s.vsize)), t.d()));
            l.push(Span::styled(format!(" {}", s.perms()), if s.w && s.x { t.fg(t.err) } else { t.f() }));
            o.push(Line::from(l));
        }
        if !b.signals.is_empty() {
            o.push(Line::default());
            o.push(head("Signals"));
            for s in &b.signals {
                let at = s.at.first().map(|a| format!("  {a:#x}")).unwrap_or_default();
                o.push(Line::from(vec![
                    Span::styled(format!("{:<11}", s.class), t.f()),
                    Span::styled(fit(&clean(&s.name), w.saturating_sub(11 + at.len())), t.t()),
                    Span::styled(at, t.fg(t.addr)),
                ]));
            }
        }
        if !b.caps.is_empty() {
            o.push(Line::default());
            o.push(head("Imports suggest"));
            for (k, v) in &b.caps {
                o.push(Line::from(vec![
                    Span::styled(format!("{k:<20}"), t.t()),
                    Span::styled(fit(&clean(&v.join(", ")), w.saturating_sub(20)), t.f()),
                ]));
            }
        }
        self.map_top = self.map_top.min(o.len().saturating_sub(h));
        o.drain(..self.map_top);
        o
    }

    fn find_lines(&mut self, b: &Arc<Binary>, w: usize, h: usize, t: &Theme, focus: bool) -> Vec<Line<'static>> {
        let n = b.notes.read().unwrap();
        if n.findings.is_empty() && n.names.is_empty() {
            return vec![
                Line::default(),
                Line::styled("Findings and names the agent saves appear here,", t.f()),
                Line::styled("and stay with this file between sessions.", t.f()),
            ];
        }
        let mut rows = vec![];
        for f in &n.findings {
            let col = match f.severity.as_str() {
                "critical" | "high" => t.err,
                "medium" => t.warn,
                "low" => t.addr,
                _ => t.dim,
            };
            let at = f.addr.map(|a| format!(" {a:#x}")).unwrap_or_default();
            let sure = if f.confidence == "confirmed" { "● " } else { "○ " };
            rows.push(Line::from(vec![
                Span::styled(sure, t.fg(col)),
                Span::styled(fit(&clean(&f.title), w.saturating_sub(at.len() + 2)), t.t()),
                Span::styled(at, t.fg(t.addr)),
            ]));
        }
        for (a, name) in &n.names {
            rows.push(Line::from(vec![
                Span::styled("¶ ", t.f()),
                Span::styled(fit(&clean(name), w.saturating_sub(22)), t.fg(t.symbol)),
                Span::styled(format!(" {a:#x}"), t.fg(t.addr)),
            ]));
        }
        // The selected finding's detail goes underneath.
        let detail = n.findings.get(self.finds.at).map(|f| f.detail.clone()).unwrap_or_default();
        let below = if detail.is_empty() { vec![] } else { super::markdown::render(&detail, w, t) };
        let room = h.saturating_sub(if below.is_empty() { 0 } else { below.len().min(h / 2) + 1 });
        self.finds.show(room, rows.len());
        let cur = self.finds;
        let mut out: Vec<Line> =
            rows.into_iter().enumerate().skip(cur.top).take(room).map(|(i, l)| mark(l, i == cur.at, focus, t)).collect();
        if !below.is_empty() {
            out.push(Line::styled("─".repeat(w), t.fg(t.line)));
            out.extend(below);
        }
        out
    }
}

pub fn mark(l: Line<'static>, on: bool, focus: bool, t: &Theme) -> Line<'static> {
    if on { l.style(Style::new().bg(c(if focus { t.line } else { t.raised }))) } else { l }
}

fn heat(v: f32, t: &Theme) -> Style {
    t.fg(mix(t.faint, t.ramp[0], v.clamp(0.0, 1.0).sqrt()))
}

fn addr_width(b: &Binary) -> usize {
    let hi = b.img.sections.iter().filter_map(|s| s.va.checked_add(s.vsize)).max().unwrap_or(0);
    format!("{hi:#x}").len()
}

/// Branches inside the function, packed into as few columns as possible with
/// the shortest ones closest to the code.
fn edges(insns: &[Insn]) -> (Vec<Edge>, usize) {
    let mut v: Vec<(usize, usize)> = insns
        .iter()
        .enumerate()
        .filter(|(_, i)| {
            let m = i.text.split(' ').next().unwrap_or("");
            m.starts_with('j') || m.starts_with("b.") || matches!(m, "b" | "cbz" | "cbnz" | "tbz" | "tbnz")
        })
        .filter_map(|(n, i)| insns.binary_search_by_key(&i.target?, |x| x.addr).ok().map(|to| (n, to)))
        .collect();
    v.sort_by_key(|e| e.0.abs_diff(e.1));
    v.truncate(4000);
    let mut lanes: Vec<Vec<(usize, usize, usize)>> = vec![];
    let mut out = vec![];
    for (from, to) in v {
        let (lo, hi) = (from.min(to), from.max(to));
        // Branches to one place join up instead of each taking a lane.
        let free = |l: &Vec<(usize, usize, usize)>| l.iter().all(|(a, b, t)| *t == to || hi < *a || lo > *b);
        let lane = lanes.iter().position(free).unwrap_or_else(|| {
            if lanes.len() < MAX_LANES {
                lanes.push(vec![]);
            }
            lanes.len() // full: dropped below
        });
        let lane = if lane == lanes.len() { lanes.len() - 1 } else { lane };
        if free(&lanes[lane]) {
            lanes[lane].push((lo, hi, to));
            out.push(Edge { from, to, lane });
        }
    }
    (out, lanes.len())
}

/// The arrows to the left of row `i`.
fn gutter(edges: &[Edge], lanes: usize, i: usize, sel: usize, t: &Theme) -> Vec<Span<'static>> {
    let mut cells: Vec<(char, super::theme::Rgb)> = vec![(' ', t.line); lanes + 1];
    // Column 0 is the outermost lane; the last column touches the code.
    let col = |lane: usize| lanes - 1 - lane;
    for e in edges {
        let (lo, hi) = (e.from.min(e.to), e.from.max(e.to));
        if i < lo || i > hi {
            continue;
        }
        let back = e.to <= e.from;
        let lit = e.from == sel || e.to == sel;
        let color = match (lit, back) {
            (true, _) => t.accent,
            (_, true) => mix(t.line, t.ramp[0], 0.7),
            _ => mix(t.line, t.addr, 0.35),
        };
        let x = col(e.lane);
        if i == e.from || i == e.to {
            for cell in &mut cells[x + 1..] {
                *cell = ('─', color);
            }
            cells[x] = (
                if lo == hi {
                    '─'
                } else if i == lo {
                    '╭'
                } else {
                    '╰'
                },
                color,
            );
            if i == e.to {
                cells[lanes] = ('▸', color);
            }
        } else if cells[x].0 == ' ' {
            cells[x] = ('│', color);
        }
    }
    let mut v: Vec<Span> = cells.into_iter().map(|(ch, k)| Span::styled(ch.to_string(), t.fg(k))).collect();
    v.push(Span::raw(" "));
    v
}

//! Things drawn on top: pickers, prompts and the approval card.

use super::editor::Editor;
use super::text::{chop, clean, fit, fuzzy, width, wrap};
use super::theme::{Theme, c, mix};
use crate::agent::Decision;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use tokio::sync::oneshot;

/// What choosing something does.
#[derive(Clone, Debug, PartialEq)]
pub enum Act {
    /// Run a slash command as if typed.
    Command(String),
    /// Put text in the message box.
    Fill(String),
    Provider(String),
    Model(String),
    Theme(&'static str),
    Session(String),
    Goto(u64),
    /// A place in another binary of the workspace.
    GotoIn(std::path::PathBuf, u64),
}

pub struct Item {
    pub label: String,
    pub detail: String,
    pub act: Act,
}

pub struct Picker {
    pub title: String,
    pub items: Vec<Item>,
    pub query: String,
    /// Offer the query itself, for ids that are not in the list.
    pub free: Option<fn(String) -> Act>,
    /// Shown while the list is loading, or when it failed.
    pub note: String,
    at: usize,
    top: usize,
    hits: Vec<usize>,
    area: Rect,
}

impl Picker {
    pub fn new(title: impl Into<String>, items: Vec<Item>) -> Picker {
        let mut p = Picker {
            title: title.into(),
            items,
            query: String::new(),
            free: None,
            note: String::new(),
            at: 0,
            top: 0,
            hits: vec![],
            area: Rect::default(),
        };
        p.search();
        p
    }

    pub fn search(&mut self) {
        let mut v: Vec<(i32, usize)> = self
            .items
            .iter()
            .enumerate()
            .filter_map(|(i, x)| {
                if self.query.is_empty() {
                    return Some((0, i));
                }
                let by_label = fuzzy(&self.query, &x.label).map(|s| s + 20);
                by_label.or_else(|| fuzzy(&self.query, &x.detail)).map(|s| (s, i))
            })
            .collect();
        v.sort_by_key(|h| std::cmp::Reverse(h.0));
        self.hits = v.into_iter().map(|h| h.1).collect();
        (self.at, self.top) = (0, 0);
    }

    fn rows(&self) -> usize {
        self.hits.len() + usize::from(self.offers_query())
    }

    fn offers_query(&self) -> bool {
        self.free.is_some() && !self.query.trim().is_empty() && !self.items.iter().any(|i| i.label == self.query.trim())
    }

    pub fn current(&self) -> Option<Act> {
        match self.hits.get(self.at) {
            Some(i) => Some(self.items[*i].act.clone()),
            None if self.offers_query() => self.free.map(|f| f(self.query.trim().into())),
            None => None,
        }
    }

    /// Some(None) closes, Some(Some(act)) chooses.
    pub fn key(&mut self, k: KeyEvent) -> Option<Option<Act>> {
        let n = self.rows();
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        match k.code {
            KeyCode::Esc => return Some(None),
            KeyCode::Char('c') if ctrl => return Some(None),
            KeyCode::Enter => return self.current().map(Some),
            KeyCode::Up => self.at = if self.at == 0 { n.saturating_sub(1) } else { self.at - 1 },
            KeyCode::Down | KeyCode::Tab => self.at = if self.at + 1 >= n { 0 } else { self.at + 1 },
            KeyCode::PageUp => self.at = self.at.saturating_sub(10),
            KeyCode::PageDown => self.at = (self.at + 10).min(n.saturating_sub(1)),
            KeyCode::Backspace => {
                self.query.pop();
                self.search();
            }
            KeyCode::Char('u') if ctrl => {
                self.query.clear();
                self.search();
            }
            KeyCode::Char(ch) if !ctrl => {
                self.query.push(ch);
                self.search();
            }
            _ => {}
        }
        None
    }

    pub fn paste(&mut self, s: &str) {
        self.query.push_str(s.trim());
        self.search();
    }

    pub fn wheel(&mut self, by: isize) {
        self.at = self.at.saturating_add_signed(by).min(self.rows().saturating_sub(1));
    }

    pub fn click(&mut self, x: u16, y: u16) -> Option<Option<Act>> {
        if !self.area.contains((x, y).into()) {
            return Some(None);
        }
        let row = (y as usize).checked_sub(self.area.y as usize + 4)? + self.top;
        if row >= self.rows() {
            return None;
        }
        self.at = row;
        self.current().map(Some)
    }

    pub fn draw(&mut self, buf: &mut Buffer, screen: Rect, t: &Theme) {
        let w = (screen.width * 7 / 10).clamp(40.min(screen.width), 92);
        let want = self.items.len().max(3) as u16 + 6;
        let h = want.min(screen.height.saturating_sub(4)).max(8.min(screen.height));
        let a = Rect { x: screen.x + (screen.width - w) / 2, y: screen.y + (screen.height - h) / 3, width: w, height: h };
        self.area = a;
        panel(buf, screen, a, &self.title, t);
        let inner = w.saturating_sub(4) as usize;
        buf.set_line(
            a.x + 2,
            a.y + 2,
            &Line::from(vec![
                Span::styled("❯ ", t.a()),
                Span::styled(self.query.clone(), t.t()),
                Span::styled("▍", t.a()),
                Span::styled(if self.query.is_empty() { " type to filter" } else { "" }, t.f()),
            ]),
            inner as u16,
        );
        let rows = h.saturating_sub(5) as usize;
        if self.at < self.top {
            self.top = self.at;
        } else if rows > 0 && self.at >= self.top + rows {
            self.top = self.at + 1 - rows;
        }
        let label_w = self.items.iter().map(|i| width(&i.label)).max().unwrap_or(0).min(inner * 6 / 10).min(38);
        for (row, i) in (self.top..self.rows()).take(rows).enumerate() {
            let y = a.y + 4 + row as u16;
            let on = i == self.at;
            let (label, detail) = match self.hits.get(i) {
                Some(x) => (self.items[*x].label.clone(), self.items[*x].detail.clone()),
                None => (format!("use “{}”", self.query.trim()), String::new()),
            };
            if on {
                buf.set_style(Rect { x: a.x + 1, y, width: w - 2, height: 1 }, Style::new().bg(c(t.line)));
                buf.set_string(a.x + 1, y, "▌", t.a());
            }
            let label = fit(&clean(&label), inner);
            let x = a.x + 3;
            buf.set_stringn(x, y, &label, inner, if on { t.bold() } else { t.t() });
            let at = label_w.max(width(&label)) + 2;
            if at + 4 < inner {
                buf.set_stringn(x + at as u16, y, fit(&clean(&detail), inner - at - 1), inner - at, t.f());
            }
        }
        if self.rows() == 0 {
            let note = if self.note.is_empty() { "nothing matches" } else { &self.note };
            for (i, l) in wrap(&[(clean(note), t.d())], inner, &[], &[]).iter().take(rows).enumerate() {
                buf.set_line(a.x + 3, a.y + 4 + i as u16, l, inner as u16);
            }
        }
    }
}

/// A raised box with a gradient top edge; dims what is behind it.
fn panel(buf: &mut Buffer, screen: Rect, a: Rect, title: &str, t: &Theme) {
    for y in screen.y..screen.bottom() {
        for x in screen.x..screen.right() {
            if let Some(cell) = buf.cell_mut((x, y)) {
                let fade = |k| match k {
                    ratatui::style::Color::Rgb(r, g, b) => c(mix((r, g, b), t.bg, 0.55)),
                    k => k,
                };
                (cell.fg, cell.bg) = (fade(cell.fg), fade(cell.bg));
            }
        }
    }
    for y in a.y..a.bottom() {
        for x in a.x..a.right() {
            if let Some(cell) = buf.cell_mut((x, y)) {
                cell.reset();
                cell.set_bg(c(t.raised)).set_fg(c(t.text));
            }
        }
    }
    for x in 0..a.width {
        buf.set_string(a.x + x, a.y, "▔", t.fg(t.ramp_at(x as f32 / a.width as f32)));
    }
    buf.set_stringn(a.x + 2, a.y + 1, title, a.width as usize - 4, t.bold());
}

#[derive(Clone, Debug, PartialEq)]
pub enum Ask {
    Key(String),
    Rename(u64),
}

/// One line of input, such as an API key or a new name.
pub struct Prompt {
    pub title: String,
    pub note: String,
    pub ask: Ask,
    pub input: Editor,
}

impl Prompt {
    pub fn draw(&self, buf: &mut Buffer, screen: Rect, t: &Theme) {
        let w = 72.min(screen.width);
        let note = wrap(&[(self.note.clone(), t.d())], w as usize - 4, &[], &[]);
        let h = (6 + note.len() as u16).min(screen.height);
        let a = Rect { x: screen.x + (screen.width - w) / 2, y: screen.y + (screen.height - h) / 3, width: w, height: h };
        panel(buf, screen, a, &self.title, t);
        let shown =
            if matches!(self.ask, Ask::Key(_)) { "•".repeat(self.input.text.chars().count()) } else { self.input.text.clone() };
        let room = w as usize - 8;
        let tail: String = shown.chars().skip(shown.chars().count().saturating_sub(room)).collect();
        let l = Line::from(vec![Span::styled("❯ ", t.a()), Span::styled(tail, t.t()), Span::styled("▍", t.a())]);
        buf.set_line(a.x + 2, a.y + 3, &l, w - 4);
        for (i, l) in note.iter().enumerate() {
            buf.set_line(a.x + 2, a.y + 5 + i as u16, l, w - 4);
        }
    }
}

/// A pending request to run something.
pub struct Approval {
    /// The worker of a swarm that asks.
    pub who: Option<String>,
    pub name: String,
    pub what: String,
    pub scope: String,
    pub reply: Option<oneshot::Sender<Decision>>,
    scroll: usize,
    /// Whether the whole text has been on screen.
    seen: bool,
}

impl Approval {
    pub fn new(who: Option<String>, name: String, what: String, scope: String, reply: oneshot::Sender<Decision>) -> Approval {
        // Project edits can be undone, so they need no reading to the end.
        let seen = scope == crate::tools::EDITS;
        Approval { who, name, what, scope, reply: Some(reply), scroll: 0, seen }
    }

    fn body(&self, w: usize, t: &Theme) -> Vec<Vec<Span<'static>>> {
        clean(&self.what)
            .lines()
            .flat_map(|l| {
                chop(super::highlight::code(if crate::tools::code::is_edit(&self.name) { "diff" } else { "sh" }, l, t), w)
            })
            .collect()
    }

    pub fn height(&self, w: u16, max: u16, t: &Theme) -> u16 {
        (self.body(w.saturating_sub(6) as usize, t).len() as u16 + 5).min(max.max(7))
    }

    pub fn key(&mut self, k: KeyEvent) -> Option<Decision> {
        match k.code {
            KeyCode::Char('y' | 'Y') if self.seen => return Some(Decision::Once),
            KeyCode::Char('a' | 'A') if self.seen => return Some(Decision::Always),
            KeyCode::Char('n' | 'N') | KeyCode::Esc => return Some(Decision::No),
            KeyCode::Down | KeyCode::PageDown | KeyCode::Char(' ' | 'j') => {
                self.scroll += if k.code == KeyCode::Down { 1 } else { 6 }
            }
            KeyCode::Up | KeyCode::PageUp | KeyCode::Char('k') => {
                self.scroll = self.scroll.saturating_sub(if k.code == KeyCode::Up { 1 } else { 6 })
            }
            _ => {}
        }
        None
    }

    pub fn draw(&mut self, buf: &mut Buffer, a: Rect, t: &Theme, secs: f32) {
        buf.set_style(a, Style::new().bg(c(t.raised)));
        let glow = mix(t.warn, t.raised, 0.25 + 0.25 * (secs * 3.0).sin());
        for y in a.y..a.bottom() {
            buf.set_string(a.x, y, "▌", t.fg(glow));
        }
        let (engine, name) = super::transcript::title(&self.name, &serde_json::Value::Null);
        let verb: String = match self.name.as_str() {
            "run_command" => "Run this command?".into(),
            crate::debug::TOOL if self.scope.starts_with("debug process") => "Attach the debugger?".into(),
            crate::debug::TOOL => "Run this program under the debugger?".into(),
            _ if self.scope == crate::computer::SEE => "Let Riven see your screen?".into(),
            _ if self.scope == crate::computer::CONTROL => "Let Riven control your mouse and keyboard?".into(),
            "write_file" => "Write this file?".into(),
            "edit_file" => "Make this change?".into(),
            "patch_bytes" => "Write a patched copy?".into(),
            _ if self.scope.starts_with("read in ") => "Read outside the workspace?".into(),
            _ => format!("Let {} run {name}?", engine.as_deref().unwrap_or("the engine")),
        };
        let verb = match &self.who {
            Some(w) => format!("{verb}  (worker {})", clean(w)),
            None => verb,
        };
        buf.set_stringn(a.x + 3, a.y + 1, verb, a.width as usize - 4, t.fg(t.warn).add_modifier(ratatui::style::Modifier::BOLD));
        let w = a.width.saturating_sub(6) as usize;
        let body = self.body(w, t);
        let rows = a.height.saturating_sub(5) as usize;
        self.scroll = self.scroll.min(body.len().saturating_sub(rows));
        self.seen |= self.scroll + rows >= body.len();
        for (i, l) in body.iter().skip(self.scroll).take(rows).enumerate() {
            buf.set_line(a.x + 3, a.y + 2 + i as u16, &Line::from(l.clone()), w as u16);
        }
        let y = a.bottom() - 2;
        if !self.seen {
            let more = body.len() - rows - self.scroll;
            buf.set_stringn(a.x + 3, y, format!("↓ {more} more lines to read first    n deny"), w, t.fg(t.warn));
            return;
        }
        let always = match self.name.as_str() {
            _ if self.scope == crate::tools::EDITS => "allow all edits in this project",
            "run_command" => "always this exact command",
            crate::computer::TOOL => "for this whole conversation",
            _ if self.scope.starts_with("read in ") => "always in this folder",
            _ => "always for this",
        };
        let mut l = vec![];
        for (k, v) in [("y", "allow once"), ("a", always), ("n", "deny")] {
            l.push(Span::styled(format!(" {k} "), t.fg(t.bg).bg(c(t.warn))));
            l.push(Span::styled(format!(" {v}   "), t.d()));
        }
        buf.set_line(a.x + 3, y, &Line::from(l), w as u16);
    }
}

/// A warning that has to be accepted before something dangerous is turned on.
pub struct Confirm {
    pub title: String,
    pub text: String,
}

impl Confirm {
    pub fn draw(&self, buf: &mut Buffer, screen: Rect, t: &Theme) {
        let w = 76.min(screen.width);
        let body = wrap(&[(self.text.clone(), t.t())], w as usize - 6, &[], &[]);
        let h = (6 + body.len() as u16).min(screen.height);
        let a = Rect { x: screen.x + (screen.width - w) / 2, y: screen.y + (screen.height - h) / 3, width: w, height: h };
        panel(buf, screen, a, "", t);
        for y in a.y..a.bottom() {
            buf.set_string(a.x, y, "▌", t.fg(t.err));
        }
        for x in a.x..a.right() {
            buf.set_string(x, a.y, "▔", t.fg(t.err));
        }
        let head = t.fg(t.err).add_modifier(ratatui::style::Modifier::BOLD);
        buf.set_stringn(a.x + 3, a.y + 1, self.title.as_str(), w as usize - 4, head);
        for (i, l) in body.iter().enumerate().take(h as usize - 5) {
            buf.set_line(a.x + 3, a.y + 3 + i as u16, l, w - 5);
        }
        let key = |k: &str, col| Span::styled(format!(" {k} "), t.fg(t.bg).bg(c(col)));
        let l = Line::from(vec![
            key("y", t.err),
            Span::styled(" turn it on   ", t.d()),
            key("esc", t.ok),
            Span::styled(" keep asking me", t.d()),
        ]);
        buf.set_line(a.x + 3, a.bottom() - 2, &l, w - 5);
    }
}

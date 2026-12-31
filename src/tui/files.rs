//! The Files view: the binaries in the workspace, the project's code, and a
//! reader for it.

use super::highlight;
use super::inspector::{Cursor, mark};
use super::text::{bytes, chop, clean, fit, fuzzy, width};
use super::theme::{Theme, mix};
use super::transcript::spinner;
use crate::tools::native::progress;
use crate::workspace::{State, Workspace};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::text::{Line, Span};
use std::path::{Path, PathBuf};

enum Row {
    Head(String),
    Binary(crate::workspace::Entry),
    Folder(String),
    File(PathBuf, u64),
}

pub struct Viewer {
    pub path: PathBuf,
    lang: &'static str,
    lines: Vec<String>,
    cur: Cursor,
}

#[derive(Default)]
pub struct Files {
    /// Project files, listed in the background.
    pub code: Vec<(PathBuf, u64)>,
    pub viewer: Option<Viewer>,
    pub filtering: bool,
    query: String,
    rows: Vec<Row>,
    cur: Cursor,
}

#[derive(Debug, PartialEq)]
pub enum Ask {
    Nothing,
    /// The key belongs to the panel, not to this view.
    Pass,
    Leave,
    Target(PathBuf),
    Remove(PathBuf),
    Mention(String),
    Copy(String),
}

const MAX_VIEW: u64 = 4 << 20;

impl Files {
    /// Open a project file for reading, with the cursor on `line`.
    pub fn view(&mut self, path: &Path, line: usize) -> Result<(), String> {
        let len = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
        if len > MAX_VIEW {
            return Err(format!("{} is too large to show", bytes(len)));
        }
        let d = std::fs::read(path).map_err(|e| e.to_string())?;
        if d.iter().take(8000).any(|b| *b == 0) {
            return Err("not a text file; use /open to analyse it".into());
        }
        let lines: Vec<String> = clean(&String::from_utf8_lossy(&d)).lines().map(String::from).collect();
        let at = line.min(lines.len().saturating_sub(1));
        let cur = Cursor { at, top: at.saturating_sub(6) };
        self.viewer = Some(Viewer { path: path.into(), lang: highlight::lang_of(path), lines, cur });
        Ok(())
    }

    fn build(&mut self, ws: &Workspace) {
        let q = self.query.clone();
        let keep = |s: &str| q.is_empty() || fuzzy(&q, s).is_some();
        let entries = ws.entries();
        let mut v = vec![];
        if !entries.is_empty() {
            v.push(Row::Head(format!("Binaries  {}", entries.len())));
            v.extend(entries.into_iter().filter(|e| keep(&e.label)).map(Row::Binary));
        }
        if !self.code.is_empty() {
            v.push(Row::Head(format!("Code  {}", self.code.len())));
            let mut dir = PathBuf::new();
            for (p, n) in self.code.iter().filter(|f| keep(&f.0.to_string_lossy())) {
                let d = p.parent().unwrap_or(Path::new(""));
                if d != dir {
                    dir = d.into();
                    v.push(Row::Folder(d.display().to_string().replace('\\', "/")));
                }
                v.push(Row::File(p.clone(), *n));
            }
        }
        self.rows = v;
        self.cur.at = self.cur.at.min(self.rows.len().saturating_sub(1));
        if matches!(self.rows.get(self.cur.at), Some(Row::Head(_) | Row::Folder(_))) {
            self.step(1);
        }
    }

    /// Move, passing over headings.
    fn step(&mut self, by: isize) {
        let n = self.rows.len() as isize;
        let mut i = (self.cur.at as isize + by).clamp(0, (n - 1).max(0));
        let dir = if by < 0 { -1 } else { 1 };
        for d in [dir, -dir] {
            let mut k = i;
            while k >= 0 && k < n {
                if matches!(self.rows[k as usize], Row::Binary(_) | Row::File(..)) {
                    self.cur.at = k as usize;
                    return;
                }
                k += d;
            }
        }
        i = i.max(0);
        self.cur.at = i as usize;
    }

    pub fn move_by(&mut self, by: isize) {
        match &mut self.viewer {
            Some(v) => v.cur.step(by, v.lines.len()),
            None => self.step(by.clamp(-100_000, 100_000)),
        }
    }

    fn enter(&mut self, ws: &Workspace) -> Ask {
        match self.rows.get(self.cur.at) {
            Some(Row::Binary(e)) => Ask::Target(e.path.clone()),
            Some(Row::File(p, _)) => {
                let p = ws.project().join(p);
                if let Err(e) = self.view(&p, 0) {
                    self.viewer = Some(Viewer { path: p, lang: "text", lines: vec![e], cur: Cursor::default() });
                }
                Ask::Nothing
            }
            _ => Ask::Nothing,
        }
    }

    pub fn key(&mut self, ws: &Workspace, k: KeyEvent, page: isize) -> Ask {
        if self.filtering {
            match k.code {
                KeyCode::Esc => {
                    self.query.clear();
                    self.filtering = false;
                }
                KeyCode::Enter | KeyCode::Down | KeyCode::Up | KeyCode::Tab => self.filtering = false,
                KeyCode::Backspace => drop(self.query.pop()),
                KeyCode::Char(c) if !k.modifiers.contains(KeyModifiers::CONTROL) => self.query.push(c),
                _ => {}
            }
            self.cur = Cursor::default();
            return Ask::Nothing;
        }
        let path = match (&self.viewer, self.rows.get(self.cur.at)) {
            (Some(v), _) => Some(v.path.clone()),
            (_, Some(Row::Binary(e))) => Some(e.path.clone()),
            (_, Some(Row::File(p, _))) => Some(ws.project().join(p)),
            _ => None,
        };
        let short = |p: &Path| p.strip_prefix(ws.project()).unwrap_or(p).display().to_string();
        match k.code {
            KeyCode::Esc | KeyCode::Backspace | KeyCode::Char('b') if self.viewer.is_some() => self.viewer = None,
            KeyCode::Esc => return Ask::Leave,
            KeyCode::Up | KeyCode::Char('k') => self.move_by(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_by(1),
            KeyCode::PageUp => self.move_by(-page),
            KeyCode::PageDown | KeyCode::Char(' ') => self.move_by(page),
            KeyCode::Home | KeyCode::Char('g') => self.move_by(-1_000_000),
            KeyCode::End | KeyCode::Char('G') => self.move_by(1_000_000),
            KeyCode::Char('/') if self.viewer.is_none() => self.filtering = true,
            KeyCode::Enter if self.viewer.is_none() => return self.enter(ws),
            KeyCode::Char('a') => return path.map_or(Ask::Nothing, |p| Ask::Mention(short(&p))),
            KeyCode::Char('y') => return path.map_or(Ask::Nothing, |p| Ask::Copy(p.display().to_string())),
            KeyCode::Delete => {
                if let (None, Some(Row::Binary(e))) = (&self.viewer, self.rows.get(self.cur.at)) {
                    return Ask::Remove(e.path.clone());
                }
            }
            _ => return Ask::Pass,
        }
        Ask::Nothing
    }

    /// A click on a body row. The first line is the heading.
    pub fn click(&mut self, ws: &Workspace, row: usize) -> Ask {
        let Some(row) = row.checked_sub(1) else {
            self.viewer = None;
            return Ask::Nothing;
        };
        if let Some(v) = &mut self.viewer {
            v.cur.at = (v.cur.top + row).min(v.lines.len().saturating_sub(1));
            return Ask::Nothing;
        }
        let at = self.cur.top + row;
        if at == self.cur.at {
            return self.enter(ws);
        }
        if matches!(self.rows.get(at), Some(Row::Binary(_) | Row::File(..))) {
            self.cur.at = at;
        }
        Ask::Nothing
    }

    #[allow(clippy::too_many_arguments)]
    pub fn draw(
        &mut self,
        ws: &Workspace,
        viewing: Option<&Path>,
        w: usize,
        h: usize,
        t: &Theme,
        focus: bool,
        secs: f32,
    ) -> Vec<Line<'static>> {
        if let Some(v) = &mut self.viewer {
            let name = v.path.strip_prefix(ws.project()).unwrap_or(&v.path).display().to_string().replace('\\', "/");
            v.cur.show(h.saturating_sub(1), v.lines.len());
            let cur = v.cur;
            let mut out = vec![Line::from(vec![
                Span::styled("‹ ", t.a()),
                Span::styled(fit(&clean(&name), w.saturating_sub(24)), t.bold()),
                Span::styled(format!("  {} lines", v.lines.len()), t.f()),
            ])];
            let nw = v.lines.len().to_string().len();
            for (i, l) in v.lines.iter().enumerate().skip(cur.top).take(h.saturating_sub(1)) {
                let mut s = vec![Span::styled(format!("{:>nw$} ", i + 1), t.f())];
                s.extend(highlight::code(v.lang, l, t));
                out.push(mark(Line::from(chop(s, w).swap_remove(0)), i == cur.at, focus, t));
            }
            return out;
        }
        self.build(ws);
        let mut head = vec![];
        if self.filtering || !self.query.is_empty() {
            head.push(Span::styled(format!("/{}", self.query), t.a()));
            head.push(Span::styled(if self.filtering { "▍" } else { "" }, t.a()));
        } else {
            let dir = ws.project().display().to_string();
            let room = w.saturating_sub(9);
            let cut: String = dir.chars().rev().take(room.saturating_sub(1)).collect::<Vec<_>>().into_iter().rev().collect();
            head.push(Span::styled("project ", t.f()));
            head.push(Span::styled(if width(&dir) > room { format!("…{cut}") } else { dir }, t.d()));
        }
        let mut out = vec![Line::from(head)];
        if self.rows.is_empty() {
            out.push(Line::default());
            out.push(Line::styled("Nothing open. Use /open with a file or a folder,", t.f()));
            out.push(Line::styled("or drop one on the terminal.", t.f()));
            return out;
        }
        self.cur.show(h.saturating_sub(1), self.rows.len());
        for (i, r) in self.rows.iter().enumerate().skip(self.cur.top).take(h.saturating_sub(1)) {
            let l = match r {
                Row::Head(s) => Line::styled(s.clone(), t.a().add_modifier(ratatui::style::Modifier::BOLD)),
                Row::Folder(s) => Line::styled(format!("  {}/", fit(&clean(s), w.saturating_sub(4))), t.f()),
                Row::File(p, n) => {
                    let name = p.file_name().unwrap_or_default().to_string_lossy();
                    let name = fit(&clean(&name), w.saturating_sub(16));
                    let pad = w.saturating_sub(width(&name) + 14);
                    Line::from(vec![
                        Span::styled(format!("    {name}"), t.t()),
                        Span::raw(" ".repeat(pad)),
                        Span::styled(format!("{:>10}", bytes(*n)), t.f()),
                    ])
                }
                Row::Binary(e) => {
                    let on = viewing == Some(e.path.as_path());
                    let (dot, col, info) = match &e.state {
                        State::Ready(b) => {
                            let done = if b.notes.read().unwrap().ports.is_empty() { None } else { Some(progress(b)) };
                            let n = format!("{:>6} fn", b.an.functions.len());
                            let done = done.map(|(_, _, d, all)| format!("  ✓{:>3}%", d * 100 / all.max(1)));
                            (if on { "▸" } else { "●" }, if on { t.accent } else { t.ok }, n + &done.unwrap_or_default())
                        }
                        State::Pending => (spinner(secs), mix(t.faint, t.accent, 0.6), "analysing".into()),
                        State::OnDemand => ("○", t.faint, "on demand".into()),
                        State::Failed(_) => ("✗", t.err, "failed".into()),
                    };
                    let kind = if w > 52 {
                        format!(
                            "{:<20}",
                            fit(&e.kind.replace(" executable", " exe").replace(" console", "").replace(" GUI", ""), 19)
                        )
                    } else {
                        String::new()
                    };
                    let info = format!("{info:<16}");
                    let right = width(&kind) + width(&info) + 1;
                    let label = clean(&e.label).replace('\\', "/");
                    let room = w.saturating_sub(right + 5);
                    let (dir, name) = label.rsplit_once('/').unwrap_or(("", label.as_str()));
                    let name = fit(name, room);
                    let dir =
                        if dir.is_empty() { String::new() } else { fit(&format!("  {dir}"), room.saturating_sub(width(&name))) };
                    let pad = room.saturating_sub(width(&name) + width(&dir));
                    Line::from(vec![
                        Span::styled(format!("  {dot} "), t.fg(col)),
                        Span::styled(name, if on { t.bold() } else { t.t() }),
                        Span::styled(dir, t.f()),
                        Span::raw(" ".repeat(pad)),
                        Span::styled(kind, t.f()),
                        Span::styled(info, t.d()),
                    ])
                }
            };
            out.push(mark(l, i == self.cur.at, focus, t));
        }
        out
    }
}

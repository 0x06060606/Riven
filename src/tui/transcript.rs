//! The conversation: a list of blocks, each rendered once and cached.

use super::highlight;
use super::markdown;
use super::text::{chop, clean, count, duration, fit, wrap};
use super::theme::{Theme, c, mix};
use crate::swarm::{self, Status, Worker};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use serde_json::Value;
use std::time::{Duration, Instant};

pub struct Tool {
    pub id: String,
    pub name: String,
    pub args: Value,
    pub out: Option<(String, bool)>,
    pub took: Duration,
    pub started: Instant,
    /// The binary the addresses in the output belong to.
    pub file: Option<std::path::PathBuf>,
    /// For file edits: summary line, then a unified diff.
    pub diff: Option<String>,
    /// For a swarm: where each worker stands.
    pub workers: Vec<Worker>,
}

pub enum Block {
    User(String),
    Text {
        text: String,
        live: bool,
    },
    Thought {
        text: String,
        live: bool,
        started: Instant,
        took: Duration,
    },
    Tool(Box<Tool>),
    Notice(String),
    /// A goal was reached.
    Met(String),
    Error(String),
}

pub struct Item {
    pub block: Block,
    pub open: bool,
    /// Part of a reply that is still arriving and could be taken back.
    draft: bool,
    cache: Option<(usize, &'static str, Vec<Line<'static>>)>,
}

#[derive(Default)]
pub struct Transcript {
    pub items: Vec<Item>,
    /// Lines between the bottom of the view and the end.
    pub up: usize,
    total: usize,
    pub height: usize,
    /// What each visible row shows: (item, line).
    pub rows: Vec<Option<(usize, usize)>>,
}

/// How many output lines an expanded tool shows.
const MAX_LINES: usize = 400;

impl Transcript {
    pub fn push(&mut self, block: Block) {
        self.items.push(Item { block, open: false, draft: false, cache: None });
    }

    pub fn clear(&mut self) {
        *self = Transcript::default();
    }

    pub fn text(&mut self, s: &str) {
        self.end_thought();
        if let Some(Item { block: Block::Text { text, live: true }, cache, .. }) = self.items.last_mut() {
            text.push_str(s);
            *cache = None;
        } else if !s.trim().is_empty() {
            self.push(Block::Text { text: s.trim_start().into(), live: true });
            self.items.last_mut().unwrap().draft = true;
        }
    }

    pub fn thought(&mut self, s: &str) {
        if let Some(Item { block: Block::Thought { text, live: true, .. }, cache, .. }) = self.items.last_mut() {
            text.push_str(s);
            *cache = None;
        } else if !s.trim().is_empty() {
            self.push(Block::Thought { text: s.trim_start().into(), live: true, started: Instant::now(), took: Duration::ZERO });
            self.items.last_mut().unwrap().draft = true;
        }
    }

    fn end_thought(&mut self) {
        if let Some(Item { block: Block::Thought { live, started, took, .. }, cache, .. }) = self.items.last_mut()
            && *live
        {
            *live = false;
            *took = started.elapsed();
            *cache = None;
        }
    }

    /// The current message is complete.
    pub fn settle(&mut self) {
        self.end_thought();
        if let Some(Item { block: Block::Text { live, .. }, cache, .. }) = self.items.last_mut() {
            *live = false;
            *cache = None;
        }
    }

    /// The reply arrived whole, or this is all there will be of it.
    pub fn keep(&mut self) {
        self.settle();
        self.items.iter_mut().rev().take(50).for_each(|i| i.draft = false);
    }

    /// Take back a reply that broke off.
    pub fn discard(&mut self) {
        self.items.retain(|i| !i.draft);
    }

    /// Attach what a finished call produced besides its text.
    pub fn enrich(&mut self, id: &str, file: Option<std::path::PathBuf>, diff: Option<String>) {
        let it = self.items.iter_mut().rev().find(|i| matches!(&i.block, Block::Tool(t) if t.id == id));
        if let Some(Item { block: Block::Tool(t), cache, .. }) = it {
            (t.file, t.diff) = (file, diff.or(t.diff.take()));
            *cache = None;
        }
    }

    pub fn finish_tool(&mut self, id: &str, out: String, ok: bool, took: Duration) {
        let it = self.items.iter_mut().rev().find(|i| matches!(&i.block, Block::Tool(t) if t.id == id && t.out.is_none()));
        if let Some(Item { block: Block::Tool(t), cache, .. }) = it {
            t.out = Some((out, ok));
            t.took = took;
            *cache = None;
        }
    }

    pub fn swarm(&mut self, id: &str, now: Vec<Worker>) {
        let it = self.items.iter_mut().rev().find(|i| matches!(&i.block, Block::Tool(t) if t.id == id && t.out.is_none()));
        if let Some(Item { block: Block::Tool(t), cache, .. }) = it {
            t.workers = now;
            *cache = None;
        }
    }

    pub fn toggle(&mut self, i: usize) {
        if let Some(it) = self.items.get_mut(i)
            && matches!(it.block, Block::Tool(_) | Block::Thought { .. })
        {
            it.open = !it.open;
            it.cache = None;
        }
    }

    /// Open every tool and thought, or close them all if any is open.
    pub fn toggle_all(&mut self) {
        let open = !self.items.iter().any(|i| i.open);
        for i in self.items.iter_mut().filter(|i| matches!(i.block, Block::Tool(_) | Block::Thought { .. })) {
            i.open = open;
            i.cache = None;
        }
    }

    pub fn scroll(&mut self, by: isize) {
        let max = self.total.saturating_sub(self.height);
        self.up = self.up.saturating_add_signed(by).min(max);
    }

    /// The lines to show in a view of `w` by `h`.
    pub fn view(&mut self, w: usize, h: usize, t: &'static Theme, secs: f32) -> Vec<Line<'static>> {
        for it in &mut self.items {
            let live = matches!(&it.block, Block::Tool(x) if x.out.is_none())
                || matches!(&it.block, Block::Text { live: true, .. } | Block::Thought { live: true, .. });
            if live || it.cache.as_ref().is_none_or(|k| k.0 != w || k.1 != t.name) {
                it.cache = Some((w, t.name, render(&it.block, it.open, w, t, secs)));
            }
        }
        let gap = |i: usize| -> usize {
            let quiet = |b: &Block| matches!(b, Block::Tool(_) | Block::Thought { .. });
            match i {
                0 => 0,
                _ if quiet(&self.items[i - 1].block) && quiet(&self.items[i].block) => {
                    usize::from(self.items[i - 1].open || self.items[i].open)
                }
                _ => 1,
            }
        };
        let len = |i: usize| self.items[i].cache.as_ref().map_or(0, |k| k.2.len());
        let total: usize = (0..self.items.len()).map(|i| gap(i) + len(i)).sum();
        // Stay on the same text while new output arrives below.
        if self.up > 0 && total > self.total {
            self.up += total - self.total;
        }
        self.up = self.up.min(total.saturating_sub(h));
        let end = total - self.up;
        let start = end.saturating_sub(h);
        let mut out = Vec::with_capacity(h);
        self.rows.clear();
        let mut at = 0;
        for i in 0..self.items.len() {
            let (g, n) = (gap(i), len(i));
            if at + g + n > start && at < end {
                for k in 0..g + n {
                    if (start..end).contains(&(at + k)) {
                        if k < g {
                            out.push(Line::default());
                            self.rows.push(None);
                        } else {
                            out.push(self.items[i].cache.as_ref().unwrap().2[k - g].clone());
                            self.rows.push(Some((i, k - g)));
                        }
                    }
                }
            }
            at += g + n;
        }
        (self.total, self.height) = (total, h);
        out
    }

    /// Position of the view as (start, length) fractions, when it can scroll.
    pub fn thumb(&self) -> Option<(f32, f32)> {
        (self.total > self.height && self.height > 0).then(|| {
            let t = self.total as f32;
            ((self.total - self.up - self.height) as f32 / t, self.height as f32 / t)
        })
    }
}

pub fn spinner(secs: f32) -> &'static str {
    ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"][(secs * 12.0) as usize % 10]
}

/// Text with a band of light moving through it.
pub fn shimmer(s: &str, t: &Theme, secs: f32) -> Vec<Span<'static>> {
    let n = s.chars().count() as f32;
    let band = (secs * 18.0) % (n + 16.0) - 8.0;
    s.chars()
        .enumerate()
        .map(|(i, ch)| {
            let k = (1.0 - (i as f32 - band).abs() / 5.0).max(0.0);
            Span::styled(ch.to_string(), t.fg(mix(t.dim, t.ramp_at(i as f32 / n.max(1.0)), 0.25 + 0.75 * k)))
        })
        .collect()
}

fn render(b: &Block, open: bool, w: usize, t: &Theme, secs: f32) -> Vec<Line<'static>> {
    match b {
        Block::User(s) => {
            let bg = Style::new().bg(c(t.raised));
            let runs = [(clean(&crate::picture::tidy(s)), t.bold().patch(bg))];
            let mut v = wrap(&runs, w.saturating_sub(4).max(4), &[], &[]);
            let n = v.len().max(1) as f32;
            for (i, l) in v.iter_mut().enumerate() {
                let pad = w.saturating_sub(l.width() + 2);
                l.spans.insert(0, Span::styled("▌ ", t.fg(t.ramp_at(i as f32 / n)).patch(bg)));
                l.spans.push(Span::styled(" ".repeat(pad), bg));
            }
            v
        }
        Block::Text { text, live } => {
            let mut v = indent(markdown::render(text, w.saturating_sub(2), t), "  ");
            if *live && let Some(l) = v.last_mut() {
                let on = (secs * 2.0) as i32 % 2 == 0;
                l.spans.push(Span::styled("▍", if on { t.a() } else { t.f() }));
            }
            v
        }
        Block::Thought { text, live, started, took } => {
            let head = if *live {
                let mut l = vec![Span::styled("  ✧ ", t.a())];
                l.extend(shimmer("thinking", t, secs));
                l.push(Span::styled(format!("  {}", duration(started.elapsed())), t.f()));
                Line::from(l)
            } else {
                let took = if took.is_zero() { String::new() } else { format!(" for {}", duration(*took)) };
                Line::from(vec![Span::styled("  ✧ ", t.f()), Span::styled(format!("thought{took}"), t.f())])
            };
            let mut v = vec![head];
            if open || *live {
                let edge = [Span::styled("  │ ", t.fg(t.line))];
                let body = wrap(&[(clean(text.trim()), t.f().add_modifier(Modifier::ITALIC))], w.saturating_sub(1), &edge, &edge);
                let skip = if open { 0 } else { body.len().saturating_sub(4) };
                v.extend(body.into_iter().skip(skip));
            }
            v
        }
        Block::Tool(x) => tool(x, open, w, t, secs),
        Block::Notice(s) => wrap(&[(clean(s), t.f())], w, &[Span::styled("  · ", t.f())], &[Span::raw("    ")]),
        Block::Met(s) => {
            let mut l = vec![Span::styled("  ◎ ", t.fg(t.ok))];
            l.extend(s.chars().enumerate().map(|(i, ch)| {
                let k = t.ramp_at(i as f32 / s.chars().count().max(1) as f32);
                Span::styled(ch.to_string(), t.fg(k).add_modifier(Modifier::BOLD))
            }));
            chop(l, w).into_iter().map(Line::from).collect()
        }
        Block::Error(s) => {
            let edge = [Span::styled("  ┃ ", t.fg(t.err))];
            wrap(&[(clean(s), t.fg(t.err))], w, &edge, &edge)
        }
    }
}

fn indent(v: Vec<Line<'static>>, by: &'static str) -> Vec<Line<'static>> {
    v.into_iter()
        .map(|mut l| {
            l.spans.insert(0, Span::raw(by));
            l
        })
        .collect()
}

/// The name to show, and the engine it runs on when that is not Riven.
pub fn title(name: &str, args: &Value) -> (Option<String>, String) {
    let n = if name == "mcp_call" { args["name"].as_str().unwrap_or(name) } else { name };
    match n.split_once("__") {
        Some((s, t)) => (Some(s.into()), t.into()),
        None => (None, n.into()),
    }
}

/// The argument that says most about a call.
pub fn gist(name: &str, args: &Value) -> String {
    let a = if name == "mcp_call" { &args["arguments"] } else { args };
    let one = |v: &Value| match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    };
    if name == crate::goal::TOOL {
        return one(&a["status"]).unwrap_or_default();
    }
    if name == crate::computer::TOOL {
        return crate::computer::Action::parse(a).map(|x| clean(&x.say())).unwrap_or_default();
    }
    if name == crate::debug::TOOL {
        let what = ["program", "process", "target", "filter"].iter().find_map(|k| one(&a[*k])).unwrap_or_default();
        return clean(&format!("{} {what}", one(&a["action"]).unwrap_or_default())).trim().into();
    }
    if name == swarm::TOOL {
        let brief = a["brief"].as_str().unwrap_or_default();
        return clean(brief.trim().lines().next().unwrap_or("")).trim().into();
    }
    let keys = [
        "target", "command", "path", "filter", "pattern", "query", "name", "title", "address", "function", "text", "hex",
        "output",
    ];
    if let Some(v) = a["paths"].as_array() {
        let l: Vec<&str> = v.iter().filter_map(|p| p.as_str()).map(|p| p.rsplit(['/', '\\']).next().unwrap_or(p)).collect();
        return clean(&l.join(", ").replace('\n', " "));
    }
    let main = keys.iter().find_map(|k| one(&a[*k]).filter(|s| !s.is_empty()));
    let main = main.or_else(|| a.as_object().and_then(|o| o.values().find_map(one))).unwrap_or_default();
    let main = clean(main.lines().next().unwrap_or("")).trim().to_string();
    match a["file"].as_str().filter(|f| !f.is_empty() && *f != main) {
        Some(f) => format!("{main} in {}", clean(f.rsplit(['/', '\\']).next().unwrap_or(f))),
        None => main,
    }
}

/// A few words on how it went.
fn outcome(name: &str, out: &str, ok: bool) -> String {
    let first = out.lines().next().unwrap_or("");
    if !ok {
        return first.trim_start_matches("error: ").into();
    }
    let last = out.lines().last().unwrap_or("");
    match name {
        "function" => {
            let mut p = first.split(": ").nth(1).unwrap_or(first).split(", ");
            format!("{} · {}", p.next().unwrap_or(""), p.next().unwrap_or(""))
        }
        "functions" | "strings" | "xrefs" | "search_bytes" => {
            // The row count; links to other files can follow it.
            let count = out.lines().rev().find(|l| l.starts_with('[') && l.ends_with(']')).unwrap_or(last);
            let total = count.trim_matches(['[', ']']);
            let total = total.split(" of ").nth(1).map_or(total, |s| s.split(';').next().unwrap_or(s));
            total.trim_end_matches(" total").to_string() + if name == "search_bytes" { "" } else { " found" }
        }
        "add_to_workspace" => {
            let n = out.lines().filter(|l| l.starts_with("opened ")).count();
            if n > 0 { format!("{n} opened") } else { first.into() }
        }
        "open_target" | "overview" => out.lines().find_map(|l| l.strip_prefix("kind: ")).unwrap_or("").into(),
        "run_command" => last.trim_matches(['[', ']']).into(),
        crate::goal::TOOL if first.starts_with("not closed") => "checking the result first".into(),
        crate::debug::TOOL => first.into(),
        crate::computer::TOOL => out.lines().find_map(|l| l.strip_prefix("in front: ")).unwrap_or("").into(),
        swarm::TOOL => first.split("; ").next().unwrap_or(first).into(),
        crate::goal::TOOL => first.split(". ").next().unwrap_or(first).into(),
        "annotate" => first.split_once(": ").map_or(first, |x| x.1).into(),
        "record_finding" => first.into(),
        "write_file" | "edit_file" => first.rsplit("  ").next().unwrap_or(first).into(),
        "mark_rewritten" => first.split_once(" is ").map_or(first, |x| x.1).into(),
        _ => match out.lines().count() {
            0 => "empty".into(),
            1 => first.into(),
            n => format!("{} lines", count(n as u64)),
        },
    }
}

fn tool(x: &Tool, open: bool, w: usize, t: &Theme, secs: f32) -> Vec<Line<'static>> {
    let (engine, name) = title(&x.name, &x.args);
    let icon = match x.name.as_str() {
        "run_command" => "❯",
        "annotate" => "¶",
        "record_finding" => "★",
        "write_file" | "edit_file" | "add_to_workspace" => "✚",
        "mark_rewritten" => "✓",
        crate::goal::TOOL => "◎",
        swarm::TOOL => "⁂",
        crate::computer::TOOL => "▣",
        crate::debug::TOOL => "◉",
        _ if engine.is_some() => "◈",
        _ => "◆",
    };
    let (mark, mc) = match &x.out {
        None => (spinner(secs), t.ramp_at(0.5 + 0.5 * (secs * 2.0).sin())),
        Some((_, true)) => (icon, if engine.is_some() { t.ramp[2] } else { t.ramp[0] }),
        Some((_, false)) => ("✗", t.err),
    };
    let mut l = vec![Span::styled(format!("  {mark} "), t.fg(mc))];
    if let Some(e) = engine {
        l.push(Span::styled(format!("{e} "), t.f()));
    }
    l.push(Span::styled(name.clone(), t.t()));
    l.push(Span::raw("  "));
    let used: usize = l.iter().map(|s| super::text::width(&s.content)).sum();
    let tail = match &x.out {
        None => duration(x.started.elapsed()),
        Some(_) if x.took.is_zero() => String::new(),
        Some(_) => duration(x.took),
    };
    let result = x.out.as_ref().map(|(o, ok)| clean(&outcome(&x.name, o, *ok))).unwrap_or_default();
    let room = w.saturating_sub(used + tail.len() + 3);
    let what = fit(&gist(&x.name, &x.args), if result.is_empty() { room } else { (room * 3 / 5).max(12).min(room) });
    let left = room.saturating_sub(super::text::width(&what) + 3);
    l.push(Span::styled(what, t.fg(t.addr)));
    let bad = x.out.as_ref().is_some_and(|o| !o.1);
    if !result.is_empty() && left > 4 {
        l.push(Span::styled("  ", t.f()));
        l.push(Span::styled(fit(&result, left), if bad { t.fg(t.err) } else { t.d() }));
    }
    let used: usize = l.iter().map(|s| super::text::width(&s.content)).sum();
    l.push(Span::raw(" ".repeat(w.saturating_sub(used + tail.len() + 1))));
    l.push(Span::styled(tail, t.f()));
    let mut v = vec![Line::from(l)];
    if let Some(d) = x.diff.as_ref().filter(|_| x.out.as_ref().is_none_or(|o| o.1)) {
        diff_lines(d, open, w, t, &mut v);
        return v;
    }
    // The checklist is worth seeing without opening anything.
    if x.name == crate::goal::TOOL
        && let Some(list) = x.args["checklist"].as_array()
    {
        for i in list.iter().take(if open { 200 } else { 12 }) {
            let done = i["done"] == true;
            let text = clean(i["item"].as_str().or(i.as_str()).unwrap_or(""));
            let lead = [
                Span::styled("  │ ", t.fg(t.line)),
                Span::styled(if done { "✓ " } else { "○ " }, t.fg(if done { t.ok } else { t.faint })),
            ];
            let rest = [Span::styled("  │   ", t.fg(t.line))];
            v.extend(wrap(&[(text, if done { t.f() } else { t.t() })], w.saturating_sub(1), &lead, &rest));
        }
        if list.len() > 12 && !open {
            v.push(Line::styled(format!("  │ … {} more items", list.len() - 12), t.f()));
        }
    }
    worker_lines(&x.workers, w, t, secs, &mut v);
    if !open {
        return v;
    }
    let edge = Span::styled("  │ ", t.fg(t.line));
    let mut add = |spans: Vec<Span<'static>>| {
        for p in chop(spans, w.saturating_sub(5).max(8)) {
            let mut s = vec![edge.clone()];
            s.extend(p);
            v.push(Line::from(s));
        }
    };
    if x.args.as_object().is_some_and(|o| o.len() > 1) || x.name == "run_command" {
        for (k, a) in x.args.as_object().into_iter().flatten() {
            let s = a.as_str().map_or_else(|| a.to_string(), String::from);
            for (i, line) in clean(&s).lines().take(60).enumerate() {
                let k = if i == 0 { format!("{k} ") } else { " ".repeat(k.len() + 1) };
                add(vec![Span::styled(k, t.f()), Span::styled(line.to_string(), t.d())]);
            }
        }
        add(vec![]);
    }
    if let Some((o, _)) = &x.out {
        let mut lines = vec![];
        match serde_json::from_str::<Value>(o).ok().filter(|v| v.is_object() || v.is_array()) {
            Some(j) => json_lines(&j, "", 0, &mut lines),
            None => lines.extend(clean(&crate::picture::tidy(o)).lines().map(|l| (l.to_string(), ""))),
        }
        let more = lines.len().saturating_sub(MAX_LINES);
        for (l, lang) in lines.into_iter().take(MAX_LINES) {
            add(if lang.is_empty() { highlight::tool_line(&x.name, &l, t) } else { highlight::code(lang, &l, t) });
        }
        if more > 0 {
            add(vec![Span::styled(format!("… {more} more lines"), t.f())]);
        }
    }
    v
}

/// One line for each worker.
fn worker_lines(all: &[Worker], w: usize, t: &Theme, secs: f32, v: &mut Vec<Line<'static>>) {
    let names = all.iter().map(|k| super::text::width(&clean(&k.name))).max().unwrap_or(0).min(24);
    // The queue can be long, and there is nothing to see in it.
    for k in all.iter().filter(|k| k.status != Status::Waiting) {
        let (mark, col) = match k.status {
            Status::Done => ("✓", t.ok),
            Status::Stopped => ("✗", t.err),
            _ => (spinner(secs), t.ramp[0]),
        };
        let name = fit(&clean(&k.name), names);
        let pad = " ".repeat(names.saturating_sub(super::text::width(&name)) + 2);
        let tail = if k.calls == 1 { "1 call".into() } else { format!("{} calls", k.calls) };
        let room = w.saturating_sub(names + tail.len() + 11);
        let doing = fit(&clean(&k.doing.replace('\n', " ")), room);
        let gap = " ".repeat(room.saturating_sub(super::text::width(&doing)) + 2);
        let l = vec![
            Span::styled("  │ ", t.fg(t.line)),
            Span::styled(format!("{mark} "), t.fg(col)),
            Span::styled(format!("{name}{pad}"), t.t()),
            Span::styled(format!("{doing}{gap}"), t.d()),
            Span::styled(tail, t.f()),
        ];
        v.push(Line::from(chop(l, w.max(8)).swap_remove(0)));
    }
    let queued = all.iter().filter(|k| k.status == Status::Waiting).count();
    if queued > 0 {
        v.push(Line::styled(format!("  │ … {queued} waiting"), t.f()));
    }
}

/// A diff with the code itself coloured. Closed, it shows the first lines.
fn diff_lines(d: &str, open: bool, w: usize, t: &Theme, v: &mut Vec<Line<'static>>) {
    let name = d.lines().next().unwrap_or("").split("  +").next().unwrap_or("").trim_end_matches(" (new file)");
    let lang = highlight::lang_of(std::path::Path::new(name));
    let max = if open { MAX_LINES } else { 10 };
    let body: Vec<String> = clean(d).lines().skip(1).map(String::from).collect();
    for l in body.iter().take(max) {
        let (col, sign) = match l.chars().next() {
            Some('+') => (Some(t.ok), "+"),
            Some('-') => (Some(t.err), "-"),
            _ => (None, " "),
        };
        let mut s = vec![Span::styled("  │ ", t.fg(t.line))];
        if l.starts_with("@@") {
            s.push(Span::styled(fit(l, w.saturating_sub(5)), t.f()));
            v.push(Line::from(s));
            continue;
        }
        let bg = Style::new().bg(c(col.map_or(t.panel, |k| mix(t.bg, k, 0.13))));
        let mut row = vec![Span::styled(format!("{sign} "), col.map_or(t.f(), |k| t.fg(k)))];
        row.extend(highlight::code(lang, l.get(1..).unwrap_or(""), t));
        let mut row = chop(row, w.saturating_sub(5).max(8)).swap_remove(0);
        row.iter_mut().for_each(|x| x.style = bg.patch(x.style));
        let used: usize = row.iter().map(|x| super::text::width(&x.content)).sum();
        row.push(Span::styled(" ".repeat(w.saturating_sub(used + 5)), bg));
        s.extend(row);
        v.push(Line::from(s));
    }
    if body.len() > max {
        let hint = if open { "" } else { "; click to expand" };
        v.push(Line::from(vec![
            Span::styled("  │ ", t.fg(t.line)),
            Span::styled(format!("… {} more lines{hint}", body.len() - max), t.f()),
        ]));
    }
}

/// Lay JSON out for reading. Multi-line strings, which is how engines return
/// pseudocode, become real lines.
fn json_lines(v: &Value, key: &str, depth: usize, out: &mut Vec<(String, &'static str)>) {
    let pad = "  ".repeat(depth);
    let head = if key.is_empty() { pad.clone() } else { format!("{pad}{key}: ") };
    match v {
        Value::Object(o) if !o.is_empty() => {
            if !key.is_empty() {
                out.push((format!("{pad}{key}:"), ""));
            }
            for (k, v) in o {
                json_lines(v, k, depth + usize::from(!key.is_empty()), out);
            }
        }
        Value::Array(a) if a.iter().any(|x| x.is_object() || x.is_array()) => {
            out.push((format!("{head}[{}]", a.len()), ""));
            for x in a {
                json_lines(x, "-", depth + 1, out);
            }
        }
        Value::String(s) if s.contains('\n') => {
            out.push((head.trim_end().to_string(), ""));
            out.extend(clean(s).lines().map(|l| (format!("{pad}  {l}"), "c")));
        }
        Value::String(s) => out.push((format!("{head}{}", clean(s)), "")),
        _ => out.push((format!("{head}{v}"), "")),
    }
}

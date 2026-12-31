//! Markdown to styled lines.

use super::highlight;
use super::text::{chop, width, wrap};
use super::theme::{Theme, c};
use pulldown_cmark::{Alignment, CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

type Runs = Vec<(String, Style)>;

struct Out<'a> {
    t: &'a Theme,
    w: usize,
    lines: Vec<Line<'static>>,
    runs: Runs,
    style: Vec<Style>,
    /// Prefix for the next line, then for the lines after it.
    first: Vec<Span<'static>>,
    rest: Vec<Vec<Span<'static>>>,
    lists: Vec<Option<u64>>,
    /// Whether a blank line is due before the next block.
    gap: bool,
}

pub fn render(md: &str, w: usize, t: &Theme) -> Vec<Line<'static>> {
    let mut o = Out {
        t,
        w: w.max(8),
        lines: vec![],
        runs: vec![],
        style: vec![t.t()],
        first: vec![],
        rest: vec![],
        lists: vec![],
        gap: false,
    };
    let opts = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    let mut code: Option<(String, String)> = None;
    let mut table: Option<(Vec<Alignment>, Vec<Vec<Runs>>)> = None;
    for e in Parser::new_ext(md, opts) {
        let st = *o.style.last().unwrap();
        match e {
            Event::Start(tag) => match tag {
                Tag::Paragraph => o.begin(),
                Tag::Heading { level, .. } => {
                    o.begin();
                    let s = match level {
                        HeadingLevel::H1 | HeadingLevel::H2 => t.a().add_modifier(Modifier::BOLD),
                        _ => t.bold(),
                    };
                    o.style.push(s);
                }
                Tag::BlockQuote(_) => {
                    o.begin();
                    o.rest.push(vec![Span::styled("▎ ", t.fg(t.line))]);
                    o.style.push(t.d());
                }
                Tag::CodeBlock(k) => {
                    o.begin();
                    let lang = match k {
                        CodeBlockKind::Fenced(l) => l.split([',', ' ']).next().unwrap_or("").to_lowercase(),
                        CodeBlockKind::Indented => String::new(),
                    };
                    code = Some((lang, String::new()));
                }
                Tag::List(n) => {
                    if o.lists.is_empty() {
                        o.begin();
                    } else {
                        o.flush();
                    }
                    o.gap = false;
                    o.lists.push(n);
                }
                Tag::Item => {
                    o.flush();
                    o.gap = false;
                    let depth = o.lists.len();
                    let mark = match o.lists.last_mut() {
                        Some(Some(n)) => {
                            *n += 1;
                            format!("{}. ", *n - 1)
                        }
                        _ => if depth % 2 == 1 { "• " } else { "◦ " }.to_string(),
                    };
                    let pad = " ".repeat(width(&mark));
                    o.first = o.rest.concat();
                    o.first.push(Span::styled(mark, t.a()));
                    o.rest.push(vec![Span::raw(pad)]);
                }
                Tag::Emphasis => o.style.push(st.add_modifier(Modifier::ITALIC)),
                Tag::Strong => o.style.push(st.add_modifier(Modifier::BOLD)),
                Tag::Strikethrough => o.style.push(st.add_modifier(Modifier::CROSSED_OUT)),
                Tag::Link { .. } => o.style.push(t.fg(t.addr).add_modifier(Modifier::UNDERLINED)),
                Tag::Table(a) => {
                    o.begin();
                    table = Some((a, vec![]));
                }
                Tag::TableHead | Tag::TableRow => {
                    if let Some(t) = &mut table {
                        t.1.push(vec![]);
                    }
                }
                _ => {}
            },
            Event::End(tag) => match tag {
                TagEnd::Paragraph => {
                    o.flush();
                    o.gap = true;
                }
                TagEnd::Heading(_) => {
                    o.style.pop();
                    o.flush();
                    o.gap = false;
                }
                TagEnd::BlockQuote(_) => {
                    o.flush();
                    o.rest.pop();
                    o.style.pop();
                    o.gap = true;
                }
                TagEnd::CodeBlock => {
                    if let Some((lang, body)) = code.take() {
                        o.code(&lang, &body);
                    }
                    o.gap = true;
                }
                TagEnd::List(_) => {
                    o.flush();
                    o.lists.pop();
                    o.gap = o.lists.is_empty();
                }
                TagEnd::Item => {
                    o.flush();
                    o.rest.pop();
                    o.first.clear();
                }
                TagEnd::Emphasis | TagEnd::Strong | TagEnd::Strikethrough | TagEnd::Link => {
                    o.style.pop();
                }
                TagEnd::TableCell => {
                    let r = std::mem::take(&mut o.runs);
                    if let Some(row) = table.as_mut().and_then(|t| t.1.last_mut()) {
                        row.push(r);
                    }
                }
                TagEnd::Table => {
                    if let Some((a, rows)) = table.take() {
                        o.table(&a, &rows);
                    }
                    o.gap = true;
                }
                _ => {}
            },
            Event::Text(s) => match &mut code {
                Some((_, b)) => b.push_str(&s),
                None => o.text(&s, st),
            },
            Event::Code(s) => {
                let s = super::text::clean(&s);
                let known = s.starts_with("0x") || s.starts_with("sub_");
                let style = t.fg(if known { t.addr } else { t.symbol }).bg(c(t.raised));
                o.runs.push((s, style));
            }
            Event::SoftBreak => o.runs.push((" ".into(), st)),
            Event::HardBreak => o.runs.push(("\n".into(), st)),
            Event::Rule => {
                o.begin();
                o.lines.push(Line::styled("─".repeat(o.w), t.fg(t.line)));
                o.gap = true;
            }
            Event::TaskListMarker(done) => o.runs.push((if done { "✓ " } else { "☐ " }.into(), t.a())),
            Event::Html(s) | Event::InlineHtml(s) => o.text(&s, st),
            _ => {}
        }
    }
    if let Some((lang, body)) = code.take() {
        o.code(&lang, &body);
    }
    o.flush();
    o.lines
}

impl Out<'_> {
    /// Start a block: finish the last one and add the blank line it is owed.
    fn begin(&mut self) {
        self.flush();
        if self.gap && !self.lines.is_empty() {
            self.lines.push(Line::from(self.rest.concat()));
        }
        self.gap = false;
    }

    fn text(&mut self, s: &str, st: Style) {
        let s = super::text::clean(s);
        // Colour bare addresses, which the UI lets people click.
        let mut plain = String::new();
        for w in s.split_inclusive(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            let addr = (w.starts_with("0x") && w.len() > 4) || w.starts_with("sub_");
            if addr {
                if !plain.is_empty() {
                    self.runs.push((std::mem::take(&mut plain), st));
                }
                let end = w.trim_end_matches(|c: char| !c.is_ascii_alphanumeric()).len();
                self.runs.push((w[..end].into(), st.fg(c(self.t.addr))));
                plain.push_str(&w[end..]);
            } else {
                plain.push_str(w);
            }
        }
        if !plain.is_empty() {
            self.runs.push((plain, st));
        }
    }

    fn flush(&mut self) {
        if self.runs.is_empty() {
            return;
        }
        let runs = std::mem::take(&mut self.runs);
        let rest = self.rest.concat();
        let first = if self.first.is_empty() { rest.clone() } else { std::mem::take(&mut self.first) };
        self.lines.extend(wrap(&runs, self.w, &first, &rest));
    }

    fn code(&mut self, lang: &str, body: &str) {
        let pre = self.rest.concat();
        let used: usize = pre.iter().map(|s| width(&s.content)).sum();
        let w = self.w.saturating_sub(used).max(8);
        let bg = Style::new().bg(c(self.t.panel));
        let edge = self.t.fg(self.t.line).bg(c(self.t.panel));
        let mut row = |mut spans: Vec<Span<'static>>, head: bool| {
            let n: usize = spans.iter().map(|s| width(&s.content)).sum();
            for s in &mut spans {
                s.style = bg.patch(s.style);
            }
            let mut l = pre.clone();
            l.push(Span::styled(if head { "┌ " } else { "│ " }, edge));
            l.extend(spans);
            l.push(Span::styled(" ".repeat(w.saturating_sub(n + 2)), bg));
            self.lines.push(Line::from(l));
        };
        if !lang.is_empty() {
            row(vec![Span::styled(lang.to_string(), self.t.f())], true);
        }
        for l in super::text::clean(body).lines() {
            for part in chop(highlight::code(lang, l, self.t), w - 3) {
                row(part, false);
            }
        }
    }

    fn table(&mut self, align: &[Alignment], rows: &[Vec<Runs>]) {
        let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
        if cols == 0 {
            return;
        }
        let cell_w = |r: &Runs| r.iter().map(|x| width(&x.0)).sum::<usize>();
        let mut ws: Vec<usize> =
            (0..cols).map(|i| rows.iter().filter_map(|r| r.get(i)).map(cell_w).max().unwrap_or(1).max(1)).collect();
        // Take space from the widest column until the table fits.
        let room = self.w.saturating_sub(3 * (cols - 1)).max(cols * 3);
        while ws.iter().sum::<usize>() > room {
            let i = (0..cols).max_by_key(|i| ws[*i]).unwrap();
            ws[i] -= 1;
        }
        for (n, r) in rows.iter().enumerate() {
            let cells: Vec<Vec<Line>> = (0..cols)
                .map(|i| {
                    let mut runs = r.get(i).cloned().unwrap_or_default();
                    if n == 0 {
                        runs.iter_mut().for_each(|x| x.1 = x.1.add_modifier(Modifier::BOLD));
                    }
                    wrap(&runs, ws[i], &[], &[])
                })
                .collect();
            for k in 0..cells.iter().map(Vec::len).max().unwrap_or(1) {
                let mut l = Vec::new();
                for (i, cell) in cells.iter().enumerate() {
                    if i > 0 {
                        l.push(Span::styled(" │ ", self.t.fg(self.t.line)));
                    }
                    let line = cell.get(k).cloned().unwrap_or_default();
                    let pad = ws[i].saturating_sub(line.width());
                    let left = match align.get(i) {
                        Some(Alignment::Right) => pad,
                        Some(Alignment::Center) => pad / 2,
                        _ => 0,
                    };
                    l.push(Span::raw(" ".repeat(left)));
                    l.extend(line.spans);
                    l.push(Span::raw(" ".repeat(pad - left)));
                }
                self.lines.push(Line::from(l));
            }
            if n == 0 {
                let rule: Vec<String> = ws.iter().map(|w| "─".repeat(*w)).collect();
                self.lines.push(Line::styled(rule.join("─┼─"), self.t.fg(self.t.line)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::theme::THEMES;
    use super::*;

    fn plain(md: &str, w: usize) -> Vec<String> {
        render(md, w, &THEMES[0])
            .iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect::<String>().trim_end().to_string())
            .collect()
    }

    #[test]
    fn blocks() {
        assert_eq!(plain("# A\ntext\n\nmore", 40), ["A", "text", "", "more"]);
        assert_eq!(plain("- a\n- b\n  - c\n\nz", 40), ["• a", "• b", "  ◦ c", "", "z"]);
        assert_eq!(plain("1. one two\n2. b", 8), ["1. one", "   two", "2. b"]);
        assert_eq!(plain("```c\nint x;\n```", 20), ["┌ c", "│ int x;"]);
        assert_eq!(plain("|a|b|\n|-|-|\n|1|22|", 20), ["a │ b", "──┼───", "1 │ 22"]);
    }

    #[test]
    fn every_prefix_renders_within_bounds() {
        let md = "## T\n\n> quote `0x1000` **b**\n\n```asm\n0x1000  mov rax, [rip+0x20]\n```\n\n| a | long column |\n|--|--:|\n| 漢字 | `x` |\n\n1. x\n   - y\n";
        for i in (0..md.len()).filter(|i| md.is_char_boundary(*i)) {
            for w in [10, 33] {
                for l in render(&md[..i], w, &THEMES[0]) {
                    assert!(l.width() <= w, "{:?} at {w}: {l:?}", &md[..i]);
                }
            }
        }
    }
}

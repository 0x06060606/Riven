//! Measuring, wrapping and cleaning text.

use ratatui::style::Style;
use ratatui::text::{Line, Span};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

pub fn width(s: &str) -> usize {
    UnicodeWidthStr::width(s)
}

/// Make hostile text safe to look at: control characters become visible, and
/// characters that reorder or hide text are replaced.
pub fn clean(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\n' => o.push('\n'),
            '\t' => o.push_str("    "),
            '\r' => {}
            '\u{0}'..='\u{1f}' => o.push(char::from_u32(0x2400 + ch as u32).unwrap_or('·')),
            '\u{7f}'..='\u{9f}' => o.push('·'),
            '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}' => o.push('·'),
            _ => o.push(ch),
        }
    }
    o
}

/// Make text safe to print on a terminal, where control codes could retitle the
/// window, write to the clipboard or hide output. Unlike [`clean`], this keeps
/// tabs and joined emoji, because the output may be saved.
pub fn plain(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '\r')
        .map(|c| match c {
            '\n' | '\t' => c,
            '\u{0}'..='\u{1f}' => char::from_u32(0x2400 + c as u32).unwrap_or('·'),
            '\u{7f}'..='\u{9f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => '·',
            _ => c,
        })
        .collect()
}

/// Cut to `max` columns, marking the cut.
pub fn fit(s: &str, max: usize) -> String {
    if width(s) <= max {
        return s.into();
    }
    let mut o = String::new();
    let mut w = 0;
    for g in s.graphemes(true) {
        let n = width(g);
        if w + n + 1 > max {
            break;
        }
        w += n;
        o.push_str(g);
    }
    if max > 0 {
        o.push('…');
    }
    o
}

/// Word-wrap styled text. `first` and `rest` are put in front of the lines.
pub fn wrap(spans: &[(String, Style)], max: usize, first: &[Span<'static>], rest: &[Span<'static>]) -> Vec<Line<'static>> {
    let lead = |p: &[Span]| p.iter().map(|s| width(&s.content)).sum::<usize>();
    let mut out: Vec<Line<'static>> = Vec::new();
    let mut cur: Vec<Span<'static>> = first.to_vec();
    let mut w = lead(first);
    let mut fresh = true; // nothing but the prefix on this line yet
    let rest_w = lead(rest);
    let mut newline = |cur: &mut Vec<Span<'static>>, w: &mut usize, fresh: &mut bool| {
        while let Some(l) = cur.last_mut()
            && !*fresh
            && l.content.ends_with(' ')
        {
            let keep = l.content.trim_end_matches(' ').len();
            l.content.to_mut().truncate(keep);
            if keep == 0 {
                cur.pop();
            }
        }
        out.push(Line::from(std::mem::replace(cur, rest.to_vec())));
        *w = rest_w;
        *fresh = true;
    };
    // A word can cross style changes, as in `foo`(bar), so gather pieces first.
    let mut word: Vec<(String, Style)> = Vec::new();
    let mut word_w = 0;
    macro_rules! flush {
        () => {
            if !word.is_empty() {
                if w + word_w > max && !fresh {
                    newline(&mut cur, &mut w, &mut fresh);
                }
                for (t, st) in word.drain(..) {
                    if w + width(&t) <= max {
                        w += width(&t);
                        push(&mut cur, &t, st);
                    } else {
                        for g in t.graphemes(true) {
                            let n = width(g);
                            if w + n > max && !fresh {
                                newline(&mut cur, &mut w, &mut fresh);
                            }
                            push(&mut cur, g, st);
                            w += n;
                            fresh = false;
                        }
                    }
                    fresh = false;
                }
                #[allow(unused_assignments)]
                {
                    word_w = 0;
                }
            }
        };
    }
    for (t, st) in spans {
        for piece in t.split_inclusive([' ', '\n']) {
            let (body, sep) = match piece.char_indices().last() {
                Some((i, ch @ (' ' | '\n'))) => (&piece[..i], Some(ch)),
                _ => (piece, None),
            };
            if !body.is_empty() {
                // Break between wide characters, which do not use spaces.
                if body.is_ascii() || width(body) == body.chars().count() {
                    word_w += width(body);
                    word.push((body.into(), *st));
                } else {
                    for g in body.graphemes(true) {
                        if width(g) > 1 {
                            flush!();
                        }
                        word_w += width(g);
                        word.push((g.into(), *st));
                        if width(g) > 1 {
                            flush!();
                        }
                    }
                }
            }
            match sep {
                Some(' ') => {
                    flush!();
                    if w < max && !fresh {
                        push(&mut cur, " ", *st);
                        w += 1;
                    }
                }
                Some(_) => {
                    flush!();
                    newline(&mut cur, &mut w, &mut fresh);
                }
                None => {}
            }
        }
    }
    flush!();
    if !fresh || out.is_empty() {
        out.push(Line::from(cur));
    }
    out
}

fn push(cur: &mut Vec<Span<'static>>, t: &str, st: Style) {
    match cur.last_mut() {
        Some(l) if l.style == st => l.content.to_mut().push_str(t),
        _ => cur.push(Span::styled(t.to_string(), st)),
    }
}

/// Break one unwrappable line (code, hex) at the column limit.
pub fn chop(spans: Vec<Span<'static>>, max: usize) -> Vec<Vec<Span<'static>>> {
    let total: usize = spans.iter().map(|s| width(&s.content)).sum();
    if total <= max || max == 0 {
        return vec![spans];
    }
    let mut out = vec![vec![]];
    let mut w = 0;
    for s in spans {
        for g in s.content.graphemes(true) {
            let n = width(g);
            if w + n > max {
                out.push(vec![]);
                w = 0;
            }
            push(out.last_mut().unwrap(), g, s.style);
            w += n;
        }
    }
    out
}

pub fn duration(d: std::time::Duration) -> String {
    let ms = d.as_millis();
    match ms {
        0..1000 => format!("{ms}ms"),
        1000..60_000 => format!("{:.1}s", ms as f64 / 1000.0),
        _ => format!("{}m{:02}s", ms / 60_000, ms / 1000 % 60),
    }
}

pub fn count(n: u64) -> String {
    match n {
        0..1000 => n.to_string(),
        1000..100_000 => format!("{:.1}k", n as f64 / 1e3),
        100_000..1_000_000 => format!("{}k", n / 1000),
        _ => format!("{:.1}M", n as f64 / 1e6),
    }
}

pub fn bytes(n: u64) -> String {
    match n {
        0..1024 => format!("{n} B"),
        1024..1_048_576 => format!("{:.1} KiB", n as f64 / 1024.0),
        _ => format!("{:.1} MiB", n as f64 / 1_048_576.0),
    }
}

/// Subsequence match, scored so that word starts and runs win. The query as a
/// whole word or in one piece beats letters picked from here and there.
pub fn fuzzy(query: &str, text: &str) -> Option<i32> {
    let mut score = 0;
    let mut prev = ' ';
    let mut run = 0;
    let mut q = query.chars().filter(|c| !c.is_whitespace()).flat_map(char::to_lowercase).peekable();
    for ch in text.chars() {
        let Some(want) = q.peek() else { break };
        if ch.to_lowercase().next() == Some(*want) {
            run += 1;
            score += run * 2 + if !prev.is_alphanumeric() { 8 } else { 0 };
            q.next();
        } else {
            run = 0;
        }
        prev = ch;
    }
    if q.peek().is_some() {
        return None;
    }
    let (want, text) = (query.trim().to_lowercase(), text.to_lowercase());
    let whole = match text.find(&want) {
        _ if want.is_empty() => 0,
        Some(0) if text.len() == want.len() => 4000,
        Some(0) => 1000,
        Some(i) if !text[..i].ends_with(char::is_alphanumeric) => 1000,
        Some(_) => 500,
        None => 0,
    };
    Some(score * 4 + whole - text.len() as i32 / 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(l: &[Line]) -> Vec<String> {
        l.iter().map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect()).collect()
    }

    #[test]
    fn wrapping() {
        let st = Style::new();
        let w = |s: &str, n| plain(&wrap(&[(s.into(), st)], n, &[], &[]));
        assert_eq!(w("one two three", 7), ["one two", "three"]);
        assert_eq!(w("abcdefghij", 4), ["abcd", "efgh", "ij"]);
        assert_eq!(w("a\n\nb", 9), ["a", "", "b"]);
        assert_eq!(w("漢字漢字", 5), ["漢字", "漢字"]);
        assert_eq!(w("", 5), [""]);
        let two = wrap(&[("foo".into(), st), ("bar baz".into(), Style::new().bold())], 6, &["- ".into()], &["  ".into()]);
        assert_eq!(plain(&two), ["- foob", "  ar", "  baz"]);
    }

    #[test]
    fn nothing_is_wider_than_asked() {
        let s = "The quick 漢字 brown `foo_bar_baz_quux` jumps\nover é👩‍👩‍👧 the lazy dog";
        for n in 2..40 {
            for l in wrap(&[(s.into(), Style::new())], n, &[], &[]) {
                assert!(l.width() <= n, "{n}: {l:?}");
            }
        }
    }

    #[test]
    fn hostile_text_is_defused() {
        assert_eq!(clean("a\x1b[31mb\u{202e}c"), "a␛[31mb·c");
        assert_eq!(super::plain("a\x1b]0;x\x07\u{9b}2J\u{202e}\tb\r\n👩‍👧"), "a␛]0;x␇·2J·\tb\n👩‍👧");
    }

    #[test]
    fn fuzzy_prefers_word_starts() {
        assert!(fuzzy("cf", "CreateFile") > fuzzy("cf", "abcdef"));
        assert!(fuzzy("xyz", "abc").is_none());
        let far = "<memchr::memmem::FindIter as core::iter::Iterator>::next";
        assert!(fuzzy("main", "main") > fuzzy("main", "riven::main"));
        assert!(fuzzy("main", "riven::main") > fuzzy("main", "domain"));
        assert!(fuzzy("main", "domain") > fuzzy("main", far) && fuzzy("main", far).is_some());
        assert!(fuzzy("", "anything").is_some());
    }
}

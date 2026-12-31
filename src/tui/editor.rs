//! The message box: a small multi-line editor with history.

use super::text::width;
use crate::picture;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use unicode_segmentation::UnicodeSegmentation;

#[derive(Default)]
pub struct Editor {
    pub text: String,
    /// Byte offset of the cursor, always on a grapheme boundary.
    pub at: usize,
    pub history: Vec<String>,
    browsing: Option<usize>,
    draft: String,
    killed: String,
}

impl Editor {
    pub fn set(&mut self, s: impl Into<String>) {
        self.text = s.into();
        self.at = self.text.len();
        self.browsing = None;
    }

    pub fn take(&mut self) -> String {
        self.at = 0;
        self.browsing = None;
        let s = std::mem::take(&mut self.text);
        if !s.trim().is_empty() && self.history.last() != Some(&s) {
            self.history.push(s.clone());
            if self.history.len() > 200 {
                self.history.remove(0);
            }
        }
        s
    }

    pub fn insert(&mut self, s: &str) {
        self.text.insert_str(self.at, s);
        self.at += s.len();
        self.browsing = None;
    }

    // The marker of an image counts as one character.
    fn prev(&self) -> usize {
        if let Some(i) = picture::marker_before(&self.text[..self.at]) {
            return i;
        }
        self.text[..self.at].grapheme_indices(true).next_back().map_or(0, |g| g.0)
    }
    fn next(&self) -> usize {
        if let Some(n) = picture::marker_after(&self.text[self.at..]) {
            return self.at + n;
        }
        self.at + self.text[self.at..].graphemes(true).next().map_or(0, str::len)
    }
    fn word_left(&self) -> usize {
        let s = self.text[..self.at].trim_end();
        if let Some(i) = picture::marker_before(s) {
            return i;
        }
        s.rfind(|c: char| c.is_whitespace()).map_or(0, |i| i + s[i..].chars().next().unwrap().len_utf8())
    }
    fn word_right(&self) -> usize {
        let s = &self.text[self.at..];
        let skip = s.len() - s.trim_start().len();
        if let Some(n) = picture::marker_after(&s[skip..]) {
            return self.at + skip + n;
        }
        s[skip..].find(char::is_whitespace).map_or(self.text.len(), |i| self.at + skip + i)
    }
    fn line_start(&self) -> usize {
        self.text[..self.at].rfind('\n').map_or(0, |i| i + 1)
    }
    fn line_end(&self) -> usize {
        self.text[self.at..].find('\n').map_or(self.text.len(), |i| self.at + i)
    }
    fn cut(&mut self, a: usize, b: usize) {
        self.killed = self.text[a..b].to_string();
        self.text.replace_range(a..b, "");
        self.at = a;
    }

    /// Byte ranges of the wrapped rows, and the cursor as (row, column).
    pub fn rows(&self, w: usize) -> (Vec<(usize, usize)>, (usize, usize)) {
        let w = w.max(2);
        let mut rows = vec![];
        let (mut start, mut col) = (0, 0);
        let mut cur = (0, 0);
        for (i, g) in self.text.grapheme_indices(true) {
            if g != "\n" && col + width(g) > w {
                rows.push((start, i));
                (start, col) = (i, 0);
            }
            if i == self.at {
                cur = (rows.len(), col);
            }
            if g == "\n" || g == "\r\n" {
                rows.push((start, i));
                (start, col) = (i + g.len(), 0);
            } else {
                col += width(g);
            }
        }
        if self.at == self.text.len() {
            if col >= w {
                rows.push((start, self.text.len()));
                (start, col) = (self.text.len(), 0);
            }
            cur = (rows.len(), col);
        }
        rows.push((start, self.text.len()));
        (rows, cur)
    }

    fn vertical(&mut self, down: bool, w: usize) -> bool {
        let (rows, (r, c)) = self.rows(w);
        let to = if down { r + 1 } else { r.wrapping_sub(1) };
        let Some((a, b)) = rows.get(to).copied() else { return false };
        let mut col = 0;
        self.at = b;
        for (i, g) in self.text[a..b].grapheme_indices(true) {
            if col >= c {
                self.at = a + i;
                break;
            }
            col += width(g);
        }
        true
    }

    fn recall(&mut self, older: bool) {
        let n = self.history.len();
        let to = match (self.browsing, older) {
            (None, true) if n > 0 => {
                self.draft = self.text.clone();
                Some(n - 1)
            }
            (Some(i), true) => Some(i.saturating_sub(1)),
            (Some(i), false) if i + 1 < n => Some(i + 1),
            (Some(_), false) => None,
            _ => return,
        };
        self.text = to.map_or_else(|| self.draft.clone(), |i| self.history[i].clone());
        self.at = self.text.len();
        self.browsing = to;
    }

    /// Returns false when the key means nothing here.
    pub fn key(&mut self, k: KeyEvent, w: usize) -> bool {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let alt = k.modifiers.contains(KeyModifiers::ALT);
        match k.code {
            KeyCode::Char('j') if ctrl => self.insert("\n"),
            KeyCode::Enter if alt || k.modifiers.contains(KeyModifiers::SHIFT) => self.insert("\n"),
            KeyCode::Char('a') if ctrl => self.at = self.line_start(),
            KeyCode::Char('e') if ctrl => self.at = self.line_end(),
            KeyCode::Char('w') if ctrl => self.cut(self.word_left(), self.at),
            KeyCode::Char('u') if ctrl => self.cut(self.line_start(), self.at),
            KeyCode::Char('k') if ctrl => self.cut(self.at, self.line_end()),
            KeyCode::Char('y') if ctrl => {
                let s = self.killed.clone();
                self.insert(&s);
            }
            KeyCode::Char('b') if alt => self.at = self.word_left(),
            KeyCode::Char('f') if alt => self.at = self.word_right(),
            // AltGr arrives as Ctrl+Alt on Windows and still types a character.
            KeyCode::Char(c) if ctrl == alt => self.insert(c.encode_utf8(&mut [0; 4])),
            KeyCode::Backspace if ctrl || alt => self.cut(self.word_left(), self.at),
            KeyCode::Backspace => {
                let p = self.prev();
                self.text.replace_range(p..self.at, "");
                self.at = p;
            }
            KeyCode::Delete => {
                let n = self.next();
                self.text.replace_range(self.at..n, "");
            }
            KeyCode::Left if ctrl || alt => self.at = self.word_left(),
            KeyCode::Right if ctrl || alt => self.at = self.word_right(),
            KeyCode::Left => self.at = self.prev(),
            KeyCode::Right => self.at = self.next(),
            KeyCode::Home => self.at = self.line_start(),
            KeyCode::End => self.at = self.line_end(),
            KeyCode::Up => {
                if self.browsing.is_some() || !self.vertical(false, w) {
                    self.recall(true)
                }
            }
            KeyCode::Down => {
                if self.browsing.is_some() || !self.vertical(true, w) {
                    self.recall(false)
                }
            }
            _ => return false,
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(e: &mut Editor, c: KeyCode, m: KeyModifiers) {
        e.key(KeyEvent::new(c, m), 10);
    }

    #[test]
    fn editing() {
        let mut e = Editor::default();
        e.insert("hello wörld");
        press(&mut e, KeyCode::Char('w'), KeyModifiers::CONTROL);
        assert_eq!(e.text, "hello ");
        press(&mut e, KeyCode::Char('y'), KeyModifiers::CONTROL);
        press(&mut e, KeyCode::Left, KeyModifiers::NONE);
        press(&mut e, KeyCode::Backspace, KeyModifiers::NONE);
        assert_eq!(e.text, "hello wörd");
    }

    #[test]
    fn history_restores_the_draft() {
        let mut e = Editor::default();
        for s in ["one", "two"] {
            e.set(s);
            e.take();
        }
        e.set("draft");
        press(&mut e, KeyCode::Up, KeyModifiers::NONE);
        press(&mut e, KeyCode::Up, KeyModifiers::NONE);
        assert_eq!(e.text, "one");
        press(&mut e, KeyCode::Down, KeyModifiers::NONE);
        press(&mut e, KeyCode::Down, KeyModifiers::NONE);
        assert_eq!(e.text, "draft");
    }

    #[test]
    fn an_image_is_one_character() {
        let m = "[image 0123456789ab 1x1]";
        let mut e = Editor::default();
        e.insert(&format!("a {m} b"));
        press(&mut e, KeyCode::Left, KeyModifiers::NONE);
        press(&mut e, KeyCode::Left, KeyModifiers::NONE);
        press(&mut e, KeyCode::Left, KeyModifiers::NONE);
        assert_eq!(e.at, 2);
        press(&mut e, KeyCode::Right, KeyModifiers::CONTROL);
        assert_eq!(e.at, 2 + m.len());
        press(&mut e, KeyCode::Backspace, KeyModifiers::NONE);
        assert_eq!(e.text, "a  b");
        e.set(format!("a {m} "));
        press(&mut e, KeyCode::Char('w'), KeyModifiers::CONTROL);
        assert_eq!(e.text, "a ");
    }

    #[test]
    fn wrapped_cursor() {
        let mut e = Editor::default();
        e.insert("abcdefghijkl\nxy");
        let (rows, cur) = e.rows(5);
        assert_eq!(rows, [(0, 5), (5, 10), (10, 12), (13, 15)]);
        assert_eq!(cur, (3, 2));
        press(&mut e, KeyCode::Up, KeyModifiers::NONE);
    }
}

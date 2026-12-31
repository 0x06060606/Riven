//! The logo and the map strip.

use super::theme::{Theme, c, mix};
use crate::re::Binary;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Style;
use rayon::prelude::*;
use std::time::Instant;

const GLYPHS: [[&str; 9]; 5] = [
    ["███████  ", "████████ ", "██    ███", "██    ███", "████████ ", "███████  ", "██  ███  ", "██   ███ ", "██    ███"],
    ["███", "███", "███", "███", "███", "███", "███", "███", "███"],
    ["██     ██", "██     ██", "███   ███", " ██   ██ ", " ██   ██ ", " ███ ███ ", "  ██ ██  ", "  █████  ", "   ███   "],
    ["████████", "████████", "██      ", "██████  ", "██████  ", "██      ", "██      ", "████████", "████████"],
    ["███    ██", "████   ██", "█████  ██", "██ ██  ██", "██ ███ ██", "██  ██ ██", "██  █████", "██   ████", "██    ███"],
];

pub const LOGO_W: u16 = 49;
pub const LOGO_H: u16 = 6;

fn ink(x: i32, y: i32) -> bool {
    if y < 0 || x < 0 {
        return false;
    }
    let mut at = 0;
    for g in &GLYPHS {
        let w = g[0].chars().count() as i32;
        if x < at + w {
            return x >= at && g.get(y as usize).is_some_and(|r| r.chars().nth((x - at) as usize) == Some('█'));
        }
        at += w + 2;
    }
    false
}

/// RIVEN, split along a fault line: the right side has slipped, and light
/// comes through the crack.
pub fn logo(buf: &mut Buffer, area: Rect, t: &Theme, secs: f32) {
    let pixel = |x: i32, y: i32| -> Option<super::theme::Rgb> {
        // The fault runs from top right to bottom left, with a few steps in it.
        let fault = 29.0 - y as f32 * 0.6 + [0.0, 0.6, -0.4, 0.4][y as usize % 4];
        let d = x as f32 - fault;
        if d.abs() < 0.5 {
            let pulse = 0.65 + 0.35 * (secs * 2.2 + y as f32 * 0.5).sin();
            return Some(mix(t.ramp[1], if t.bg.0 > 128 { t.text } else { (255, 244, 232) }, pulse));
        }
        let hit = if d > 0.0 { ink(x - 1, y - 1) } else { ink(x, y) };
        hit.then(|| {
            let base = t.ramp_at(x as f32 / LOGO_W as f32);
            // A slow band of light crosses the letters.
            let band = (secs * 14.0) % 110.0 - 20.0;
            let glint = (1.0 - ((x as f32 + y as f32 * 0.8 - band).abs() / 7.0)).max(0.0);
            let glow = (1.0 - d.abs() / 6.0).max(0.0) * 0.2;
            mix(base, (255, 255, 255), (glint * 0.55).max(glow))
        })
    };
    for row in 0..LOGO_H.min(area.height) {
        for col in 0..LOGO_W.min(area.width) {
            let (up, down) = (pixel(col as i32, row as i32 * 2), pixel(col as i32, row as i32 * 2 + 1));
            let Some(cell) = buf.cell_mut((area.x + col, area.y + row)) else { continue };
            match (up, down) {
                (Some(a), Some(b)) => cell.set_char('▀').set_fg(c(a)).set_bg(c(b)),
                (Some(a), None) => cell.set_char('▀').set_fg(c(a)),
                (None, Some(b)) => cell.set_char('▄').set_fg(c(b)),
                _ => continue,
            };
        }
    }
}

/// A picture of the whole file in one row: entropy above, and below it where
/// the agent has been.
pub struct Strip {
    heat: Vec<f32>,
    /// Bucket -> when it was last looked at.
    seen: Vec<Option<Instant>>,
    len: usize,
}

const BUCKETS: usize = 512;

impl Strip {
    pub fn new(b: &Binary) -> Strip {
        let d = &b.img.data;
        let heat = (0..BUCKETS)
            .into_par_iter()
            .map(|i| {
                let (lo, hi) = (i * d.len() / BUCKETS, ((i + 1) * d.len() / BUCKETS).max(i * d.len() / BUCKETS + 1));
                // Small samples cannot reach eight bits, so scale by what they can.
                let s = &d[lo.min(d.len() - 1)..hi.min(d.len())];
                crate::re::image::entropy(s) / (s.len() as f32).log2().clamp(1.0, 8.0)
            })
            .collect();
        Strip { heat, seen: vec![None; BUCKETS], len: d.len() }
    }

    /// Whether this picture is of that file's present content.
    pub fn fits(&self, b: &Binary) -> bool {
        self.len == b.img.data.len()
    }

    pub fn touch(&mut self, b: &Binary, ranges: &[(u64, u64)]) {
        let now = Instant::now();
        for (lo, hi) in ranges {
            let Some(o) = b.img.va_to_off(*lo) else { continue };
            let first = o * BUCKETS / self.len;
            let last = ((o + (hi - lo) as usize) * BUCKETS / self.len).min(BUCKETS - 1);
            self.seen[first.min(last)..=last].fill(Some(now));
        }
    }

    pub fn glowing(&self) -> bool {
        self.seen.iter().flatten().any(|t| t.elapsed().as_secs_f32() < 3.0)
    }

    pub fn draw(&self, buf: &mut Buffer, area: Rect, t: &Theme, sweep: Option<f32>) {
        for x in 0..area.width {
            let lo = x as usize * BUCKETS / area.width as usize;
            let hi = ((x as usize + 1) * BUCKETS / area.width as usize).max(lo + 1).min(BUCKETS);
            let h = self.heat[lo..hi].iter().sum::<f32>() / (hi - lo) as f32;
            // Most code sits between 0.6 and 0.85, so spread that part out.
            let v = ((h - 0.25) / 0.72).clamp(0.0, 1.0);
            let mut top = mix(t.raised, t.ramp_at(1.0 - v), 0.25 + 0.75 * v);
            if let Some(s) = sweep {
                let d = (x as f32 / area.width as f32 - s).abs();
                top = mix(top, (255, 255, 255), (1.0 - d * 22.0).max(0.0) * 0.7);
            }
            let seen = self.seen[lo..hi].iter().flatten().max();
            let bottom = match seen {
                Some(at) => mix(t.addr, mix(t.bg, t.addr, 0.45), at.elapsed().as_secs_f32() / 3.0),
                None => t.bg,
            };
            if let Some(cell) = buf.cell_mut((area.x + x, area.y)) {
                cell.set_char('▀').set_style(Style::new().fg(c(top)).bg(c(bottom)));
            }
        }
    }
}

/// The strip before a target is open: a thin line with a slow glow.
pub fn idle_strip(buf: &mut Buffer, area: Rect, t: &Theme, secs: f32) {
    for x in 0..area.width {
        let p = x as f32 / area.width.max(1) as f32;
        let wave = 0.5 + 0.5 * (p * 9.0 - secs * 1.4).sin();
        if let Some(cell) = buf.cell_mut((area.x + x, area.y)) {
            cell.set_char('▔').set_fg(c(mix(t.line, t.ramp_at(p), 0.25 + 0.5 * wave)));
        }
    }
}

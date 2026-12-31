//! Colour. Every theme is a small palette plus a three-stop gradient that the
//! logo, the map strip and activity indicators share.

use ratatui::buffer::Buffer;
use ratatui::style::{Color, Modifier, Style};

pub type Rgb = (u8, u8, u8);

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub name: &'static str,
    pub about: &'static str,
    pub bg: Rgb,
    pub panel: Rgb,
    pub raised: Rgb,
    pub line: Rgb,
    pub text: Rgb,
    pub dim: Rgb,
    pub faint: Rgb,
    pub ramp: [Rgb; 3],
    pub accent: Rgb,
    pub ok: Rgb,
    pub warn: Rgb,
    pub err: Rgb,
    pub addr: Rgb,
    pub string: Rgb,
    pub number: Rgb,
    pub symbol: Rgb,
}

pub const THEMES: &[Theme] = &[
    Theme {
        name: "rift",
        about: "ember, rose and violet on near-black",
        bg: (13, 12, 18),
        panel: (18, 16, 25),
        raised: (30, 27, 41),
        line: (52, 46, 70),
        text: (228, 223, 238),
        dim: (156, 147, 176),
        faint: (104, 96, 124),
        ramp: [(255, 138, 76), (255, 64, 122), (146, 96, 255)],
        accent: (255, 94, 128),
        ok: (104, 226, 164),
        warn: (255, 194, 92),
        err: (255, 92, 100),
        addr: (116, 212, 255),
        string: (255, 200, 122),
        number: (190, 166, 255),
        symbol: (146, 232, 214),
    },
    Theme {
        name: "abyss",
        about: "deep water blues with a cold light",
        bg: (6, 13, 22),
        panel: (9, 19, 31),
        raised: (17, 32, 50),
        line: (32, 56, 82),
        text: (214, 229, 242),
        dim: (131, 158, 184),
        faint: (80, 106, 132),
        ramp: [(92, 255, 214), (46, 176, 255), (92, 96, 255)],
        accent: (64, 196, 255),
        ok: (100, 236, 176),
        warn: (255, 208, 110),
        err: (255, 108, 118),
        addr: (122, 226, 255),
        string: (168, 240, 190),
        number: (178, 180, 255),
        symbol: (255, 206, 150),
    },
    Theme {
        name: "phosphor",
        about: "a green CRT, slightly overdriven",
        bg: (4, 10, 6),
        panel: (6, 15, 9),
        raised: (12, 28, 17),
        line: (24, 54, 33),
        text: (178, 246, 190),
        dim: (104, 176, 120),
        faint: (62, 114, 76),
        ramp: [(222, 255, 140), (94, 255, 128), (24, 186, 118)],
        accent: (128, 255, 142),
        ok: (128, 255, 142),
        warn: (236, 255, 124),
        err: (255, 138, 96),
        addr: (150, 255, 226),
        string: (226, 255, 160),
        number: (160, 236, 200),
        symbol: (206, 255, 206),
    },
    Theme {
        name: "bone",
        about: "light, for bright rooms",
        bg: (250, 248, 244),
        panel: (243, 240, 233),
        raised: (232, 227, 217),
        line: (208, 201, 188),
        text: (43, 38, 48),
        dim: (102, 94, 108),
        faint: (142, 134, 146),
        ramp: [(222, 92, 28), (208, 32, 92), (104, 58, 206)],
        accent: (200, 34, 88),
        ok: (20, 128, 78),
        warn: (166, 100, 0),
        err: (196, 32, 44),
        addr: (0, 102, 166),
        string: (156, 82, 0),
        number: (104, 58, 206),
        symbol: (0, 116, 110),
    },
];

pub fn by_name(n: &str) -> Option<&'static Theme> {
    THEMES.iter().find(|t| t.name == n)
}

pub fn c(r: Rgb) -> Color {
    Color::Rgb(r.0, r.1, r.2)
}

pub fn mix(a: Rgb, b: Rgb, t: f32) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    (f(a.0, b.0), f(a.1, b.1), f(a.2, b.2))
}

impl Theme {
    /// The gradient at `t` in 0..=1.
    pub fn ramp_at(&self, t: f32) -> Rgb {
        let t = t.clamp(0.0, 1.0) * 2.0;
        if t < 1.0 { mix(self.ramp[0], self.ramp[1], t) } else { mix(self.ramp[1], self.ramp[2], t - 1.0) }
    }
    pub fn fg(&self, c_: Rgb) -> Style {
        Style::new().fg(c(c_))
    }
    pub fn base(&self) -> Style {
        self.fg(self.text).bg(c(self.bg))
    }
    pub fn t(&self) -> Style {
        self.fg(self.text)
    }
    pub fn d(&self) -> Style {
        self.fg(self.dim)
    }
    pub fn f(&self) -> Style {
        self.fg(self.faint)
    }
    pub fn a(&self) -> Style {
        self.fg(self.accent)
    }
    pub fn bold(&self) -> Style {
        self.t().add_modifier(Modifier::BOLD)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    True,
    Indexed,
    None,
}

pub fn depth() -> Depth {
    let var = |k: &str| std::env::var(k).unwrap_or_default();
    if !var("NO_COLOR").is_empty() {
        return Depth::None;
    }
    let ct = var("COLORTERM");
    let term = var("TERM");
    if cfg!(windows) || ct.contains("truecolor") || ct.contains("24bit") || term.contains("direct") || term.contains("kitty") {
        Depth::True
    } else {
        Depth::Indexed
    }
}

/// Fit finished cells to what the terminal can show.
pub fn reduce(buf: &mut Buffer, d: Depth) {
    if d == Depth::True {
        return;
    }
    let conv = |x: Color| match x {
        Color::Rgb(r, g, b) if d == Depth::Indexed => Color::Indexed(to_256((r, g, b))),
        Color::Rgb(..) => Color::Reset,
        x => x,
    };
    for cell in &mut buf.content {
        // Without colour, a filled background is the only sign of a selection.
        if d == Depth::None && cell.modifier.contains(Modifier::REVERSED) {
            cell.fg = Color::Reset;
            cell.bg = Color::Reset;
            continue;
        }
        cell.fg = conv(cell.fg);
        cell.bg = conv(cell.bg);
    }
}

fn to_256((r, g, b): Rgb) -> u8 {
    let spread = r.max(g).max(b) - r.min(g).min(b);
    if spread < 14 {
        let l = (r as u16 + g as u16 + b as u16) / 3;
        return match l {
            0..=4 => 16,
            239.. => 231,
            _ => 232 + ((l.saturating_sub(8)) / 10).min(23) as u8,
        };
    }
    let q = |v: u8| {
        if v < 48 {
            0
        } else if v < 115 {
            1
        } else {
            (v - 35) / 40
        }
    };
    16 + 36 * q(r) + 6 * q(g) + q(b)
}

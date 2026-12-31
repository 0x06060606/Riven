//! What the overlay looks like. Only pixels, no windows.

use super::Point;

/// Ember, rose and violet, as in Riven's own theme.
const RAMP: [(f32, f32, f32); 4] = [(255.0, 138.0, 76.0), (255.0, 64.0, 122.0), (146.0, 96.0, 255.0), (255.0, 64.0, 122.0)];
const INK: (f32, f32, f32) = (18.0, 16.0, 25.0);
const WHITE: (f32, f32, f32) = (255.0, 255.0, 255.0);

type Colour = (f32, f32, f32);

/// Pixels as 0xAARRGGBB with the colour already multiplied by alpha, which is
/// what Windows wants.
pub struct Canvas {
    pub w: usize,
    pub h: usize,
    pub px: Vec<u32>,
}

/// Rendered text: how much of each pixel it covers.
#[derive(Clone, Default)]
pub struct Mask {
    pub w: usize,
    pub h: usize,
    pub a: Vec<u8>,
}

impl Canvas {
    pub fn new(w: usize, h: usize) -> Canvas {
        Canvas { w, h, px: vec![0; w * h] }
    }

    /// Put a colour on top of what is there.
    fn blend(&mut self, x: usize, y: usize, c: Colour, a: f32) {
        let a = a.clamp(0.0, 1.0);
        if a <= 0.002 || x >= self.w || y >= self.h {
            return;
        }
        let p = &mut self.px[y * self.w + x];
        let old = |shift: u32| (*p >> shift & 0xff) as f32 * (1.0 - a);
        let part = |v: f32, shift: u32| ((v * a + old(shift)).round().min(255.0) as u32) << shift;
        *p = part(255.0, 24) | part(c.0, 16) | part(c.1, 8) | part(c.2, 0);
    }

    fn each(&mut self, f: impl Fn(f32, f32) -> (Colour, f32)) {
        for y in 0..self.h {
            for x in 0..self.w {
                let (c, a) = f(x as f32 + 0.5, y as f32 + 0.5);
                self.blend(x, y, c, a);
            }
        }
    }

    fn text(&mut self, m: &Mask, x: f32, y: f32, c: Colour, a: f32) {
        let (x, y) = (x.round().max(0.0) as usize, y.round().max(0.0) as usize);
        for (i, v) in m.a.iter().enumerate().filter(|v| *v.1 > 0) {
            self.blend(x + i % m.w, y + i / m.w, c, *v as f32 / 255.0 * a);
        }
    }
}

/// The ramp as a closed loop, so that it can flow without a seam.
fn ramp(at: f32) -> Colour {
    let v = at.rem_euclid(1.0) * RAMP.len() as f32;
    let i = v as usize % RAMP.len();
    let (a, b, k) = (RAMP[i], RAMP[(i + 1) % RAMP.len()], v.fract());
    (a.0 + (b.0 - a.0) * k, a.1 + (b.1 - a.1) * k, a.2 + (b.2 - a.2) * k)
}

/// Distance to a box with round corners around a centre; negative inside.
fn round_box(dx: f32, dy: f32, half: (f32, f32), r: f32) -> f32 {
    let (qx, qy) = (dx.abs() - half.0 + r, dy.abs() - half.1 + r);
    qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r
}

/// How much of a pixel lies inside, given its distance to the edge.
fn cover(d: f32) -> f32 {
    (0.5 - d).clamp(0.0, 1.0)
}

/// Where the pointer is after the share `k` of its way: slow, fast, slow, and on
/// a slight arc.
pub fn path(from: Point, to: Point, k: f32) -> Point {
    let k = k.clamp(0.0, 1.0);
    let e = if k < 0.5 { 4.0 * k * k * k } else { 1.0 - (2.0 - 2.0 * k).powi(3) / 2.0 };
    let (dx, dy) = ((to.0 - from.0) as f32, (to.1 - from.1) as f32);
    let bow = (e * std::f32::consts::PI).sin() * 0.05;
    ((from.0 as f32 + dx * e + dy * bow).round() as i32, (from.1 as f32 + dy * e - dx * bow).round() as i32)
}

/// Width of the glow along the edges of the screen.
pub fn edge_width(scale: f32) -> usize {
    (46.0 * scale) as usize
}

/// The part of the glow at `at` of a screen of the given size.
pub fn edge(c: &mut Canvas, at: (usize, usize), screen: (usize, usize), scale: f32, t: f32) {
    let (w, h) = (screen.0 as f32, screen.1 as f32);
    let wide = edge_width(scale) as f32;
    let breath = 0.78 + 0.22 * (t * 1.9).sin();
    // Looked up, because this runs for every pixel of every frame.
    let colours: Vec<Colour> = (0..256).map(|i| ramp(i as f32 / 256.0)).collect();
    let fall: Vec<f32> = (0..=256).map(|i| (1.0 - i as f32 / 256.0).powf(2.6)).collect();
    let line = 2.0 * scale;
    c.px.fill(0);
    for y in 0..c.h {
        for x in 0..c.w {
            let (px, py) = ((at.0 + x) as f32 + 0.5, (at.1 + y) as f32 + 0.5);
            let d = -round_box(px - w / 2.0, py - h / 2.0, (w / 2.0, h / 2.0), 12.0 * scale);
            if d >= wide {
                continue;
            }
            let glow = fall[(d.max(0.0) / wide * 256.0) as usize] * 0.8 * breath;
            let rim = cover(d - line) * 0.95;
            let u = (px / w + py / h) * 0.5 - t * 0.07;
            let col = colours[(u.rem_euclid(1.0) * 256.0) as usize & 255];
            c.blend(x, y, col, glow.max(rim));
        }
    }
}

/// Size of the canvas around the pointer, and where the pointer is on it.
pub fn halo_size(scale: f32, tag: &Mask) -> ((usize, usize), Point) {
    let s = |v: f32| (v * scale) as usize;
    ((s(64.0) + (s(44.0) + tag.w).max(s(64.0)), s(128.0)), (s(64.0) as i32, s(64.0) as i32))
}

/// Light around the pointer, a name tag, and rings that spread from clicks.
/// `rings` holds the progress of each, from 0 to 1.
pub fn halo(scale: f32, t: f32, tag: &Mask, rings: &[f32]) -> Canvas {
    let ((w, h), hot) = halo_size(scale, tag);
    let (cx, cy) = (hot.0 as f32, hot.1 as f32);
    let mut c = Canvas::new(w, h);
    let r = (30.0 + 2.0 * (t * 2.4).sin()) * scale;
    let turn = |x: f32, y: f32| ramp((y - cy).atan2(x - cx) / std::f32::consts::TAU + t * 0.12);
    c.each(|x, y| {
        let d = (x - cx).hypot(y - cy);
        let soft = (1.0 - d / r).max(0.0);
        (turn(x, y), soft * soft * (3.0 - 2.0 * soft) * 0.5)
    });
    for k in rings {
        let (size, thick) = ((8.0 + 50.0 * (1.0 - (1.0 - k).powi(3))) * scale, (4.5 * (1.0 - k) + 0.5) * scale);
        c.each(|x, y| (turn(x, y), cover((((x - cx).hypot(y - cy)) - size).abs() - thick / 2.0) * (1.0 - k)));
    }
    // The tag sits where a hand would be.
    let (tw, th) = (tag.w as f32 + 18.0 * scale, tag.h as f32 + 8.0 * scale);
    let (left, top) = (cx + 17.0 * scale, cy + 20.0 * scale);
    let (mx, my, r) = (left + tw / 2.0, top + th / 2.0, th / 2.0);
    c.each(|x, y| {
        let d = round_box(x - mx, y - my - 2.0 * scale, (tw / 2.0, th / 2.0), r);
        ((0.0, 0.0, 0.0), (1.0 - d.max(0.0) / (7.0 * scale)).max(0.0).powi(2) * 0.35)
    });
    c.each(|x, y| (ramp((x - left) / tw * 0.5 + t * 0.1), cover(round_box(x - mx, y - my, (tw / 2.0, th / 2.0), r))));
    c.text(tag, left + 9.0 * scale, top + 4.0 * scale, WHITE, 1.0);
    c
}

/// What the pill says, as rendered text.
pub struct Labels {
    pub head: Mask,
    pub status: Mask,
    pub key: Mask,
    pub stop: Mask,
}

/// The bar that says who is at work, on what, and how to stop it.
pub fn pill(scale: f32, t: f32, l: &Labels) -> Canvas {
    let s = |v: f32| v * scale;
    let inner = s(38.0)
        + l.head.w as f32
        + s(12.0)
        + l.status.w as f32
        + s(22.0)
        + l.key.w as f32
        + s(12.0)
        + s(7.0)
        + l.stop.w as f32
        + s(18.0);
    let (bw, bh, pad) = (inner, s(44.0), s(26.0));
    let mut c = Canvas::new((bw + 2.0 * pad) as usize, (bh + 2.0 * pad) as usize);
    let (mx, my) = (pad + bw / 2.0, pad + bh / 2.0);
    let (half, r) = ((bw / 2.0, bh / 2.0), bh / 2.0);
    // Shadow, with a little of the glow in it.
    c.each(|x, y| {
        let k = (1.0 - round_box(x - mx, y - my - s(5.0), half, r).max(0.0) / s(20.0)).max(0.0);
        ((0.0, 0.0, 0.0), k * k * 0.42)
    });
    c.each(|x, y| {
        let k = (1.0 - round_box(x - mx, y - my, half, r).max(0.0) / s(14.0)).max(0.0);
        (ramp(x / bw * 0.6 - t * 0.09), k * k * (0.26 + 0.1 * (t * 1.9).sin()))
    });
    c.each(|x, y| (INK, cover(round_box(x - mx, y - my, half, r)) * 0.96));
    c.each(|x, y| {
        let d = round_box(x - mx, y - my, half, r);
        (ramp(x / bw * 0.6 - t * 0.09), cover((d + s(0.8)).abs() - s(0.8)) * 0.95)
    });
    // A small orb that shows it is alive.
    let (ox, oy, or) = (pad + s(22.0), my, s(6.0 + 0.7 * (t * 3.2).sin()));
    c.each(|x, y| {
        let d = (x - ox).hypot(y - oy);
        let glow = (1.0 - (d - or).max(0.0) / s(7.0)).max(0.0);
        (ramp((y - oy).atan2(x - ox) / std::f32::consts::TAU + t * 0.4), cover(d - or).max(glow * glow * 0.4))
    });
    let mid = |m: &Mask| my - m.h as f32 / 2.0;
    let mut x = pad + s(38.0);
    c.text(&l.head, x, mid(&l.head), WHITE, 1.0);
    x += l.head.w as f32 + s(12.0);
    c.text(&l.status, x, mid(&l.status), (190.0, 182.0, 208.0), 1.0);
    x += l.status.w as f32 + s(22.0);
    let (kw, kh) = (l.key.w as f32 + s(12.0), l.key.h as f32 + s(5.0));
    c.each(|px, py| {
        let d = round_box(px - x - kw / 2.0, py - my, (kw / 2.0, kh / 2.0), s(5.0));
        ((74.0, 66.0, 98.0), cover(d))
    });
    c.text(&l.key, x + s(6.0), mid(&l.key), WHITE, 0.95);
    c.text(&l.stop, x + kw + s(7.0), mid(&l.stop), (156.0, 147.0, 176.0), 1.0);
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pointer_arrives() {
        for (a, b) in [((0, 0), (1000, 500)), ((900, 10), (-300, 700)), ((5, 5), (5, 5))] {
            assert_eq!((path(a, b, 0.0), path(a, b, 1.0), path(a, b, 7.0)), (a, b, b));
        }
    }

    #[test]
    fn colours_are_multiplied_by_alpha() {
        let m = Mask { w: 30, h: 12, a: vec![200; 360] };
        let l = Labels { head: m.clone(), status: Mask::default(), key: m.clone(), stop: m.clone() };
        let mut e = Canvas::new(400, 40);
        edge(&mut e, (0, 0), (400, 300), 1.0, 2.0);
        for c in [e, halo(1.5, 1.0, &m, &[0.0, 0.5, 1.0]), pill(1.0, 3.0, &l)] {
            assert!(c.px.iter().any(|p| p >> 24 > 100));
            // Windows shows wrong colours otherwise.
            assert!(c.px.iter().all(|p| (p >> 16 & 0xff).max(p >> 8 & 0xff).max(p & 0xff) <= p >> 24));
        }
    }

    #[test]
    fn the_glow_leaves_the_middle_free() {
        let mut c = Canvas::new(200, 200);
        edge(&mut c, (400, 400), (1000, 1000), 1.0, 0.0);
        assert!(c.px.iter().all(|p| *p == 0));
    }
}

//! Images the analyst pastes into a message.
//!
//! An image is kept as a file, and the message holds a marker such as
//! `[image 3f9a2c1b77de 1280x720]`. Only the request to the provider contains the
//! image itself. So everything that handles messages can go on treating them as
//! text: the queue, goals, history, saved sessions and compaction.

use crate::config::{data_dir, write_atomic};
use anyhow::{Context, Result, bail};
use image::{DynamicImage, ImageDecoder, ImageFormat, ImageReader, Rgb, RgbImage};
use regex::{Captures, Regex};
use sha2::{Digest, Sha256};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Longest side sent. Models scale larger images down themselves, and refuse
/// very large ones.
const MAX_SIDE: u32 = 2048;
/// Above this a PNG becomes a JPEG. Providers stop at 5 MB of base64.
const MAX_PNG: usize = 3 << 20;
const MAX_FILE: u64 = 64 << 20;
/// Tokens to allow for an image until the provider reports the real number.
pub const TOKENS: usize = 1600;

static MARKER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[image ([0-9a-f]{12}) (\d{1,5}x\d{1,5})\]").unwrap());

pub enum Pasted {
    /// The marker of an image that has been kept.
    Image(String),
    Text(String),
}

fn dir() -> PathBuf {
    data_dir().join("images")
}

/// Screenshots are only of use while the model works with them, and can show
/// private things, so they do not stay.
fn screens() -> PathBuf {
    data_dir().join("screens")
}

/// Save a screenshot. Returns its marker.
pub fn keep_screen(i: &RgbImage) -> Result<String> {
    static SWEEP: std::sync::Once = std::sync::Once::new();
    SWEEP.call_once(|| {
        for e in std::fs::read_dir(screens()).into_iter().flatten().flatten() {
            let age = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
            if age.is_some_and(|a| a.as_secs() > 86_400) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    });
    // Small text survives PNG best, but photos and gradients get large.
    save(i, &screens(), 900 << 10)
}

/// Replace the screenshots in a text, and delete the files of those that
/// `kept` does not show as well: a screen that did not change is one file.
pub fn drop_screens(text: &str, kept: &str) -> String {
    let gone = MARKER.replace_all(text, |c: &Captures| {
        for ext in ["png", "jpg"].iter().filter(|_| !kept.contains(&c[1])) {
            let _ = std::fs::remove_file(screens().join(format!("{}.{ext}", &c[1])));
        }
        "[older screenshot removed]"
    });
    gone.into_owned()
}

fn is_picture(p: &Path) -> bool {
    let ext = p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp")
}

/// Whether these are all image files, and there is at least one.
pub fn all_pictures(v: &[PathBuf]) -> bool {
    !v.is_empty() && v.iter().all(|p| is_picture(p) && p.is_file())
}

/// What is on the clipboard: an image, copied image files, or else text.
pub fn from_clipboard() -> Result<Vec<Pasted>> {
    let mut c = arboard::Clipboard::new().context("cannot reach the clipboard")?;
    if let Ok(i) = c.get_image() {
        let (w, h) = (i.width as u32, i.height as u32);
        let i = image::RgbaImage::from_raw(w, h, i.bytes.into_owned()).context("the image on the clipboard is damaged")?;
        return Ok(vec![Pasted::Image(keep(i.into())?)]);
    }
    if let Ok(v) = c.get().file_list()
        && all_pictures(&v)
    {
        return v.iter().map(|p| from_file(p).map(Pasted::Image)).collect();
    }
    match c.get_text() {
        Ok(t) if !t.is_empty() => Ok(vec![Pasted::Text(t)]),
        _ if std::env::var_os("SSH_CONNECTION").is_some() => {
            bail!(
                "no image here: over SSH, Riven sees the clipboard of this computer, not yours. Copy the file over and use /image <path>"
            )
        }
        _ => bail!("there is no image on the clipboard"),
    }
}

pub fn from_file(p: &Path) -> Result<String> {
    let bad = || format!("cannot read {} as an image", p.display());
    if std::fs::metadata(p).with_context(bad)?.len() > MAX_FILE {
        bail!("{} is too large; the limit is {} MB", p.display(), MAX_FILE >> 20);
    }
    let mut d = ImageReader::open(p)?.with_guessed_format()?.into_decoder().with_context(bad)?;
    // Phones store photos sideways and say so in the file.
    let turn = d.orientation().ok();
    let mut i = DynamicImage::from_decoder(d).with_context(bad)?;
    if let Some(t) = turn {
        i.apply_orientation(t);
    }
    keep(i)
}

/// Save an image in a form every provider takes. Returns its marker.
pub fn keep(i: DynamicImage) -> Result<String> {
    if i.width() == 0 || i.height() == 0 {
        bail!("the image is empty");
    }
    let i = if i.width().max(i.height()) > MAX_SIDE {
        i.resize(MAX_SIDE, MAX_SIDE, image::imageops::FilterType::Triangle)
    } else {
        i
    };
    save(&on_white(i), &dir(), MAX_PNG)
}

/// Write an image as PNG, or as JPEG if that is larger than `max`.
fn save(i: &RgbImage, dir: &Path, max: usize) -> Result<String> {
    let encode = |f: ImageFormat| -> Result<Vec<u8>> {
        let mut b = Cursor::new(vec![]);
        i.write_to(&mut b, f).context("cannot encode the image")?;
        Ok(b.into_inner())
    };
    let (mut data, mut ext) = (encode(ImageFormat::Png)?, "png");
    if data.len() > max {
        (data, ext) = (encode(ImageFormat::Jpeg)?, "jpg");
    }
    let id: String = Sha256::digest(&data).iter().take(6).map(|b| format!("{b:02x}")).collect();
    let to = dir.join(format!("{id}.{ext}"));
    if !to.exists() {
        write_atomic(&to, &data)?;
    }
    Ok(format!("[image {id} {}x{}]", i.width(), i.height()))
}

/// Without transparency, which models show as black.
fn on_white(i: DynamicImage) -> RgbImage {
    if !i.color().has_alpha() {
        return i.into_rgb8();
    }
    let i = i.into_rgba8();
    // Some programs copy images with an alpha channel they never filled in.
    let unused = i.pixels().all(|p| p.0[3] == 0);
    RgbImage::from_fn(i.width(), i.height(), |x, y| {
        let [r, g, b, a] = i.get_pixel(x, y).0;
        let a = if unused { 255 } else { a as u32 };
        Rgb([r, g, b].map(|c| ((c as u32 * a + 255 * (255 - a)) / 255) as u8))
    })
}

pub enum Part {
    Text(String),
    /// A `data:` URL.
    Image(String),
}

/// A message as text and images in order. None if there is no image in it.
/// Markers stay in the text, so that the model can refer to them.
pub fn parts(text: &str) -> Option<Vec<Part>> {
    let mut out = vec![];
    let mut from = 0;
    for m in MARKER.captures_iter(text) {
        let Some(url) = load(&m[1]) else { continue };
        let end = m.get(0).unwrap().end();
        out.push(Part::Text(text[from..end].into()));
        out.push(Part::Image(url));
        from = end;
    }
    if out.is_empty() {
        return None;
    }
    // Some providers refuse an empty piece of text.
    if !text[from..].trim().is_empty() {
        out.push(Part::Text(text[from..].into()));
    }
    Some(out)
}

fn load(id: &str) -> Option<String> {
    let from = |dir: PathBuf| {
        [("png", "png"), ("jpg", "jpeg")].iter().find_map(|(ext, mime)| {
            let d = std::fs::read(dir.join(format!("{id}.{ext}"))).ok()?;
            Some(format!("data:image/{mime};base64,{}", crate::tui::base64(&d)))
        })
    };
    from(dir()).or_else(|| from(screens()))
}

pub fn markers(text: &str) -> Vec<String> {
    MARKER.find_iter(text).map(|m| m.as_str().into()).collect()
}

pub fn count(text: &str) -> usize {
    // Most messages have none, and this runs over the whole conversation.
    if text.contains("[image ") { MARKER.find_iter(text).count() } else { 0 }
}

/// For a model that cannot see.
pub fn left_out(text: &str) -> String {
    MARKER.replace_all(text, "[an image belongs here, but this model cannot see images; say so if it matters]").into_owned()
}

/// For people, who have no use for the id.
pub fn tidy(text: &str) -> String {
    MARKER.replace_all(text, |c: &Captures| format!("[image {}]", &c[2])).into_owned()
}

/// Where the marker that ends this text begins.
pub fn marker_before(text: &str) -> Option<usize> {
    let from = text.ends_with(']').then(|| text.rfind("[image "))??;
    MARKER.find(&text[from..]).filter(|m| m.start() == 0 && from + m.end() == text.len()).map(|_| from)
}

/// Length of the marker this text begins with.
pub fn marker_after(text: &str) -> Option<usize> {
    let m = text.starts_with("[image ").then(|| MARKER.find(text))??;
    (m.start() == 0).then(|| m.end())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers() {
        let m = "[image 0123456789ab 12x34]";
        assert_eq!(
            (marker_before(&format!("a {m}")), marker_before("a]"), marker_before(&format!("{m} "))),
            (Some(2), None, None)
        );
        assert_eq!((marker_after(&format!("{m} b")), marker_after("[image x]")), (Some(m.len()), None));
        assert_eq!(tidy(&format!("see {m}!")), "see [image 12x34]!");
        assert_eq!(count(&format!("{m}{m} [image of a cat]")), 2);
        assert!(!left_out(m).contains("0123"));
        // Text that only looks like a marker, as a string in a target might.
        assert!(parts("[image 0123456789ab 12x34]").is_none());
        assert!(parts("[image ../../secret 1x1]").is_none());
    }

    #[test]
    fn transparency_becomes_white() {
        let one = |p: [u8; 4], q: [u8; 4]| {
            let i = image::RgbaImage::from_fn(2, 1, |x, _| image::Rgba(if x == 0 { p } else { q }));
            on_white(i.into()).get_pixel(0, 0).0
        };
        assert_eq!(one([0, 0, 0, 0], [0, 0, 0, 255]), [255; 3]);
        assert_eq!(one([9, 8, 7, 0], [1, 1, 1, 0]), [9, 8, 7], "an alpha channel nobody filled in");
    }
}

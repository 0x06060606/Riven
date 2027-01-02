//! Loading an executable image: sections, symbols, imports and exports.
//!
//! `object` handles section and symbol tables. The parts it does not model
//! (import slots, unwind tables, function starts, hardening flags) are read by
//! hand with bounds-checked accessors, because targets are often malformed on
//! purpose.

use anyhow::{Context, Result, bail};
use object::{Object, ObjectSection, ObjectSymbol, SectionFlags, SectionKind, SymbolKind};
use rayon::prelude::*;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86,
    X64,
    Arm64,
    Other,
}

impl Arch {
    pub fn is_x86(self) -> bool {
        matches!(self, Arch::X86 | Arch::X64)
    }
    pub fn bits(self) -> u32 {
        if self == Arch::X86 { 32 } else { 64 }
    }
    pub fn can_disassemble(self) -> bool {
        self != Arch::Other
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Pe,
    Elf,
    MachO,
    Raw,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Format::Pe => "PE",
            Format::Elf => "ELF",
            Format::MachO => "Mach-O",
            Format::Raw => "raw",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Section {
    pub name: String,
    pub va: u64,
    pub vsize: u64,
    pub off: usize,
    pub fsize: usize,
    pub r: bool,
    pub w: bool,
    pub x: bool,
    pub entropy: f32,
}

impl Section {
    pub fn contains(&self, va: u64) -> bool {
        va.checked_sub(self.va).is_some_and(|d| d < self.vsize.max(self.fsize as u64))
    }
    pub fn perms(&self) -> String {
        [(self.r, 'r'), (self.w, 'w'), (self.x, 'x')].iter().map(|(on, c)| if *on { *c } else { '-' }).collect()
    }

    /// Exclusive end of the mapped range, or None if `va + vsize` wraps.
    pub fn va_end(&self) -> Option<u64> {
        self.va.checked_add(self.vsize)
    }

    /// File-backed bytes of this section. None if `off + fsize` wraps or the
    /// range is not inside `data`.
    pub fn file_bytes<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        data.get(self.off..self.off.checked_add(self.fsize)?)
    }
}

/// `base + i * stride`, or None if that overflows.
fn slot(base: usize, i: usize, stride: usize) -> Option<usize> {
    i.checked_mul(stride)?.checked_add(base)
}

fn slot64(base: u64, i: u64, stride: u64) -> Option<u64> {
    i.checked_mul(stride)?.checked_add(base)
}

/// Mapped size that still fits after `va`. A crafted header can claim a range
/// that wraps the address space; walking that panics on `va + vsize` in debug.
fn fit_vsize(va: u64, size: u64) -> u64 {
    va.checked_add(size).map_or(u64::MAX - va, |_| size)
}

/// File range that stays inside `len` without wrapping.
fn fit_file(off: usize, size: usize, len: usize) -> (usize, usize) {
    let off = off.min(len);
    (off, size.min(len - off))
}

#[derive(Clone, Debug)]
pub struct Symbol {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub is_func: bool,
}

#[derive(Clone, Debug)]
pub struct Import {
    pub lib: String,
    pub name: String,
    /// The name before demangling, which is what links modules together.
    pub raw: String,
    /// Address of the IAT or GOT slot the loader fills in; 0 when unknown.
    pub slot: u64,
}

/// Memory left for names. Tables in a crafted file can point at the same text
/// over and over, so that a few kilobytes would unfold into gigabytes.
#[derive(Default)]
struct Room(usize);

impl Room {
    /// Far more than honest tables need, which hold most names only once.
    fn of(file: usize) -> Room {
        Room((64 << 20) + file.saturating_mul(8))
    }

    /// Whether there is room for one more entry with this much text.
    fn take(&mut self, text: usize) -> bool {
        let cost = text + 128;
        let ok = cost <= self.0;
        self.0 = if ok { self.0 - cost } else { 0 };
        ok
    }
}

pub struct Image {
    room: Room,
    pub path: PathBuf,
    pub data: Vec<u8>,
    pub format: Format,
    pub arch: Arch,
    pub arch_name: String,
    /// A short description such as `PE x64 DLL` or `Android package (zip)`.
    pub kind: String,
    pub big_endian: bool,
    pub base: u64,
    pub entry: Option<u64>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub imports: Vec<Import>,
    pub exports: Vec<(String, u64)>,
    /// Names of `exports` before demangling, in the same order.
    pub export_raw: Vec<String>,
    pub libs: Vec<String>,
    /// Function extents from unwind tables: (start, end). `end` 0 = unknown.
    pub unwind: Vec<(u64, u64)>,
    /// Code addresses of import stubs that are known without disassembly.
    pub stubs: Vec<(u64, String)>,
    /// Pointers the dynamic loader writes: slot -> target.
    pub relative: Vec<(u64, u64)>,
    pub hardening: Vec<(String, bool)>,
    pub facts: Vec<(String, String)>,
    pub sha256: String,
}

/// Bounds-checked reads in the file's own byte order.
#[derive(Clone, Copy)]
pub struct Rd<'a> {
    pub d: &'a [u8],
    pub be: bool,
}

impl<'a> Rd<'a> {
    fn arr<const N: usize>(&self, o: usize) -> Option<[u8; N]> {
        self.d.get(o..o.checked_add(N)?)?.try_into().ok()
    }
    pub fn u16(&self, o: usize) -> Option<u16> {
        let a = self.arr(o)?;
        Some(if self.be { u16::from_be_bytes(a) } else { u16::from_le_bytes(a) })
    }
    pub fn u32(&self, o: usize) -> Option<u32> {
        let a = self.arr(o)?;
        Some(if self.be { u32::from_be_bytes(a) } else { u32::from_le_bytes(a) })
    }
    pub fn u64(&self, o: usize) -> Option<u64> {
        let a = self.arr(o)?;
        Some(if self.be { u64::from_be_bytes(a) } else { u64::from_le_bytes(a) })
    }
    pub fn cstr(&self, o: usize) -> Option<String> {
        let s = self.d.get(o..)?;
        let n = s.iter().take(4096).position(|b| *b == 0)?;
        Some(String::from_utf8_lossy(&s[..n]).into_owned())
    }

    /// File-backed span of a table that claims `size` bytes at `off`, cut at
    /// EOF. Section sizes in a crafted file can be anything; walking them as
    /// claimed would not finish.
    fn span(&self, off: u64, size: u64) -> Option<(usize, usize)> {
        let off = usize::try_from(off).ok().filter(|o| *o < self.d.len())?;
        let size = usize::try_from(size).unwrap_or(usize::MAX).min(self.d.len() - off);
        Some((off, size))
    }
}

pub fn entropy(d: &[u8]) -> f32 {
    if d.is_empty() {
        return 0.0;
    }
    let mut h = [0u32; 256];
    for b in d {
        h[*b as usize] += 1;
    }
    let n = d.len() as f32;
    h.iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f32 / n;
            -p * p.log2()
        })
        .sum::<f32>()
        .max(0.0)
}

pub fn demangle(name: &str) -> String {
    if let Ok(d) = rustc_demangle::try_demangle(name) {
        return format!("{d:#}");
    }
    if name.starts_with('?') {
        let flags = msvc_demangler::DemangleFlags::NAME_ONLY;
        if let Ok(d) = msvc_demangler::demangle(name, flags) {
            return d;
        }
    }
    let trimmed = name.strip_prefix('_').filter(|n| n.starts_with("_Z")).unwrap_or(name);
    if trimmed.starts_with("_Z")
        && let Ok(s) = cpp_demangle::Symbol::new(trimmed)
        && let Ok(d) = s.demangle()
    {
        return d;
    }
    name.to_string()
}

impl Image {
    pub fn load(path: &Path) -> Result<Image> {
        let meta = std::fs::metadata(path).with_context(|| format!("cannot open {}", path.display()))?;
        if !meta.is_file() {
            bail!("{} is not a file", path.display());
        }
        let data = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        if data.is_empty() {
            bail!("{} is empty", path.display());
        }
        let full = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        Self::from_bytes(full, data)
    }

    pub fn from_bytes(path: PathBuf, mut data: Vec<u8>) -> Result<Image> {
        use sha2::Digest;
        let sha256: String = sha2::Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
        let mut facts = Vec::new();
        if let Some((slice, note)) = pick_fat_slice(&data) {
            data = data[slice].to_vec();
            facts.push(("universal".into(), note));
        }
        let mut img = Image {
            room: Room::of(data.len()),
            path,
            data: Vec::new(),
            format: Format::Raw,
            arch: Arch::Other,
            arch_name: "unknown".into(),
            kind: sniff(&data).into(),
            big_endian: false,
            base: 0,
            entry: None,
            sections: vec![],
            symbols: vec![],
            imports: vec![],
            exports: vec![],
            export_raw: vec![],
            libs: vec![],
            unwind: vec![],
            stubs: vec![],
            relative: vec![],
            hardening: vec![],
            facts,
            sha256,
        };
        // A file whose headers `object` rejects is still worth a hex view and strings.
        let relocated = match object::File::parse(&*data) {
            Ok(f) => img.fill(&f, &data),
            Err(e) => {
                if data.starts_with(b"MZ") || data.starts_with(b"\x7fELF") {
                    img.facts.push(("parse error".into(), format!("{e}; treated as raw bytes")));
                }
                None
            }
        };
        img.data = relocated.unwrap_or(data);
        if img.sections.is_empty() {
            img.sections.push(Section {
                name: "file".into(),
                va: 0,
                vsize: img.data.len() as u64,
                off: 0,
                fsize: img.data.len(),
                r: true,
                w: false,
                x: false,
                entropy: 0.0,
            });
        }
        let d = &img.data;
        img.sections.par_iter_mut().for_each(|s| s.entropy = s.file_bytes(d).map(entropy).unwrap_or(0.0));
        Ok(img)
    }

    fn fill(&mut self, f: &object::File, data: &[u8]) -> Option<Vec<u8>> {
        use object::Architecture as A;
        self.format = match f.format() {
            object::BinaryFormat::Pe | object::BinaryFormat::Coff => Format::Pe,
            object::BinaryFormat::Elf => Format::Elf,
            object::BinaryFormat::MachO => Format::MachO,
            _ => return None,
        };
        self.arch = match f.architecture() {
            A::I386 => Arch::X86,
            A::X86_64 | A::X86_64_X32 => Arch::X64,
            A::Aarch64 | A::Aarch64_Ilp32 => Arch::Arm64,
            _ => Arch::Other,
        };
        self.arch_name = match self.arch {
            Arch::X86 => "x86".into(),
            Arch::X64 => "x64".into(),
            Arch::Arm64 => "arm64".into(),
            Arch::Other => format!("{:?}", f.architecture()).to_lowercase(),
        };
        self.big_endian = !f.is_little_endian();
        let relocatable = f.kind() == object::ObjectKind::Relocatable;

        // Relocatable files have no addresses, so give each section its own.
        let mut next = 0x10000u64;
        let mut section_base: HashMap<usize, u64> = HashMap::new();
        for s in f.sections() {
            let (off, fsize) = s.file_range().unwrap_or((0, 0));
            let off = usize::try_from(off).unwrap_or(data.len()).min(data.len());
            let fsize = usize::try_from(fsize).unwrap_or(usize::MAX);
            let (off, fsize) = fit_file(off, fsize, data.len());
            let (r, w, x) = match s.flags() {
                SectionFlags::Coff { characteristics: c, .. } => {
                    let c = c.0;
                    (c & 0x4000_0000 != 0, c & 0x8000_0000 != 0, c & 0x2000_0020 != 0)
                }
                SectionFlags::Elf { sh_flags, .. } => {
                    let fl = sh_flags.0;
                    if fl & 2 == 0 {
                        continue; // not mapped at run time
                    }
                    (true, fl & 1 != 0, fl & 4 != 0)
                }
                _ => {
                    let seg = s.segment_name().ok().flatten().unwrap_or("");
                    (true, seg.starts_with("__DATA"), s.kind() == SectionKind::Text)
                }
            };
            let va = if relocatable {
                let align = s.align().max(16);
                next = next.div_ceil(align).saturating_mul(align);
                let v = next;
                next = next.saturating_add(s.size().max(1));
                section_base.insert(s.index().0, v);
                v
            } else {
                s.address()
            };
            let mut name = s.name().unwrap_or("?").to_string();
            if self.format == Format::MachO
                && let Ok(Some(seg)) = s.segment_name()
            {
                name = format!("{seg},{name}");
            }
            // On disk a PE section is padded; only the mapped part has addresses.
            let vsize = if self.format == Format::Pe && !relocatable { s.size().max(1) } else { s.size() };
            let vsize = fit_vsize(va, vsize);
            let fsize = if vsize > 0 { fsize.min(usize::try_from(vsize).unwrap_or(usize::MAX)) } else { fsize };
            self.sections.push(Section { name, va, vsize, off, fsize, r, w, x, entropy: 0.0 });
        }
        self.sections.sort_by_key(|s| s.va);

        let rd = Rd { d: data, be: self.big_endian };
        let mut out = None;
        if relocatable {
            self.kind = format!("{} {} object", self.format.name(), self.arch_name);
            out = self.link_object(f, data, &section_base, next);
        } else {
            self.base = f.relative_address_base();
            self.entry = Some(f.entry()).filter(|e| *e != 0 && *e != self.base);
            self.read_symbols(f);
            match self.format {
                Format::Pe => self.read_pe(rd),
                Format::Elf => self.read_elf(f, rd),
                Format::MachO => self.read_macho(rd),
                Format::Raw => {}
            }
        }
        if self.room.0 == 0 {
            self.facts.push(("names".into(), "cut short: the tables repeat far too much text to be genuine".into()));
        }
        self.symbols.par_iter_mut().for_each(|s| s.name = demangle(&s.name));
        self.export_raw = self.exports.iter().map(|e| e.0.clone()).collect();
        self.exports.par_iter_mut().for_each(|e| e.0 = demangle(&e.0));
        self.imports.par_iter_mut().for_each(|i| {
            let name = demangle(&i.name);
            i.raw = std::mem::replace(&mut i.name, name);
        });
        self.stubs.par_iter_mut().for_each(|s| s.1 = demangle(&s.1));
        out
    }

    fn read_symbols(&mut self, f: &object::File) {
        for s in f.symbols().chain(f.dynamic_symbols()) {
            if s.is_undefined() || s.address() == 0 {
                continue;
            }
            let Ok(name) = s.name() else { continue };
            // `$x`/`$d` are ARM mapping symbols, not names.
            if name.is_empty() || name.starts_with('$') || name.starts_with("ltmp") {
                continue;
            }
            let is_func = match s.kind() {
                SymbolKind::Text => true,
                SymbolKind::Data | SymbolKind::Unknown | SymbolKind::Label => false,
                _ => continue,
            };
            if !self.room.take(name.len()) {
                break;
            }
            let name = if self.format == Format::MachO { name.strip_prefix('_').unwrap_or(name) } else { name };
            self.symbols.push(Symbol { name: name.into(), addr: s.address(), size: s.size(), is_func });
        }
        if let Ok(ex) = f.exports() {
            for e in ex.flatten() {
                let object::ExportTarget::Address { address: addr } = e.target() else { continue };
                let len = if let object::read::NameOrOrdinal::Name(n) = e.name() { n.len() } else { 0 };
                if !self.room.take(len) {
                    break;
                }
                let name = match e.name() {
                    object::read::NameOrOrdinal::Name(n) => String::from_utf8_lossy(n).into_owned(),
                    object::read::NameOrOrdinal::Ordinal(o) => format!("ordinal_{o}"),
                };
                let name = if self.format == Format::MachO { name.strip_prefix('_').unwrap_or(&name) } else { &name };
                self.exports.push((name.to_string(), addr));
            }
        }
    }

    // ---- PE ----------------------------------------------------------------

    fn read_pe(&mut self, rd: Rd) {
        let Some(pe) = rd.u32(0x3c).map(|v| v as usize) else { return };
        let Some(opt) = pe.checked_add(24) else { return };
        let plus = rd.u16(opt) == Some(0x20b);
        let chars = pe.checked_add(22).and_then(|o| rd.u16(o)).unwrap_or(0);
        let dllchars = opt.checked_add(70).and_then(|o| rd.u16(o)).unwrap_or(0);
        let subsystem = opt.checked_add(68).and_then(|o| rd.u16(o)).unwrap_or(0);
        let ndirs = opt.checked_add(if plus { 108 } else { 92 }).and_then(|o| rd.u32(o)).unwrap_or(0) as usize;
        let Some(dirs) = opt.checked_add(if plus { 112 } else { 96 }) else { return };
        let dir = |i: usize| -> Option<(u32, u32)> {
            if i >= ndirs {
                return None;
            }
            let e = slot(dirs, i, 8)?;
            let rva = rd.u32(e)?;
            (rva != 0).then_some((rva, rd.u32(e.checked_add(4)?)?))
        };
        let what = if chars & 0x2000 != 0 {
            "DLL"
        } else {
            match subsystem {
                1 => "driver",
                2 => "GUI executable",
                3 => "console executable",
                10..=13 => "EFI image",
                _ => "executable",
            }
        };
        let net = if dir(14).is_some() { " (.NET)" } else { "" };
        self.kind = format!("PE {} {what}{net}", self.arch_name);
        self.hardening = vec![
            ("ASLR".into(), dllchars & 0x40 != 0),
            ("High-entropy VA".into(), dllchars & 0x20 != 0),
            ("DEP/NX".into(), dllchars & 0x100 != 0),
            ("CFG".into(), dllchars & 0x4000 != 0),
            ("Signed".into(), dir(4).is_some_and(|d| d.1 > 0)),
        ];

        let ptr = if plus { 8 } else { 4 };
        let ordinal_bit = if plus { 1u64 << 63 } else { 1u64 << 31 };
        let base = self.base;
        let off = |rva: u64| self.va_to_off_in(rd.d.len(), base.wrapping_add(rva));
        let mut imports = Vec::new();
        let mut libs = Vec::new();
        let mut room = Room(self.room.0);
        let mut walk = |lib: String, ilt: u64, iat: u64| {
            for i in 0..20_000u64 {
                let Some(o) = slot64(ilt, i, ptr as u64).and_then(off) else { break };
                let v = if plus { rd.u64(o) } else { rd.u32(o).map(u64::from) };
                let Some(v) = v.filter(|v| *v != 0) else { break };
                let name = if v & ordinal_bit != 0 {
                    format!("{}#{}", lib.trim_end_matches(".dll"), v & 0xffff)
                } else {
                    match off(v & 0x7fff_ffff).and_then(|o| o.checked_add(2).and_then(|n| rd.cstr(n))) {
                        Some(n) if !n.is_empty() => n,
                        _ => break,
                    }
                };
                if !room.take(lib.len() + name.len()) {
                    break;
                }
                let slot = slot64(iat, i, ptr as u64).map_or(0, |a| base.wrapping_add(a));
                imports.push(Import { lib: lib.clone(), name, raw: String::new(), slot });
            }
        };
        if let Some((rva, _)) = dir(1) {
            for i in 0..4096u64 {
                let Some(o) = slot64(rva as u64, i, 20).and_then(off) else { break };
                let (Some(ilt), Some(nm), Some(iat)) =
                    (rd.u32(o), o.checked_add(12).and_then(|p| rd.u32(p)), o.checked_add(16).and_then(|p| rd.u32(p)))
                else {
                    break;
                };
                if nm == 0 || iat == 0 {
                    break;
                }
                let lib = off(nm as u64).and_then(|o| rd.cstr(o)).unwrap_or_default();
                libs.push(lib.clone());
                walk(lib, if ilt != 0 { ilt } else { iat } as u64, iat as u64);
            }
        }
        if let Some((rva, _)) = dir(13) {
            for i in 0..4096u64 {
                let Some(o) = slot64(rva as u64, i, 32).and_then(off) else { break };
                let (Some(attr), Some(nm), Some(iat), Some(int)) = (
                    rd.u32(o),
                    o.checked_add(4).and_then(|p| rd.u32(p)),
                    o.checked_add(12).and_then(|p| rd.u32(p)),
                    o.checked_add(16).and_then(|p| rd.u32(p)),
                ) else {
                    break;
                };
                if nm == 0 || attr & 1 == 0 {
                    break;
                }
                let lib = off(nm as u64).and_then(|o| rd.cstr(o)).unwrap_or_default();
                libs.push(format!("{lib} (delay)"));
                walk(lib, int as u64, iat as u64);
            }
        }

        let mut unwind = Vec::new();
        if let Some((rva, size)) = dir(3)
            && let Some(o) = off(rva as u64)
        {
            match self.arch {
                Arch::X64 => {
                    for i in 0..(size as usize / 12) {
                        let Some(e) = slot(o, i, 12) else { break };
                        let (Some(s), Some(end), Some(u)) =
                            (rd.u32(e), e.checked_add(4).and_then(|p| rd.u32(p)), e.checked_add(8).and_then(|p| rd.u32(p)))
                        else {
                            break;
                        };
                        if s == 0 {
                            break;
                        }
                        // Chained entries describe a fragment, not a new function.
                        let flags = off(u as u64 & !1).and_then(|o| rd.d.get(o)).map_or(0, |b| b >> 3);
                        if u & 1 == 0 && flags & 4 == 0 {
                            let (Some(lo), Some(hi)) = (base.checked_add(s as u64), base.checked_add(end as u64)) else {
                                continue;
                            };
                            unwind.push((lo, hi));
                        }
                    }
                }
                Arch::Arm64 => {
                    for i in 0..(size as usize / 8) {
                        let Some(e) = slot(o, i, 8) else { break };
                        let (Some(s), Some(u)) = (rd.u32(e), e.checked_add(4).and_then(|p| rd.u32(p))) else { break };
                        if s == 0 {
                            break;
                        }
                        let words = if u & 3 != 0 {
                            (u >> 2) & 0x7ff
                        } else {
                            off(u as u64).and_then(|o| rd.u32(o)).unwrap_or(0) & 0x3ffff
                        };
                        let Some(lo) = base.checked_add(s as u64) else { continue };
                        let Some(span) = (words as u64).checked_mul(4) else { continue };
                        let Some(hi) = lo.checked_add(span) else { continue };
                        unwind.push((lo, hi));
                    }
                }
                _ => {}
            }
        }
        let mut pdb = None;
        let mut reproducible = false;
        if let Some((rva, size)) = dir(6)
            && let Some(o) = off(rva as u64)
        {
            for i in 0..(size as usize / 28).min(64) {
                let Some(e) = slot(o, i, 28) else { break };
                reproducible |= e.checked_add(12).and_then(|p| rd.u32(p)) == Some(16);
                if e.checked_add(12).and_then(|p| rd.u32(p)) == Some(2)
                    && let Some(raw) = e.checked_add(24).and_then(|p| rd.u32(p))
                    && let Some(raw) = usize::try_from(raw).ok()
                    && raw.checked_add(4).and_then(|n| rd.d.get(raw..n)) == Some(b"RSDS")
                {
                    pdb = raw.checked_add(24).and_then(|n| rd.cstr(n));
                }
            }
        }
        if let Some(ts) = pe.checked_add(8).and_then(|o| rd.u32(o)) {
            let what = if reproducible { "a build hash, not a date".into() } else { utc(ts as i64) };
            self.facts.push(("timestamp".into(), format!("{ts:#010x} ({what})")));
        }
        let table = opt.checked_add(pe.checked_add(20).and_then(|o| rd.u16(o)).unwrap_or(0) as usize).unwrap_or(opt);
        let nsec = pe.checked_add(6).and_then(|o| rd.u16(o)).unwrap_or(0) as usize;
        let end = (0..nsec)
            .filter_map(|i| {
                let e = slot(table, i, 40)?;
                let raw = e.checked_add(20).and_then(|p| rd.u32(p))? as usize;
                let sz = e.checked_add(16).and_then(|p| rd.u32(p))? as usize;
                raw.checked_add(sz)
            })
            .max()
            .unwrap_or(0);
        let cert = dir(4).map_or(0, |d| d.1 as usize);
        let overlay = rd.d.len().saturating_sub(end).saturating_sub(cert);
        self.room = room;
        self.imports = imports;
        self.libs = libs;
        self.unwind = unwind;
        if let Some(p) = pdb {
            self.facts.push(("pdb".into(), p));
        }
        if overlay > 1024 {
            self.facts.push(("overlay".into(), format!("{overlay} bytes after the last section")));
        }
    }

    // ---- ELF ---------------------------------------------------------------

    fn read_elf(&mut self, f: &object::File, rd: Rd) {
        let is64 = f.is_64();
        let (phoff, phsz, phn) = if is64 {
            (rd.u64(32).unwrap_or(0) as usize, rd.u16(54), rd.u16(56))
        } else {
            (rd.u32(28).unwrap_or(0) as usize, rd.u16(42), rd.u16(44))
        };
        let (mut nx, mut relro, mut interp, mut eh_hdr) = (false, false, None, None);
        let mut loads = Vec::new();
        let u32_at = |p: usize, d: usize| p.checked_add(d).and_then(|o| rd.u32(o));
        let u64_at = |p: usize, d: usize| p.checked_add(d).and_then(|o| rd.u64(o));
        for i in 0..phn.unwrap_or(0) as usize {
            let Some(p) = slot(phoff, i, phsz.unwrap_or(0) as usize) else { break };
            let Some(ty) = rd.u32(p) else { break };
            let (flags, off, va, fsz, msz) = if is64 {
                (u32_at(p, 4), u64_at(p, 8), u64_at(p, 16), u64_at(p, 32), u64_at(p, 40))
            } else {
                (
                    u32_at(p, 24),
                    u32_at(p, 4).map(u64::from),
                    u32_at(p, 8).map(u64::from),
                    u32_at(p, 16).map(u64::from),
                    u32_at(p, 20).map(u64::from),
                )
            };
            let (Some(flags), Some(off), Some(va), Some(fsz), Some(msz)) = (flags, off, va, fsz, msz) else { break };
            let file_off = usize::try_from(off).unwrap_or(usize::MAX);
            match ty {
                1 => loads.push((flags, file_off, va, usize::try_from(fsz).unwrap_or(usize::MAX), msz)),
                3 => interp = rd.cstr(file_off),
                0x6474_e550 => eh_hdr = Some((file_off, va)),
                0x6474_e551 => nx = flags & 1 == 0,
                0x6474_e552 => relro = true,
                _ => {}
            }
        }
        // Packed and embedded ELFs often have no section headers.
        if !self.sections.iter().any(|s| s.x) {
            self.sections.clear();
            for (i, (fl, off, va, fsz, msz)) in loads.iter().enumerate() {
                let (off, fsize) = fit_file(*off, *fsz, rd.d.len());
                self.sections.push(Section {
                    name: format!("LOAD{i}"),
                    va: *va,
                    vsize: fit_vsize(*va, *msz),
                    off,
                    fsize,
                    r: fl & 4 != 0,
                    w: fl & 2 != 0,
                    x: fl & 1 != 0,
                    entropy: 0.0,
                });
            }
        }
        let e_type = rd.u16(16).unwrap_or(0);
        let what = match (e_type, interp.is_some()) {
            (2, _) => "executable",
            (3, true) => "PIE executable",
            (3, false) if self.dynamic_pie(f, rd) => "static PIE executable",
            (3, false) => "shared object",
            (4, _) => "core dump",
            _ => "image",
        };
        self.kind = format!("ELF {} {what}", self.arch_name);
        if let Ok(im) = f.imports() {
            for i in im.flatten() {
                let Some(name) = i.name().into_name() else { continue };
                if !self.room.take(name.len() + i.library().len()) {
                    break;
                }
                let name = String::from_utf8_lossy(name).into_owned();
                let lib = String::from_utf8_lossy(i.library()).into_owned();
                self.imports.push(Import { lib, name, raw: String::new(), slot: 0 });
            }
        }
        let mut slots: HashMap<String, u64> = HashMap::new();
        if let (Some(rels), Some(tab)) = (f.dynamic_relocations(), f.dynamic_symbol_table()) {
            use object::ObjectSymbolTable;
            for (addr, r) in rels {
                let object::RelocationFlags::Elf { r_type } = r.flags() else { continue };
                let t = r_type.0;
                let relative = matches!((self.arch, t), (Arch::X64 | Arch::X86, 8) | (Arch::Arm64, 1027));
                if relative {
                    let add = if r.has_implicit_addend() {
                        self.va_to_off_in(rd.d.len(), addr).and_then(|o| rd.u32(o)).unwrap_or(0) as u64
                    } else {
                        r.addend() as u64
                    };
                    self.relative.push((addr, add));
                } else if let object::RelocationTarget::Symbol(ix) = r.target()
                    && let Ok(sym) = tab.symbol_by_index(ix)
                    && let Ok(name) = sym.name()
                {
                    if sym.is_undefined() {
                        slots.insert(name.to_string(), addr);
                    } else {
                        self.relative.push((addr, sym.address().wrapping_add(r.addend() as u64)));
                    }
                }
            }
        }
        for i in &mut self.imports {
            i.slot = slots.get(&i.name).copied().unwrap_or(0);
        }
        if let Some((off, va)) = eh_hdr {
            self.unwind = eh_frame_hdr(rd, off, va).unwrap_or_default();
        }
        if let Some(d) = f.section_by_name(".dynamic")
            && let Some((off, size)) = d.file_range()
            && let Some((off, size)) = rd.span(off, size)
            && let Some(so) = f.section_by_name(".dynstr").and_then(|s| s.file_range())
        {
            let step = if is64 { 16 } else { 8 };
            for i in 0..(size / step) {
                let Some(o) = slot(off, i, step) else { break };
                let (t, v) = if is64 {
                    (rd.u64(o), o.checked_add(8).and_then(|p| rd.u64(p)))
                } else {
                    (rd.u32(o).map(u64::from), o.checked_add(4).and_then(|p| rd.u32(p)).map(u64::from))
                };
                match (t, v) {
                    (Some(1), Some(v)) => {
                        let Some(at) =
                            usize::try_from(so.0).ok().and_then(|b| usize::try_from(v).ok().and_then(|v| b.checked_add(v)))
                        else {
                            continue;
                        };
                        self.libs.extend(rd.cstr(at));
                    }
                    (Some(0), _) | (None, _) => break,
                    _ => {}
                }
            }
        }
        let has = |n: &str| self.imports.iter().any(|i| i.name == n) || self.symbols.iter().any(|s| s.name == n);
        self.hardening = vec![
            ("PIE".into(), e_type == 3),
            ("NX".into(), nx),
            ("RELRO".into(), relro),
            ("Stack canary".into(), has("__stack_chk_fail")),
            ("Fortify".into(), self.imports.iter().any(|i| i.name.ends_with("_chk") && i.name != "__stack_chk_fail")),
        ];
        if let Some(i) = interp {
            self.facts.push(("interpreter".into(), i));
        }
        if let Ok(Some(id)) = f.build_id() {
            self.facts.push(("build id".into(), id.iter().map(|b| format!("{b:02x}")).collect()));
        }
        let stripped = f.symbols().next().is_none();
        self.facts.push(("symbols".into(), if stripped { "stripped" } else { "present" }.into()));
    }

    /// `DF_1_PIE` tells a static PIE from a shared library.
    fn dynamic_pie(&self, f: &object::File, rd: Rd) -> bool {
        let Some((off, size)) = f.section_by_name(".dynamic").and_then(|d| d.file_range()) else { return false };
        let Some((off, size)) = rd.span(off, size) else { return false };
        (0..size / 8).any(|i| {
            let Some(o) = slot(off, i, 8) else { return false };
            if f.is_64() {
                rd.u64(o) == Some(0x6fff_fffb) && o.checked_add(8).and_then(|p| rd.u64(p)).unwrap_or(0) & 0x0800_0000 != 0
            } else {
                rd.u32(o) == Some(0x6fff_fffb) && o.checked_add(4).and_then(|p| rd.u32(p)).unwrap_or(0) & 0x0800_0000 != 0
            }
        })
    }

    /// Lay out a relocatable object and apply its relocations in a copy, so calls
    /// and data references resolve the way they would after linking.
    fn link_object(&mut self, f: &object::File, data: &[u8], bases: &HashMap<usize, u64>, extern_base: u64) -> Option<Vec<u8>> {
        let mut out = data.to_vec();
        let mut sym_va: HashMap<usize, u64> = HashMap::new();
        let mut next = extern_base.next_multiple_of(0x1000);
        let extern_start = next;
        for s in f.symbols() {
            let name = s.name().unwrap_or("");
            if !self.room.take(name.len()) {
                break;
            }
            let name = name.to_string();
            let va = match s.section_index().and_then(|i| bases.get(&i.0)) {
                Some(b) => {
                    let sec = s.section_index().and_then(|i| f.section_by_index(i).ok());
                    let Some(va) = b.checked_add(s.address().wrapping_sub(sec.map_or(0, |x| x.address()))) else { continue };
                    va
                }
                None if s.is_undefined() && !name.is_empty() => {
                    let v = next;
                    let Some(n) = next.checked_add(16) else { continue };
                    next = n;
                    self.imports.push(Import { lib: "extern".into(), name: name.clone(), raw: String::new(), slot: v });
                    v
                }
                None => continue,
            };
            sym_va.insert(s.index().0, va);
            if !name.is_empty() && !s.is_undefined() && matches!(s.kind(), SymbolKind::Text | SymbolKind::Data) {
                self.symbols.push(Symbol { name, addr: va, size: s.size(), is_func: s.kind() == SymbolKind::Text });
            }
        }
        let mut skipped = 0usize;
        for s in f.sections() {
            let (Some(base), Some((off, _))) = (bases.get(&s.index().0), s.file_range()) else { continue };
            for (o, r) in s.relocations() {
                let target = match r.target() {
                    object::RelocationTarget::Symbol(i) => sym_va.get(&i.0).copied(),
                    object::RelocationTarget::Section(i) => bases.get(&i.0).copied(),
                    _ => None,
                };
                let Some(at) = off.checked_add(o).and_then(|n| usize::try_from(n).ok()) else { continue };
                let (Some(t), Some(field)) = (target, at.checked_add(4).and_then(|n| out.get_mut(at..n))) else { continue };
                let field: &mut [u8; 4] = field.try_into().unwrap();
                let old = u32::from_le_bytes(*field);
                let addend = if r.has_implicit_addend() { old as i32 as i64 } else { r.addend() };
                let p = base + o;
                use object::RelocationKind as K;
                match (r.kind(), r.size(), self.arch) {
                    (K::Relative | K::PltRelative, 32, Arch::X64 | Arch::X86) => {
                        // `object` folds COFF's implicit -4 into the addend.
                        let a = if r.has_implicit_addend() { r.addend() + addend } else { addend };
                        *field = ((t as i64 + a - p as i64) as u32).to_le_bytes();
                    }
                    (K::Absolute, 32, _) => *field = ((t as i64 + addend) as u32).to_le_bytes(),
                    (K::Absolute, 64, _) => {
                        let v = (t as i64 + addend) as u64;
                        if let Some(q) = at.checked_add(8).and_then(|n| out.get_mut(at..n)) {
                            q.copy_from_slice(&v.to_le_bytes());
                        }
                    }
                    (K::Relative | K::PltRelative, 26, Arch::Arm64) => {
                        let d = ((t as i64 + r.addend() - p as i64) >> 2) as u32 & 0x03ff_ffff;
                        *field = (old & 0xfc00_0000 | d).to_le_bytes();
                    }
                    _ => skipped += 1,
                }
            }
        }
        if next > extern_start {
            self.sections.push(Section {
                name: "extern".into(),
                va: extern_start,
                vsize: next - extern_start,
                off: 0,
                fsize: 0,
                r: true,
                w: false,
                x: false,
                entropy: 0.0,
            });
        }
        self.facts.push(("layout".into(), "object file: addresses are synthetic, relocations applied".into()));
        if skipped > 0 {
            self.facts.push(("relocations".into(), format!("{skipped} of unsupported types left as is")));
        }
        Some(out)
    }

    // ---- Mach-O ------------------------------------------------------------

    fn read_macho(&mut self, rd: Rd) {
        let is64 = matches!(rd.u32(0), Some(0xfeed_facf));
        let ncmds = rd.u32(16).unwrap_or(0);
        let ftype = rd.u32(12).unwrap_or(0);
        let flags = rd.u32(24).unwrap_or(0);
        let what = match ftype {
            2 => "executable",
            6 => "dylib",
            8 => "bundle",
            11 => "kext",
            _ => "image",
        };
        self.kind = format!("Mach-O {} {what}", self.arch_name);
        let mut o = if is64 { 32 } else { 28 };
        let (mut symtab, mut indirect, mut starts, mut signed, mut main) = (None, None, None, false, None);
        let mut ptr_sections = Vec::new();
        let mut segments = Vec::new();
        let mut rebase = None;
        for _ in 0..ncmds.min(4096) {
            let (Some(cmd), Some(size)) = (rd.u32(o), o.checked_add(4).and_then(|p| rd.u32(p))) else { break };
            if size < 8 {
                break;
            }
            let u = |i: usize| o.checked_add(i).and_then(|p| rd.u32(p)).unwrap_or(0) as usize;
            match cmd & 0x7fff_ffff {
                0x02 => symtab = Some((u(8), u(12), u(16))),
                0x0b => indirect = Some((u(56), u(60))),
                0x0c | 0x18 | 0x1f => self.libs.extend(o.checked_add(u(8)).and_then(|p| rd.cstr(p))),
                0x1d => signed = true,
                0x22 => rebase = Some((u(8), u(12))),
                0x28 => main = o.checked_add(8).and_then(|p| rd.u64(p)),
                0x26 => starts = Some((u(8), u(12))),
                0x1b => {
                    let id: String = o
                        .checked_add(8)
                        .and_then(|a| a.checked_add(16).and_then(|b| rd.d.get(a..b)))
                        .unwrap_or(&[])
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    self.facts.push(("uuid".into(), id));
                }
                0x19 if is64 => {
                    segments.push(o.checked_add(24).and_then(|p| rd.u64(p)).unwrap_or(0));
                    if self.base == 0
                        && o.checked_add(8).and_then(|a| a.checked_add(6).and_then(|b| rd.d.get(a..b))) == Some(b"__TEXT")
                    {
                        self.base = o.checked_add(24).and_then(|p| rd.u64(p)).unwrap_or(0);
                    }
                    for i in 0..u(64).min(256) {
                        let Some(s) = o.checked_add(72).and_then(|b| slot(b, i, 80)) else { break };
                        ptr_sections.push((
                            s.checked_add(64).and_then(|p| rd.u32(p)).unwrap_or(0) & 0xff,
                            s.checked_add(32).and_then(|p| rd.u64(p)).unwrap_or(0),
                            s.checked_add(40).and_then(|p| rd.u64(p)).unwrap_or(0),
                            s.checked_add(68).and_then(|p| rd.u32(p)).unwrap_or(0) as usize,
                            s.checked_add(72).and_then(|p| rd.u32(p)).unwrap_or(0) as u64,
                        ));
                    }
                }
                _ => {}
            }
            // A cmdsize that wraps `o` would walk the file forever.
            let Some(next) = o.checked_add(size as usize).filter(|n| *n > o) else { break };
            o = next;
        }
        // LC_MAIN holds an offset from the start of __TEXT.
        self.entry = main.and_then(|m| self.base.checked_add(m)).or(self.entry);
        if let (Some((symoff, nsyms, stroff)), Some((ioff, icount))) = (symtab, indirect) {
            for (ty, va, size, first, stub) in ptr_sections {
                // 6/7: symbol pointers, 8: stubs.
                let step = match ty {
                    6 | 7 => 8,
                    8 if stub > 0 => stub,
                    _ => continue,
                };
                for i in 0..(size / step) as usize {
                    let Some(idx) = first.checked_add(i) else { break };
                    if idx >= icount {
                        break;
                    }
                    let Some(ix) = slot(ioff, idx, 4).and_then(|p| rd.u32(p)).map(|v| v as usize) else { break };
                    if ix >= nsyms {
                        continue; // INDIRECT_SYMBOL_LOCAL / ABS
                    }
                    let Some(n) = slot(symoff, ix, 16) else { continue };
                    let Some(name) = rd
                        .u32(n)
                        .and_then(|x| usize::try_from(x).ok().and_then(|x| stroff.checked_add(x)).and_then(|p| rd.cstr(p)))
                    else {
                        continue;
                    };
                    if !self.room.take(name.len()) {
                        break;
                    }
                    let name = name.strip_prefix('_').unwrap_or(&name).to_string();
                    let Some(at) = slot64(va, i as u64, step) else { break };
                    if ty == 8 {
                        self.stubs.push((at, name));
                    } else {
                        let ord = rd.u16(n + 6).unwrap_or(0) as usize >> 8;
                        let lib = ord.checked_sub(1).and_then(|i| self.libs.get(i)).cloned().unwrap_or_default();
                        self.imports.push(Import { lib, name, raw: String::new(), slot: at });
                    }
                }
            }
        }
        if let Some((off, size)) = rebase {
            let table = off.checked_add(size).and_then(|end| rd.d.get(off..end.min(rd.d.len()))).unwrap_or(&[]);
            for at in rebased(table, &segments, rd.d.len() / 8) {
                if let Some(v) = self.va_to_off_in(rd.d.len(), at).and_then(|o| rd.u64(o)) {
                    self.relative.push((at, v));
                }
            }
        }
        if let Some((off, size)) = starts {
            let (mut addr, mut i) = (self.base, off);
            let end = off.checked_add(size).map_or(rd.d.len(), |n| n.min(rd.d.len()));
            while i < end {
                let (mut v, mut shift) = (0u64, 0);
                while i < end {
                    let b = rd.d[i];
                    i += 1;
                    v |= ((b & 0x7f) as u64) << shift;
                    shift += 7;
                    if b & 0x80 == 0 || shift > 56 {
                        break;
                    }
                }
                if v == 0 {
                    break;
                }
                let Some(next) = addr.checked_add(v) else { break };
                addr = next;
                self.unwind.push((addr, 0));
            }
        }
        let canary =
            self.imports.iter().any(|i| i.name == "__stack_chk_fail") || self.stubs.iter().any(|s| s.1 == "__stack_chk_fail");
        self.hardening =
            // The flag is for programs; libraries can always be moved.
            vec![("PIE".into(), flags & 0x20_0000 != 0 || matches!(ftype, 6 | 8 | 11)), ("Stack canary".into(), canary), ("Code signature".into(), signed)];
    }

    // ---- address space -----------------------------------------------------

    pub fn section_at(&self, va: u64) -> Option<&Section> {
        let i = self.sections.partition_point(|s| s.va <= va);
        self.sections[..i].iter().rev().take(4).find(|s| s.contains(va))
    }

    fn va_to_off_in(&self, len: usize, va: u64) -> Option<usize> {
        let s = self.section_at(va)?;
        let d = usize::try_from(va - s.va).ok()?;
        (d < s.fsize).then(|| s.off.checked_add(d)).flatten().filter(|o| *o < len)
    }

    pub fn va_to_off(&self, va: u64) -> Option<usize> {
        self.va_to_off_in(self.data.len(), va)
    }

    pub fn off_to_va(&self, off: usize) -> Option<u64> {
        self.sections.iter().find(|s| off >= s.off && off - s.off < s.fsize).and_then(|s| s.va.checked_add((off - s.off) as u64))
    }

    /// File-backed bytes at `va`, cut at the end of the section.
    pub fn bytes(&self, va: u64, len: usize) -> Option<&[u8]> {
        let s = self.section_at(va)?;
        let d = usize::try_from(va - s.va).ok()?;
        if d >= s.fsize {
            return None;
        }
        let start = s.off.checked_add(d)?;
        let end = s.off.checked_add(s.fsize.min(d.saturating_add(len)))?;
        self.data.get(start..end)
    }

    pub fn ptr(&self, va: u64) -> Option<u64> {
        let b = self.bytes(va, 8)?;
        let rd = Rd { d: b, be: self.big_endian };
        if self.arch.bits() == 64 { rd.u64(0) } else { rd.u32(0).map(u64::from) }
    }

    pub fn is_exec(&self, va: u64) -> bool {
        self.section_at(va).is_some_and(|s| s.x)
    }

    pub fn file_name(&self) -> String {
        self.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
    }
}

/// Addresses of the pointers that a Mach-O rebase table lists. `max` bounds the
/// result, because a few bytes can ask for any number of repetitions.
fn rebased(table: &[u8], segments: &[u64], max: usize) -> Vec<u64> {
    let mut out = Vec::new();
    let mut i = 0;
    let uleb = |i: &mut usize| -> u64 {
        let (mut v, mut shift) = (0u64, 0);
        while let Some(b) = table.get(*i) {
            *i += 1;
            v |= ((b & 0x7f) as u64) << shift;
            shift += 7;
            if b & 0x80 == 0 || shift > 56 {
                break;
            }
        }
        v
    };
    let mut at = 0u64;
    while let Some(b) = table.get(i) {
        i += 1;
        let imm = (b & 0xf) as u64;
        // (pointers, bytes between them)
        let (n, skip) = match b >> 4 {
            0 => break,
            1 => continue,
            2 => {
                at = segments.get(imm as usize).copied().unwrap_or(0).wrapping_add(uleb(&mut i));
                continue;
            }
            3 => {
                at = at.wrapping_add(uleb(&mut i));
                continue;
            }
            4 => {
                at = at.wrapping_add(imm * 8);
                continue;
            }
            5 => (imm, 0),
            6 => (uleb(&mut i), 0),
            7 => (1, uleb(&mut i)),
            8 => (uleb(&mut i), uleb(&mut i)),
            _ => break,
        };
        for _ in 0..n {
            if out.len() >= max {
                return out;
            }
            out.push(at);
            at = at.wrapping_add(8).wrapping_add(skip);
        }
    }
    out
}

/// The binary search table in `.eh_frame_hdr`, with lengths from each FDE.
fn eh_frame_hdr(rd: Rd, off: usize, va: u64) -> Option<Vec<(u64, u64)>> {
    let h = rd.d.get(off..off.checked_add(4)?)?;
    // Only the encoding every mainstream linker emits: datarel sdata4.
    if h[0] != 1 || h[2] != 0x03 || h[3] != 0x3b {
        return None;
    }
    let n = off.checked_add(8).and_then(|p| rd.u32(p))? as usize;
    let mut out = Vec::with_capacity(n.min(1 << 20));
    for i in 0..n.min(1 << 22) {
        let e = off.checked_add(12).and_then(|b| slot(b, i, 8))?;
        let start = va.wrapping_add(rd.u32(e)? as i32 as i64 as u64);
        let fde = e.checked_add(4).and_then(|p| rd.u32(p))? as i32 as i64;
        // FDE: length, cie pointer, pc begin (pcrel sdata4), pc range.
        let fde_at = (off as u64).checked_add_signed(fde)?.checked_add(12)?;
        let len = usize::try_from(fde_at).ok().and_then(|p| rd.u32(p)).unwrap_or(0) as u64;
        let end = if len > 0 && len < 1 << 28 { start.checked_add(len).unwrap_or(0) } else { 0 };
        out.push((start, end));
    }
    Some(out)
}

/// Universal binaries: analyse arm64 first, then x64, then whatever is there.
fn pick_fat_slice(d: &[u8]) -> Option<(std::ops::Range<usize>, String)> {
    let rd = Rd { d, be: true };
    if rd.u32(0)? != 0xcafe_babe {
        return None;
    }
    let n = rd.u32(4)? as usize;
    if n == 0 || n > 16 {
        return None; // a Java class file shares the magic
    }
    let mut slices = Vec::new();
    for i in 0..n {
        let e = slot(8, i, 20)?;
        let (cpu, off, size) =
            (rd.u32(e)?, e.checked_add(8).and_then(|p| rd.u32(p))? as usize, e.checked_add(12).and_then(|p| rd.u32(p))? as usize);
        if off.checked_add(size)? <= d.len() {
            let (name, rank) = match cpu {
                0x0100_000c => ("arm64", 0),
                0x0100_0007 => ("x86_64", 1),
                7 => ("i386", 2),
                _ => ("other", 3),
            };
            slices.push((rank, name, off, size));
        }
    }
    slices.sort();
    let names: Vec<_> = slices.iter().map(|s| s.1).collect();
    let (_, name, off, size) = *slices.first()?;
    Some((off..off.checked_add(size)?, format!("{} slices ({}); analysing {name} at file offset {off:#x}", n, names.join(", "))))
}

/// Name a file that is not a native image, so the agent can pick another engine.
fn sniff(d: &[u8]) -> &'static str {
    let has = |n: &[u8]| memchr::memmem::find(&d[d.len().saturating_sub(1 << 20)..], n).is_some();
    match d {
        _ if d.starts_with(b"PK\x03\x04") => {
            if has(b"AndroidManifest.xml") {
                "Android package (zip)"
            } else if has(b"META-INF/MANIFEST.MF") {
                "Java archive (zip)"
            } else if has(b"Payload/") {
                "iOS package (zip)"
            } else {
                "zip archive"
            }
        }
        _ if d.starts_with(b"dex\n") => "Dalvik bytecode (dex)",
        _ if d.starts_with(b"\xca\xfe\xba\xbe") => "Java class",
        _ if d.starts_with(b"\0asm") => "WebAssembly module",
        _ if d.starts_with(b"%PDF") => "PDF document",
        _ if d.starts_with(b"\x1f\x8b") => "gzip data",
        _ if d.starts_with(b"7z\xbc\xaf") => "7-Zip archive",
        _ if d.starts_with(b"\xfd7zXZ") => "xz data",
        _ if d.starts_with(b"hsqs") => "SquashFS image",
        _ if d.starts_with(b"\x7fELF") => "ELF (malformed)",
        _ if d.starts_with(b"MZ") => "DOS/PE (malformed)",
        _ if d.starts_with(b"SQLite format 3") => "SQLite database",
        _ if d.starts_with(b"#!") => "script",
        _ if d.iter().take(4096).all(|b| (0x20..0x7f).contains(b) || matches!(b, b'\n' | b'\r' | b'\t')) => "text",
        _ => "raw data",
    }
}

/// Seconds since the epoch as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn utc(secs: i64) -> String {
    let (days, s) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", s / 3600, s / 60 % 60, s % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(1_709_210_096), "2024-02-29 12:34:56 UTC");
    }

    #[test]
    fn rebase_tables() {
        // Segment 1 + 0x10, two pointers, skip 0x20, one, then one with a gap.
        let t = [0x11, 0x21, 0x10, 0x52, 0x30, 0x20, 0x51, 0x70, 0x08, 0x51, 0x00, 0x51];
        assert_eq!(rebased(&t, &[0, 0x4000], 99), [0x4010, 0x4018, 0x4040, 0x4048, 0x4058]);
        // Endless repetition stops at the limit, and a cut-off table is no harm.
        assert_eq!(rebased(&[0x20, 0, 0x60, 0xff, 0xff, 0xff, 0xff, 0x7f], &[0], 10).len(), 10);
        assert!(rebased(&[0x21], &[], 10).is_empty());
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(&[0; 100]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-4);
    }

    /// A small PE whose import descriptors all share one long table.
    fn pe_with_repeated_imports(libs: usize, names: usize) -> Vec<u8> {
        const VA: usize = 0x1000;
        const OFF: usize = 0x400;
        let table = (VA + (libs + 1) * 20).next_multiple_of(16);
        let name = table + (names + 1) * 8;
        let lib = name + 16;
        let size = lib + 16 - VA;
        let mut d = vec![0u8; OFF + size];
        let mut put = |o: usize, b: &[u8]| d[o..o + b.len()].copy_from_slice(b);
        let w = |v: usize| (v as u32).to_le_bytes();
        put(0, b"MZ");
        put(0x3c, &w(0x80));
        put(0x80, b"PE\0\0\x64\x86\x01\0");
        put(0x94, &[240, 0, 0x22, 0]);
        let opt = 0x98;
        put(opt, &[0x0b, 0x02]);
        put(opt + 24, &0x1_4000_0000u64.to_le_bytes());
        for (o, v) in [(32, 0x1000), (36, 0x200), (56, size + 0x2000), (60, OFF), (68, 3), (108, 16), (120, VA), (124, size)] {
            put(opt + o, &w(v));
        }
        let sec = opt + 240;
        put(sec, b".rdata");
        for (o, v) in [(8, size), (12, VA), (16, size), (20, OFF), (36, 0x4000_0040)] {
            put(sec + o, &w(v));
        }
        for i in 0..libs {
            for (o, v) in [(0, table), (12, lib), (16, table)] {
                put(OFF + i * 20 + o, &w(v));
            }
        }
        (0..names).for_each(|i| put(table - VA + OFF + i * 8, &w(name)));
        put(name - VA + OFF + 2, b"SomeApi");
        put(lib - VA + OFF, b"a.dll");
        d
    }

    #[test]
    fn repeated_tables_do_not_eat_the_memory() {
        let few = Image::from_bytes("t".into(), pe_with_repeated_imports(3, 50)).unwrap();
        assert_eq!(few.imports.len(), 150);
        assert!(!few.facts.iter().any(|f| f.0 == "names"));
        let d = pe_with_repeated_imports(4000, 19_999);
        assert!(d.len() < 300_000);
        let many = Image::from_bytes("t".into(), d).unwrap();
        assert!(many.imports.len() < 600_000, "{}", many.imports.len());
        assert!(many.facts.iter().any(|f| f.0 == "names"));
    }

    #[test]
    fn garbage_never_panics() {
        for magic in [&b"MZ"[..], b"\x7fELF\x02\x01\x01", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe\0\0\0\x02", b"PK\x03\x04"] {
            for n in [4usize, 64, 512, 4096] {
                let mut d = magic.to_vec();
                let mut x = 0x1234_5678u32;
                while d.len() < n {
                    x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    d.push((x >> 24) as u8);
                }
                let img = Image::from_bytes("t".into(), d).unwrap();
                let b = crate::re::Binary::build(img, Default::default(), std::time::Instant::now());
                let va = b.img.entry.unwrap_or(b.img.base);
                let _ = b.disasm(va, 256, 32);
            }
        }
    }

    #[test]
    fn a_huge_dynamic_section_does_not_hang() {
        let mut d = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/samples/elf-arm64.so")).unwrap();
        let shoff = u64::from_le_bytes(d[40..48].try_into().unwrap()) as usize;
        let shentsize = u16::from_le_bytes(d[58..60].try_into().unwrap()) as usize;
        let shnum = u16::from_le_bytes(d[60..62].try_into().unwrap()) as usize;
        let mut found = false;
        for i in 0..shnum {
            let e = shoff + i * shentsize;
            let sh_type = u32::from_le_bytes(d[e + 4..e + 8].try_into().unwrap());
            if sh_type == 6 {
                // SHT_DYNAMIC. Claim a size that would take minutes to walk.
                d[e + 32..e + 40].copy_from_slice(&u64::MAX.to_le_bytes());
                found = true;
                break;
            }
        }
        assert!(found, "sample has no .dynamic");
        let t = std::time::Instant::now();
        let img = Image::from_bytes("t".into(), d).unwrap();
        assert!(t.elapsed().as_secs() < 2, "from_bytes took {:?}", t.elapsed());
        assert!(img.kind.contains("ELF"));
        let b = crate::re::Binary::build(img, Default::default(), t);
        let _ = b.disasm(b.img.entry.unwrap_or(b.img.base), 256, 32);
        assert!(t.elapsed().as_secs() < 2, "analyse took {:?}", t.elapsed());
    }

    #[test]
    fn file_bytes_rejects_wrapping_range() {
        let s = Section {
            name: "x".into(),
            va: 0,
            vsize: 1,
            off: usize::MAX - 4,
            fsize: 16,
            r: true,
            w: false,
            x: false,
            entropy: 0.0,
        };
        assert!(s.file_bytes(&[0; 32]).is_none());
        assert!(s.va_end() == Some(1));
        let wrap = Section { va: u64::MAX - 8, vsize: 32, ..s };
        assert!(wrap.va_end().is_none());
    }

    #[test]
    fn overflowing_section_va_does_not_panic() {
        let mut img = Image::from_bytes(
            "t".into(),
            std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/samples/elf-x64.so")).unwrap(),
        )
        .unwrap();
        for s in &mut img.sections {
            s.va = u64::MAX - 16;
            s.vsize = 64;
        }
        let t = std::time::Instant::now();
        let b = crate::re::Binary::build(img, Default::default(), t);
        let _ = b.disasm(u64::MAX - 16, 32, 8);
        assert!(t.elapsed().as_secs() < 2);
    }

    #[test]
    fn macho_huge_cmdsize_does_not_hang() {
        let mut d = vec![0u8; 80];
        d[..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        d[4..8].copy_from_slice(&0x0100_0007u32.to_le_bytes());
        d[12..16].copy_from_slice(&6u32.to_le_bytes());
        d[16..20].copy_from_slice(&8u32.to_le_bytes()); // ncmds
        d[20..24].copy_from_slice(&48u32.to_le_bytes());
        d[32..36].copy_from_slice(&1u32.to_le_bytes());
        d[36..40].copy_from_slice(&u32::MAX.to_le_bytes()); // cmdsize would wrap `o`
        let t = std::time::Instant::now();
        let img = Image::from_bytes("t".into(), d).unwrap();
        let _ = crate::re::Binary::build(img, Default::default(), t);
        assert!(t.elapsed().as_secs() < 2, "took {:?}", t.elapsed());
    }

    #[test]
    fn elf_mapped_size_is_clamped_to_the_address_space() {
        let mut d = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/samples/elf-arm64.so")).unwrap();
        let shoff = u64::from_le_bytes(d[40..48].try_into().unwrap()) as usize;
        let shentsize = u16::from_le_bytes(d[58..60].try_into().unwrap()) as usize;
        let shnum = u16::from_le_bytes(d[60..62].try_into().unwrap()) as usize;
        let mut found = false;
        for i in 0..shnum {
            let e = shoff + i * shentsize;
            let sh_flags = u64::from_le_bytes(d[e + 8..e + 16].try_into().unwrap());
            if sh_flags & 2 == 0 {
                continue;
            }
            d[e + 16..e + 24].copy_from_slice(&(u64::MAX - 8).to_le_bytes());
            d[e + 32..e + 40].copy_from_slice(&64u64.to_le_bytes());
            found = true;
            break;
        }
        assert!(found);
        let img = Image::from_bytes("t".into(), d).unwrap();
        for s in &img.sections {
            assert!(s.va.checked_add(s.vsize).is_some(), "{} va={:#x} vsize={:#x}", s.name, s.va, s.vsize);
        }
        let t = std::time::Instant::now();
        let b = crate::re::Binary::build(img, Default::default(), t);
        let _ = b.disasm(b.img.entry.unwrap_or(b.img.base), 64, 16);
        assert!(t.elapsed().as_secs() < 2);
    }
}

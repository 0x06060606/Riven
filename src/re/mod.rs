//! The native analysis engine.

pub mod analysis;
pub mod disasm;
pub mod export;
pub mod image;
pub mod notes;
pub mod prints;
pub mod types;

use analysis::{Analysis, Function, Signal, Str, XKind, Xref};
use anyhow::{Result, bail};
use disasm::Insn;
use image::{Arch, Image};
use notes::Notes;
use std::collections::HashMap;
use std::path::Path;
use std::sync::RwLock;
use std::time::{Duration, Instant};

pub struct Binary {
    pub img: Image,
    pub an: Analysis,
    names: HashMap<u64, String>,
    by_name: HashMap<String, u64>,
    /// Overloads share a demangled name; these have more than one address.
    overloads: HashMap<String, Vec<u64>>,
    pub signals: Vec<Signal>,
    pub caps: Vec<(&'static str, Vec<String>)>,
    pub notes: RwLock<Notes>,
    pub took: Duration,
}

impl Binary {
    pub fn open(path: &Path) -> Result<Binary> {
        let t = Instant::now();
        let img = Image::load(path)?;
        let mut notes = Notes::load(&img.sha256);
        let noted = !notes.is_empty();
        if noted && notes.source.is_empty() {
            notes.source = img.file_name();
            let _ = notes.save();
        }
        let b = Self::build(img, notes, t);
        if noted {
            let _ = prints::keep(&b);
        }
        Ok(b)
    }

    pub fn build(img: Image, notes: Notes, t: Instant) -> Binary {
        let an = analysis::analyze(&img);
        let signals = analysis::signals(&img, &an);
        let caps = analysis::capabilities(&img);
        let mut names: HashMap<u64, String> = HashMap::new();
        for i in img.imports.iter().filter(|i| i.slot != 0) {
            names.insert(i.slot, i.name.clone());
        }
        for (at, n) in &an.thunks {
            names.insert(*at, n.clone());
        }
        for s in &img.symbols {
            names.insert(s.addr, s.name.clone());
        }
        for (n, a) in &img.exports {
            names.insert(*a, n.clone());
        }
        if let Some(e) = img.entry {
            names.entry(e).or_insert_with(|| "entry".into());
        }
        let mut by_name: HashMap<String, u64> = names.iter().map(|(a, n)| (n.clone(), *a)).collect();
        // Prefer real code over the import slot when both carry one name.
        for s in img.symbols.iter().filter(|s| s.is_func) {
            by_name.insert(s.name.clone(), s.addr);
        }
        // Also where symbols call it something else, such as `_start`.
        if let Some(e) = img.entry {
            by_name.entry("entry".into()).or_insert(e);
        }
        let mut overloads: HashMap<String, Vec<u64>> = HashMap::new();
        let funcs = img.symbols.iter().filter(|s| s.is_func).map(|s| (&s.name, s.addr));
        for (n, a) in funcs.chain(img.exports.iter().map(|e| (&e.0, e.1))) {
            let v = overloads.entry(n.clone()).or_default();
            if !v.contains(&a) {
                v.push(a);
            }
        }
        overloads.retain(|_, v| v.len() > 1);
        Binary { img, an, names, by_name, overloads, signals, caps, notes: RwLock::new(notes), took: t.elapsed() }
    }

    // ---- names -------------------------------------------------------------

    /// The best name for exactly this address, if there is one.
    pub fn name(&self, va: u64) -> Option<String> {
        if let Some(n) = self.notes.read().unwrap().names.get(&va) {
            return Some(n.clone());
        }
        self.names.get(&va).cloned()
    }

    /// The name the file itself has for an address.
    pub fn own_name(&self, va: u64) -> Option<String> {
        self.names.get(&va).cloned()
    }

    pub fn is_named(&self, va: u64) -> bool {
        self.names.contains_key(&va) || self.notes.read().unwrap().names.contains_key(&va)
    }

    /// Like [`name`](Self::name), with `sub_…` for functions that have none.
    pub fn label(&self, va: u64) -> Option<String> {
        self.name(va).or_else(|| self.function(va).map(|_| format!("sub_{va:x}")))
    }

    /// `name`, `name+0x12` or a bare address.
    pub fn place(&self, va: u64) -> String {
        if let Some(l) = self.label(va) {
            return l;
        }
        match self.function_at(va) {
            Some(f) => format!("{}+{:#x}", self.label(f.addr).unwrap_or_default(), va - f.addr),
            None => match self.img.section_at(va) {
                Some(s) => format!("{}:{va:#x}", s.name),
                None => format!("{va:#x}"),
            },
        }
    }

    /// Parse `0x1400`, `sub_1400`, `name`, `name+0x10` or `off:0x200`.
    pub fn resolve(&self, what: &str) -> Result<u64> {
        let t = what.trim().trim_matches('`');
        if let Some(o) = t.strip_prefix("off:") {
            let Some(o) = parse_num(o) else { bail!("`{t}` is not a file offset") };
            return self.img.off_to_va(o as usize).ok_or_else(|| anyhow::anyhow!("file offset {o:#x} is not mapped"));
        }
        if let Some(v) = self.overloads.get(t)
            && !self.notes.read().unwrap().names.values().any(|n| n == t)
        {
            let l: Vec<String> = v.iter().take(12).map(|a| format!("{a:#x}")).collect();
            bail!("`{t}` has {} overloads; use an address: {}", v.len(), l.join(", "));
        }
        if let Some(a) = self.lookup(t) {
            return Ok(a);
        }
        if let Some((n, d)) = t.rsplit_once('+')
            && let (Some(a), Some(d)) = (self.lookup(n.trim()), parse_num(d))
        {
            return Ok(a + d);
        }
        let hex = t.strip_prefix("sub_").or(t.strip_prefix("loc_")).or(t.strip_prefix("0x")).or(t.strip_prefix("0X"));
        if let Some(a) = hex.and_then(|h| u64::from_str_radix(h, 16).ok()) {
            return Ok(a);
        }
        // Bare hex, when it lands somewhere real.
        if t.len() >= 4
            && let Ok(a) = u64::from_str_radix(t, 16)
            && self.img.section_at(a).is_some()
        {
            return Ok(a);
        }
        let near = self.similar(t, 6);
        if near.is_empty() {
            bail!(
                "nothing named `{t}`. Use an address such as 0x{:x}, or list functions with a filter.",
                self.img.entry.unwrap_or(self.img.base)
            );
        }
        bail!("nothing named `{t}`. Close matches: {}", near.join(", "))
    }

    pub fn has_name(&self, n: &str) -> bool {
        self.lookup(n).is_some()
    }

    fn lookup(&self, n: &str) -> Option<u64> {
        if let Some((a, _)) = self.notes.read().unwrap().names.iter().find(|(_, v)| v.as_str() == n) {
            return Some(*a);
        }
        self.by_name.get(n).copied()
    }

    fn similar(&self, n: &str, max: usize) -> Vec<String> {
        let l = n.to_lowercase();
        if l.len() < 3 {
            return vec![];
        }
        let mut v: Vec<&String> = self.by_name.keys().filter(|k| k.to_lowercase().contains(&l)).collect();
        v.sort_by_key(|k| (k.len(), k.as_str()));
        v.into_iter().take(max).cloned().collect()
    }

    // ---- functions ---------------------------------------------------------

    pub fn function(&self, va: u64) -> Option<Function> {
        self.an.functions.binary_search_by_key(&va, |f| f.addr).ok().map(|i| self.an.functions[i])
    }

    pub fn function_at(&self, va: u64) -> Option<Function> {
        let i = self.an.functions.partition_point(|f| f.addr <= va);
        self.an.functions[..i].last().copied().filter(|f| va < f.end)
    }

    pub fn xrefs_to(&self, lo: u64, hi: u64) -> &[Xref] {
        let v = &self.an.to;
        &v[v.partition_point(|x| x.to < lo)..v.partition_point(|x| x.to < hi)]
    }

    pub fn xrefs_from(&self, lo: u64, hi: u64) -> &[Xref] {
        let v = &self.an.from;
        &v[v.partition_point(|x| x.from < lo)..v.partition_point(|x| x.from < hi)]
    }

    /// References to an address, following import thunks so that asking about
    /// `CreateFileW` finds the code that calls it either way.
    pub fn refs(&self, va: u64) -> Vec<Xref> {
        let width = self.string_at(va).filter(|s| s.va == va).map_or(1, |s| s.len.max(1) as u64);
        let mut v = self.xrefs_to(va, va.saturating_add(width)).to_vec();
        let name = self.img.imports.iter().find(|i| i.slot == va).map(|i| i.name.as_str());
        if let Some(name) = name.or(self.an.thunks.get(&va).map(String::as_str)) {
            for (at, _) in self.an.thunks.iter().filter(|t| t.1 == name && *t.0 != va) {
                v.extend_from_slice(self.xrefs_to(*at, at + 1));
            }
            for i in self.img.imports.iter().filter(|i| i.name == name && i.slot != 0 && i.slot != va) {
                v.extend_from_slice(self.xrefs_to(i.slot, i.slot + 1));
            }
            v.retain(|x| !self.an.thunks.contains_key(&x.from) && !self.in_plt(x.from));
        }
        v.sort_unstable_by_key(|x| (x.from, x.to));
        v.dedup();
        v
    }

    fn in_plt(&self, va: u64) -> bool {
        self.img.section_at(va).is_some_and(|s| s.name.starts_with(".plt"))
    }

    pub fn callers(&self, va: u64) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .refs(va)
            .iter()
            .filter(|x| matches!(x.kind, XKind::Call | XKind::Jump))
            .filter_map(|x| self.function_at(x.from))
            .map(|f| f.addr)
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Called functions and imports, in order of first use.
    pub fn callees(&self, f: Function) -> Vec<u64> {
        let mut seen = std::collections::HashSet::new();
        self.xrefs_from(f.addr, f.end)
            .iter()
            .filter(|x| matches!(x.kind, XKind::Call | XKind::Jump) && x.to != f.addr && seen.insert(x.to))
            .map(|x| x.to)
            .collect()
    }

    pub fn strings_of(&self, f: Function) -> Vec<(u64, Str)> {
        let mut seen = std::collections::HashSet::new();
        self.xrefs_from(f.addr, f.end)
            .iter()
            .filter(|x| matches!(x.kind, XKind::Ref | XKind::Read))
            .filter_map(|x| self.string_at(x.to).map(|s| (x.from, s)))
            .filter(|(_, s)| !self.img.is_exec(s.va) && seen.insert(s.va))
            .collect()
    }

    pub fn disasm(&self, va: u64, bytes: usize, max: usize) -> Vec<Insn> {
        disasm::disassemble(self, va, bytes, max)
    }

    pub fn disasm_fn(&self, f: Function) -> Vec<Insn> {
        self.disasm(f.addr, (f.end - f.addr) as usize, usize::MAX)
    }

    /// Struct fields that the instructions of a function use, by address.
    pub fn fields_in(&self, f: Function) -> HashMap<u64, String> {
        let (typed, structs) = {
            let n = self.notes.read().unwrap();
            if !n.typed.iter().any(|t| (f.addr..f.end).contains(&t.at)) {
                return HashMap::new();
            }
            (n.typed.clone(), n.structs.clone())
        };
        types::follow(self, f, &typed, &structs).comments
    }

    // ---- strings -----------------------------------------------------------

    pub fn string_at(&self, va: u64) -> Option<Str> {
        let i = self.an.strings.partition_point(|s| s.va <= va);
        self.an.strings[..i].last().copied().filter(|s| s.va.checked_add(s.len as u64).is_some_and(|end| va < end))
    }

    pub fn text(&self, s: Str) -> String {
        let b = self.img.bytes(s.va, s.len as usize).unwrap_or(&[]);
        if s.wide { b.iter().step_by(2).map(|c| *c as char).collect() } else { b.iter().map(|c| *c as char).collect() }
    }

    pub fn quoted(&self, s: Str, max: usize) -> String {
        let t = self.text(s);
        let cut: String = t.chars().take(max).collect();
        let more = if cut.len() < t.len() { "…" } else { "" };
        format!("{}{:?}{more}", if s.wide { "L" } else { "" }, cut)
    }

    // ---- comments ----------------------------------------------------------

    fn comment_for(&self, at: u64, target: Option<u64>, branch: bool) -> Option<String> {
        let user = self.notes.read().unwrap().comments.get(&at).cloned();
        let auto = target.filter(|_| !branch).and_then(|t| {
            if self.is_named(t) {
                return None; // already spelled out in the operand
            }
            if !self.img.is_exec(t)
                && let Some(s) = self.string_at(t).filter(|s| s.va == t || !s.wide)
            {
                let skip = (t - s.va) as u32;
                return Some(self.quoted(Str { va: t, len: s.len - skip, wide: s.wide }, 80));
            }
            // A pointer to something known is worth showing.
            let p = self.img.ptr(t)?;
            self.name(p).map(|n| format!("-> {n}"))
        });
        match (user, auto) {
            (Some(u), Some(a)) => Some(format!("{u} | {a}")),
            (u, a) => u.or(a),
        }
    }

    /// One line for status bars and prompts.
    pub fn summary(&self) -> String {
        format!(
            "{} · {} · {} functions · {} strings",
            self.img.file_name(),
            self.img.kind,
            self.an.functions.len(),
            self.an.strings.len()
        )
    }

    pub fn supports_disasm(&self) -> bool {
        self.img.arch.can_disassemble() && !(self.img.arch == Arch::Arm64 && self.img.big_endian)
    }
}

pub fn parse_num(s: &str) -> Option<u64> {
    let s = s.trim();
    match s.strip_prefix("0x").or(s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

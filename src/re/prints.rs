//! Recognising functions again in another version of a file.
//!
//! Notes are kept per file hash, so an update would lose them. By then the old
//! file is usually gone, which is why a print of each function is saved next to
//! the notes while it is still there.

use super::Binary;
use super::analysis::{Function, XKind};
use super::image::Arch;
use anyhow::{Context, Result, bail};
use iced_x86::{Decoder, DecoderOptions, OpKind, Register};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;

/// Changes whenever prints made before can no longer be compared.
const VERSION: u32 = 1;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Print {
    #[serde(rename = "a")]
    pub addr: u64,
    #[serde(rename = "s")]
    pub size: u32,
    /// The name the file itself gives it.
    #[serde(rename = "n", default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Everything but addresses, which move with every build.
    #[serde(rename = "e")]
    pub exact: u64,
    /// Only which instructions there are.
    #[serde(rename = "l")]
    pub loose: u64,
    /// Strings and imports it uses; 0 if none.
    #[serde(rename = "u")]
    pub uses: u64,
    /// Functions it calls, as positions in the list, in order of first use.
    #[serde(rename = "c", default, skip_serializing_if = "Vec::is_empty")]
    pub calls: Vec<u32>,
}

#[derive(Serialize, Deserialize)]
struct Saved {
    version: u32,
    arch: String,
    prints: Vec<Print>,
}

/// FNV-1a. The standard hasher may change between releases of Rust.
struct Hash(u64);

impl Hash {
    fn new() -> Hash {
        Hash(0xcbf2_9ce4_8422_2325)
    }
    fn bytes(&mut self, b: &[u8]) {
        for x in b {
            self.0 = (self.0 ^ *x as u64).wrapping_mul(0x100_0000_01b3);
        }
    }
    fn num(&mut self, v: u64) {
        self.bytes(&v.to_le_bytes());
    }
}

fn x86(b: &Binary, f: &Function, code: &[u8]) -> (u64, u64) {
    let (mut exact, mut loose) = (Hash::new(), Hash::new());
    let mut d = Decoder::with_ip(b.img.arch.bits(), code, f.addr, DecoderOptions::NONE);
    // A value that could be an address is left out: it moves.
    let moves = |v: u64| v > 0xffff && b.img.section_at(v).is_some();
    while d.can_decode() {
        let i = d.decode();
        loose.num(i.mnemonic() as u64);
        exact.num(i.code() as u64);
        for k in 0..i.op_count() {
            match i.op_kind(k) {
                OpKind::Register => exact.num(i.op_register(k) as u64),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                    // Jumps inside keep their shape; calls to elsewhere do not.
                    let t = i.near_branch_target();
                    exact.num(if (f.addr..f.end).contains(&t) { t - f.addr } else { u64::MAX });
                }
                OpKind::Memory => {
                    exact.num(i.memory_base() as u64 | (i.memory_index() as u64) << 16 | (i.memory_index_scale() as u64) << 32);
                    let v = i.memory_displacement64();
                    let fixed = !i.is_ip_rel_memory_operand() && !(moves(v) && i.memory_base() != Register::RSP);
                    exact.num(if fixed { v } else { u64::MAX });
                }
                // Places that only string instructions use; the code says it all.
                OpKind::MemorySegSI
                | OpKind::MemorySegESI
                | OpKind::MemorySegRSI
                | OpKind::MemorySegDI
                | OpKind::MemorySegEDI
                | OpKind::MemorySegRDI
                | OpKind::MemoryESDI
                | OpKind::MemoryESEDI
                | OpKind::MemoryESRDI
                | OpKind::FarBranch16
                | OpKind::FarBranch32 => {}
                _ => {
                    let v = i.immediate(k);
                    exact.num(if moves(v) { u64::MAX } else { v });
                }
            }
        }
    }
    (exact.0, loose.0)
}

fn arm64(code: &[u8]) -> (u64, u64) {
    let (mut exact, mut loose) = (Hash::new(), Hash::new());
    for w in code.as_chunks::<4>().0 {
        let w = u32::from_le_bytes(*w);
        // The bits that hold an address or part of one.
        let moving = if w >> 26 & 0x1f == 0b00101 {
            0x03ff_ffff // b, bl
        } else if w & 0x1f00_0000 == 0x1000_0000 {
            0x60ff_ffe0 // adr, adrp
        } else if w & 0xff80_0000 == 0x9100_0000 || w & 0x3b00_0000 == 0x3900_0000 {
            0x003f_fc00 // add, ldr and str with an offset
        } else {
            0
        };
        exact.num((w & !moving) as u64);
        loose.num((w >> 21) as u64 & !(moving as u64 >> 21));
    }
    (exact.0, loose.0)
}

/// A print of every function, in order of address.
pub fn take(b: &Binary) -> Vec<Print> {
    let place: HashMap<u64, u32> = b.an.functions.iter().enumerate().map(|(i, f)| (f.addr, i as u32)).collect();
    b.an.functions
        .par_iter()
        .map(|f| {
            let code = b.img.bytes(f.addr, (f.end - f.addr) as usize).unwrap_or(&[]);
            let (exact, loose) = match b.img.arch {
                Arch::X86 | Arch::X64 => x86(b, f, code),
                _ => arm64(code),
            };
            let mut used: Vec<Vec<u8>> = b.strings_of(*f).iter().map(|s| b.text(s.1).into_bytes()).collect();
            let mut calls = vec![];
            for t in b.callees(*f) {
                match (b.an.thunks.get(&t), place.get(&t)) {
                    (Some(n), _) => used.push(n.clone().into_bytes()),
                    (_, Some(i)) => calls.push(*i),
                    _ => used.extend(b.img.imports.iter().find(|i| i.slot == t && t != 0).map(|i| i.name.clone().into_bytes())),
                }
            }
            used.sort();
            used.dedup();
            let mut uses = Hash::new();
            used.iter().for_each(|u| {
                uses.bytes(u);
                uses.bytes(&[0]);
            });
            Print {
                addr: f.addr,
                size: (f.end - f.addr) as u32,
                name: b.own_name(f.addr),
                exact,
                loose,
                uses: if used.is_empty() { 0 } else { uses.0 },
                calls,
            }
        })
        .collect()
}

fn file(sha256: &str) -> PathBuf {
    crate::config::data_dir().join("projects").join(format!("{}.prints", &sha256[..32]))
}

/// Keep the prints of a file that has notes, unless they are there already.
pub fn keep(b: &Binary) -> Result<()> {
    let to = file(&b.img.sha256);
    if b.an.functions.is_empty() || to.exists() {
        return Ok(());
    }
    let s = Saved { version: VERSION, arch: b.img.arch_name.clone(), prints: take(b) };
    crate::config::write_atomic(&to, &serde_json::to_vec(&s)?)
}

/// Prints saved earlier, for a file with the same kind of code.
pub fn load(sha256: &str, arch: &str) -> Result<Vec<Print>> {
    let d =
        std::fs::read(file(sha256)).context("nothing was saved to recognise its functions by; the old file itself is needed")?;
    let s: Saved = serde_json::from_slice(&d).context("the saved prints are damaged")?;
    if s.version != VERSION {
        bail!("what was saved comes from another version of Riven; the old file itself is needed");
    }
    if s.arch != arch {
        bail!("the earlier version is for {}, this one for {arch}; functions cannot be compared", s.arch);
    }
    Ok(s.prints)
}

/// Which old function is which new one.
pub struct Match {
    /// Positions (old, new).
    pub pairs: Vec<(usize, usize)>,
    pub gone: Vec<usize>,
    pub added: Vec<usize>,
}

struct Pairing<'a> {
    old: &'a [Print],
    new: &'a [Print],
    to_new: Vec<Option<usize>>,
    to_old: Vec<Option<usize>>,
}

impl Pairing<'_> {
    fn pair(&mut self, o: usize, n: usize) -> bool {
        if self.to_new[o].is_some() || self.to_old[n].is_some() {
            return false;
        }
        (self.to_new[o], self.to_old[n]) = (Some(n), Some(o));
        true
    }

    /// Pair what is the only one with its key on both sides.
    fn unique<K: std::hash::Hash + Eq>(&mut self, key: impl Fn(&Print) -> Option<K>) {
        let count = |v: &[Print], done: &[Option<usize>]| {
            let mut m: HashMap<K, Option<usize>> = HashMap::new();
            for (i, p) in v.iter().enumerate().filter(|(i, _)| done[*i].is_none()) {
                if let Some(k) = key(p) {
                    m.entry(k).and_modify(|x| *x = None).or_insert(Some(i));
                }
            }
            m
        };
        let (o, mut n) = (count(self.old, &self.to_new), count(self.new, &self.to_old));
        for (k, a) in o {
            if let (Some(a), Some(Some(b))) = (a, n.remove(&k)) {
                self.pair(a, b);
            }
        }
    }

    /// Whether two functions are alike enough when their surroundings agree.
    fn alike(&self, o: usize, n: usize) -> bool {
        let (a, b) = (&self.old[o], &self.new[n]);
        if a.exact == b.exact || a.loose == b.loose || (a.uses != 0 && a.uses == b.uses) {
            return true;
        }
        let (lo, hi) = (a.size.min(b.size) as u64, a.size.max(b.size) as u64);
        // Small functions of about the same size are far too common.
        lo >= 48 && hi * 2 <= lo * 3 && a.calls.len().abs_diff(b.calls.len()) <= 1 + a.calls.len() / 4
    }

    /// Pair the unpaired members of two lists that correspond, in order.
    fn zip(&mut self, a: &[usize], b: &[usize]) -> usize {
        let a: Vec<usize> = a.iter().copied().filter(|i| self.to_new[*i].is_none()).collect();
        let b: Vec<usize> = b.iter().copied().filter(|i| self.to_old[*i].is_none()).collect();
        if a.len() != b.len() {
            return 0;
        }
        let good: Vec<(usize, usize)> = a.into_iter().zip(b).filter(|(o, n)| self.alike(*o, *n)).collect();
        good.into_iter().filter(|(o, n)| self.pair(*o, *n)).count()
    }
}

pub fn compare(old: &[Print], new: &[Print]) -> Match {
    let mut p = Pairing { old, new, to_new: vec![None; old.len()], to_old: vec![None; new.len()] };
    p.unique(|x| x.name.clone());
    // A short function says little about which one it is.
    p.unique(|x| (x.size >= 24).then_some(x.exact));
    p.unique(|x| (x.uses != 0).then_some((x.uses, x.loose)));
    p.unique(|x| (x.uses != 0).then_some(x.uses));
    p.unique(|x| (x.size >= 64).then_some(x.loose));
    let callers = |v: &[Print]| {
        let mut c: Vec<Vec<usize>> = vec![vec![]; v.len()];
        for (i, x) in v.iter().enumerate() {
            x.calls.iter().for_each(|t| c[*t as usize].push(i));
        }
        c
    };
    let (co, cn) = (callers(old), callers(new));
    let calls = |x: &Print| x.calls.iter().map(|c| *c as usize).collect::<Vec<_>>();
    // What is known says something about what is around it, and so on.
    for _ in 0..12 {
        let mut found = 0;
        for o in 0..old.len() {
            let Some(n) = p.to_new[o] else { continue };
            found += p.zip(&calls(&old[o]), &calls(&new[n]));
            if co[o].len() <= 8 {
                found += p.zip(&co[o], &cn[n]);
            }
        }
        // Builds mostly keep the order, so a gap between two known functions
        // holds the same ones.
        let known: Vec<(usize, usize)> = (0..old.len()).filter_map(|o| Some((o, p.to_new[o]?))).collect();
        for w in known.windows(2) {
            let ((a, x), (b, y)) = (w[0], w[1]);
            if b > a + 1 && y > x && y - x == b - a && b - a <= 12 {
                let (l, r): (Vec<usize>, Vec<usize>) = ((a + 1..b).collect(), (x + 1..y).collect());
                found += p.zip(&l, &r);
            }
        }
        if found == 0 {
            break;
        }
    }
    Match {
        pairs: (0..old.len()).filter_map(|o| Some((o, p.to_new[o]?))).collect(),
        gone: (0..old.len()).filter(|o| p.to_new[*o].is_none()).collect(),
        added: (0..new.len()).filter(|n| p.to_old[*n].is_none()).collect(),
    }
}

/// Where a note sits, in terms that survive a move: the instruction that is at,
/// or refers to, an address.
pub fn spot(b: &Binary, va: u64) -> Option<(u64, u32)> {
    let nth = |at: u64| {
        let f = b.function_at(at)?;
        let i = b.disasm_fn(f).iter().position(|i| i.addr == at)?;
        Some((f.addr, i as u32))
    };
    if b.function_at(va).is_some() {
        return nth(va);
    }
    b.xrefs_to(va, va + 1).iter().filter(|x| matches!(x.kind, XKind::Ref | XKind::Read | XKind::Write)).find_map(|x| nth(x.from))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(name: &str, exact: u64, calls: &[u32]) -> Print {
        Print {
            name: (!name.is_empty()).then(|| name.into()),
            exact,
            loose: exact / 10,
            size: 40,
            calls: calls.to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn neighbours_and_callers_give_functions_away() {
        // Two identical helpers that only their callers tell apart.
        let old = [p("main", 1, &[1, 2]), p("", 50, &[]), p("", 50, &[]), p("", 70, &[])];
        let new = [p("", 999, &[]), p("main", 2, &[2, 3]), p("", 50, &[]), p("", 50, &[])];
        let m = compare(&old, &new);
        assert_eq!(m.pairs, [(0, 1), (1, 2), (2, 3)]);
        assert_eq!((m.gone, m.added), (vec![3], vec![0]));
    }

    #[test]
    fn unlike_functions_are_not_forced_together() {
        let m = compare(&[p("main", 1, &[1]), p("", 50, &[])], &[p("main", 1, &[1]), p("", 900, &[])]);
        assert_eq!(m.pairs, [(0, 0)]);
    }
}

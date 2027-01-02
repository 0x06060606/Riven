//! Whole-image analysis: one parallel sweep that finds functions, references
//! and strings.

use super::image::{Arch, Image, Section};
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use rayon::prelude::*;
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum XKind {
    Call,
    Jump,
    Read,
    Write,
    /// Address taken by an instruction.
    Ref,
    /// A pointer stored in data, such as a vtable entry.
    Ptr,
}

impl XKind {
    pub fn name(self) -> &'static str {
        match self {
            XKind::Call => "call",
            XKind::Jump => "jump",
            XKind::Read => "read",
            XKind::Write => "write",
            XKind::Ref => "ref",
            XKind::Ptr => "ptr",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Xref {
    pub to: u64,
    pub from: u64,
    pub kind: XKind,
}

#[derive(Clone, Copy, Debug)]
pub struct Function {
    pub addr: u64,
    pub end: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Str {
    pub va: u64,
    /// Length in bytes, without the terminator.
    pub len: u32,
    pub wide: bool,
}

#[derive(Default)]
pub struct Analysis {
    pub functions: Vec<Function>,
    /// Sorted by target.
    pub to: Vec<Xref>,
    /// Sorted by source.
    pub from: Vec<Xref>,
    pub strings: Vec<Str>,
    /// Code address -> import it forwards to.
    pub thunks: HashMap<u64, String>,
    /// Well-known algorithm constants seen as immediates.
    pub consts: BTreeMap<u32, Vec<u64>>,
    pub instructions: usize,
}

/// Immediates that identify an algorithm on their own.
pub const MAGIC: &[(u32, &str)] = &[
    (0x9e37_79b9, "TEA/XTEA delta or golden-ratio hash"),
    (0x6170_7865, "ChaCha/Salsa20 sigma"),
    (0x6745_2301, "MD5/SHA-1 initial state"),
    (0x6a09_e667, "SHA-256 initial state"),
    (0xedb8_8320, "CRC-32 polynomial"),
    (0x82f6_3b78, "CRC-32C polynomial"),
    (0x811c_9dc5, "FNV-1a offset basis"),
    (0x0100_0193, "FNV-1a prime"),
    (0x5bd1_e995, "MurmurHash2"),
    (0xcc9e_2d51, "MurmurHash3"),
    (0x9e37_79b1, "xxHash32 prime"),
    (0xc6ef_3720, "TEA decryption sum"),
];

#[derive(Default)]
struct Sweep {
    xrefs: Vec<Xref>,
    consts: Vec<(u32, u64)>,
    count: usize,
}

fn extents(img: &Image) -> (u64, u64) {
    let lo = img.sections.iter().map(|s| s.va).min().unwrap_or(0);
    let hi = img.sections.iter().filter_map(|s| s.va.checked_add(s.vsize)).max().unwrap_or(0);
    (lo, hi)
}

/// Position-independent i386 code addresses everything relative to the global
/// offset table, whose address it keeps in EBX.
#[derive(Clone, Copy)]
pub struct Got {
    base: u64,
    lo: u64,
    hi: u64,
}

impl Got {
    pub fn of(img: &Image) -> Option<Got> {
        if img.arch != Arch::X86 || img.format != super::image::Format::Elf || img.base != 0 {
            return None;
        }
        let named = |n: &str| img.sections.iter().find(|s| s.name == n);
        let plt = named(".got.plt").or(named(".got"))?;
        let got = named(".got").unwrap_or(plt);
        Some(Got {
            base: plt.va,
            lo: got.va.min(plt.va),
            hi: plt.va.checked_add(plt.vsize).unwrap_or(plt.va).max(got.va.checked_add(got.vsize).unwrap_or(got.va)),
        })
    }

    pub fn resolve(self, img: &Image, i: &Instruction) -> Option<u64> {
        if i.memory_base() != Register::EBX || i.memory_index() != Register::None {
            return None;
        }
        let to = (self.base as u32).wrapping_add(i.memory_displacement32()) as u64;
        // EBX is also an ordinary register: inside the table, accept only slots
        // that hold something.
        let slot = || {
            i.memory_size().size() == 4 && (img.imports.iter().any(|m| m.slot == to) || img.relative.iter().any(|r| r.0 == to))
        };
        let s = img.section_at(to)?;
        (!is_metadata(&s.name) && if to >= self.lo && to < self.hi { slot() } else { i.memory_displacement32() as i32 != 0 })
            .then_some(to)
    }
}

fn sweep_x86(img: &Image, start: u64, code: &[u8], (lo, hi): (u64, u64), got: Option<Got>) -> Sweep {
    let mut out = Sweep::default();
    let bits = img.arch.bits();
    let mut dec = Decoder::with_ip(bits, code, start, DecoderOptions::NONE);
    let mut ins = Instruction::default();
    let Some(end) = start.checked_add(code.len() as u64) else { return Sweep::default() };
    let in_image = |v: u64| v >= lo && v < hi;
    // Below 64 KiB an absolute value is far more likely a size than a pointer.
    // Relative ones are exact, and libraries often start at address 0.
    let pointer = |v: u64| v >= 0x1_0000 && in_image(v);
    while dec.can_decode() {
        let pos = dec.position();
        dec.decode_out(&mut ins);
        if ins.code() == Code::INVALID {
            let _ = dec.set_position(pos + 1);
            dec.set_ip(start.checked_add(pos as u64).and_then(|p| p.checked_add(1)).unwrap_or(start));
            continue;
        }
        out.count += 1;
        let from = ins.ip();
        let mut push = |to: u64, kind: XKind| out.xrefs.push(Xref { to, from, kind });
        let flow = ins.flow_control();
        match flow {
            FlowControl::Call | FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => {
                if matches!(ins.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64) {
                    let to = ins.near_branch_target();
                    if flow == FlowControl::Call {
                        // `call $+5` reads the instruction pointer.
                        if to != ins.next_ip() && in_image(to) {
                            push(to, XKind::Call);
                        }
                    } else if (flow == FlowControl::UnconditionalBranch || to < start || to >= end) && in_image(to) {
                        // Jumps that stay inside one function are dropped later.
                        push(to, XKind::Jump);
                    }
                    continue;
                }
            }
            _ => {}
        }
        for i in 0..ins.op_count() {
            match ins.op_kind(i) {
                OpKind::Memory => {
                    let to = if let Some(t) = got.and_then(|g| g.resolve(img, &ins)) {
                        t
                    } else if ins.is_ip_rel_memory_operand() {
                        ins.ip_rel_memory_address()
                    } else if !pointer(ins.memory_displacement64()) {
                        continue;
                    } else if ins.memory_base() == Register::None || bits == 32 {
                        ins.memory_displacement64()
                    } else {
                        continue;
                    };
                    if !in_image(to) || matches!(ins.memory_segment(), Register::FS | Register::GS) {
                        continue;
                    }
                    let m = ins.mnemonic();
                    let kind = match flow {
                        FlowControl::IndirectCall => XKind::Call,
                        FlowControl::IndirectBranch => XKind::Jump,
                        _ if m == Mnemonic::Lea => XKind::Ref,
                        _ if i == 0 && !matches!(m, Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push) => XKind::Write,
                        _ => XKind::Read,
                    };
                    push(to, kind);
                }
                OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64 => {
                    let v = ins.immediate(i);
                    if pointer(v) && img.section_at(v).is_some() {
                        push(v, XKind::Ref);
                    }
                    let v = v as u32;
                    if MAGIC.iter().any(|m| m.0 == v || m.0.wrapping_neg() == v) {
                        out.consts.push((v, from));
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// AArch64 needs only a handful of encodings to recover references.
fn sweep_arm64(start: u64, code: &[u8], (lo, hi): (u64, u64)) -> Sweep {
    let mut out = Sweep::default();
    let mut page: [Option<u64>; 32] = [None; 32];
    let mut movz: [u32; 32] = [0; 32];
    let sx = |v: u32, bits: u32| ((v << (32 - bits)) as i32 >> (32 - bits)) as i64;
    for (i, w) in code.as_chunks::<4>().0.iter().enumerate() {
        let w = u32::from_le_bytes(*w);
        let Some(pc) = (i as u64).checked_mul(4).and_then(|o| start.checked_add(o)) else { break };
        out.count += 1;
        let (rd, rn) = ((w & 31) as usize, (w >> 5 & 31) as usize);
        let mut push = |to: u64, kind: XKind| {
            if to >= lo && to < hi {
                out.xrefs.push(Xref { to, from: pc, kind });
            }
        };
        if w >> 26 == 0b100101 {
            push(pc.wrapping_add_signed(sx(w & 0x3ff_ffff, 26) * 4), XKind::Call);
            page[..19].fill(None); // caller-saved registers
        } else if w >> 26 == 0b000101 {
            push(pc.wrapping_add_signed(sx(w & 0x3ff_ffff, 26) * 4), XKind::Jump);
        } else if w & 0x1f00_0000 == 0x1000_0000 {
            let imm = sx((w >> 5 & 0x7ffff) << 2 | (w >> 29 & 3), 21);
            if w >> 31 == 1 {
                page[rd] = Some((pc & !0xfff).wrapping_add_signed(imm << 12));
            } else {
                push(pc.wrapping_add_signed(imm), XKind::Ref);
                page[rd] = None;
            }
        } else if w & 0xff80_0000 == 0x9100_0000 {
            // add xd, xn, #imm{, lsl #12}
            let imm = ((w >> 10 & 0xfff) as u64) << if w >> 22 & 1 == 1 { 12 } else { 0 };
            page[rd] = page[rn].map(|p| {
                push(p + imm, XKind::Ref);
                p + imm
            });
        } else if w & 0x3b00_0000 == 0x3900_0000 {
            // Load or store with an unsigned scaled offset.
            let simd = w >> 26 & 1 == 1;
            let opc = w >> 22 & 3;
            let scale = if simd && opc & 2 != 0 { 4 } else { w >> 30 };
            let store = opc == 0 || (simd && opc == 2);
            if let Some(p) = page[rn] {
                push(p + (((w >> 10 & 0xfff) as u64) << scale), if store { XKind::Write } else { XKind::Read });
            }
            if !store && !simd {
                page[rd] = None;
            }
        } else if w & 0x3b00_0000 == 0x1800_0000 {
            push(pc.wrapping_add_signed(sx(w >> 5 & 0x7ffff, 19) * 4), XKind::Read);
        } else {
            // movz/movk pairs build 32-bit constants.
            if w & 0x7fe0_0000 == 0x5280_0000 {
                movz[rd] = w >> 5 & 0xffff;
            } else if w & 0x7fe0_0000 == 0x72a0_0000 {
                let v = (w >> 5 & 0xffff) << 16 | movz[rd];
                if MAGIC.iter().any(|m| m.0 == v) {
                    out.consts.push((v, pc));
                }
            }
            // Branches, stores and system instructions do not write bits 0-4.
            let branch_or_sys = w >> 26 & 7 == 0b101;
            let store = w & 0x0a40_0000 == 0x0800_0000;
            if !branch_or_sys && !store {
                page[rd] = None;
            }
        }
    }
    out
}

/// Cut a section at known function starts so the pieces can run in parallel.
fn chunks<'a>(img: &'a Image, s: &Section, seeds: &[u64]) -> Vec<(u64, &'a [u8])> {
    let Some(d) = s.file_bytes(&img.data) else { return Vec::new() };
    let Some(end) = s.va.checked_add(s.fsize as u64) else { return Vec::new() };
    let i = seeds.partition_point(|a| *a <= s.va);
    let mut out = Vec::new();
    let mut at = s.va;
    for next in seeds[i..].iter().copied().take_while(|a| *a < end).chain([end]) {
        // Merge small functions; crossing a function start is harmless.
        if next - at >= 0x4000 || next == end {
            out.push((at, &d[(at - s.va) as usize..(next - s.va) as usize]));
            at = next;
        }
    }
    out
}

pub fn analyze(img: &Image) -> Analysis {
    let mut a = Analysis::default();
    let (strings, _) = rayon::join(|| find_strings(img), || sweep(img, &mut a));
    a.strings = split_strings(img, strings, &a.to);
    a
}

/// Rust and Go store strings back to back without terminators. Where such a run
/// is referenced at several places, each reference starts a string of its own.
fn split_strings(img: &Image, v: Vec<Str>, to: &[Xref]) -> Vec<Str> {
    v.into_par_iter()
        .flat_map_iter(|s| {
            let Some(end) = s.va.checked_add(s.len as u64) else {
                return vec![];
            };
            let terminated = img.bytes(end, 1).is_some_and(|b| b[0] == 0);
            let mut cuts = vec![s.va];
            if !s.wide && s.len > 8 {
                let refs = &to[to.partition_point(|x| x.to <= s.va)..to.partition_point(|x| x.to < end)];
                cuts.extend(refs.iter().map(|x| x.to));
                cuts.dedup();
                // In a C string a second reference is just a shared suffix.
                if terminated && (s.len < 200 || cuts.len() < 4) {
                    cuts.truncate(1);
                }
            }
            cuts.push(end);
            cuts.windows(2)
                .map(|w| Str { va: w[0], len: (w[1] - w[0]) as u32, wide: s.wide })
                .filter(|p| p.len >= 3)
                .collect::<Vec<_>>()
        })
        .collect()
}

fn sweep(img: &Image, a: &mut Analysis) {
    let mut seeds: Vec<u64> = img.unwind.iter().map(|u| u.0).collect();
    seeds.extend(img.symbols.iter().filter(|s| s.is_func).map(|s| s.addr));
    seeds.extend(img.exports.iter().map(|e| e.1));
    seeds.extend(img.entry);
    seeds.extend(img.stubs.iter().map(|s| s.0));
    seeds.retain(|v| img.is_exec(*v) && img.va_to_off(*v).is_some());
    seeds.sort_unstable();
    seeds.dedup();

    let ext = extents(img);
    let got = Got::of(img);
    let parts: Vec<Sweep> = if img.arch.can_disassemble() && !img.big_endian {
        img.sections
            .iter()
            .filter(|s| s.x && s.fsize > 0)
            .flat_map(|s| chunks(img, s, &seeds))
            .collect::<Vec<_>>()
            .into_par_iter()
            .map(|(va, code)| match img.arch {
                Arch::Arm64 => sweep_arm64(va, code, ext),
                _ => sweep_x86(img, va, code, ext, got),
            })
            .collect()
    } else {
        vec![]
    };
    a.instructions = parts.iter().map(|p| p.count).sum();
    let mut to: Vec<Xref> = Vec::with_capacity(parts.iter().map(|p| p.xrefs.len()).sum());
    for p in parts {
        to.extend(p.xrefs);
        for (c, at) in p.consts {
            a.consts.entry(c).or_default().push(at);
        }
    }
    to.extend(data_pointers(img, ext));
    to.par_sort_unstable();
    to.dedup();

    // Unwind extents say where functions really are, so a call into the middle
    // of one comes from misread bytes.
    let mut spans: Vec<(u64, u64)> = img.unwind.iter().copied().filter(|u| u.1 > 0).collect();
    spans.sort_unstable();
    let inside = |v: u64| {
        let i = spans.partition_point(|s| s.0 <= v);
        i > 0 && spans[i - 1].0 != v && v < spans[i - 1].1
    };
    let plt = |v: u64| img.section_at(v).is_some_and(|s| s.name.starts_with(".plt"));
    let slots: HashMap<u64, &str> = img.imports.iter().filter(|i| i.slot != 0).map(|i| (i.slot, i.name.as_str())).collect();

    // ELF libraries call their own exports through the PLT too, so that another
    // library can replace them. Such a stub stands for the function itself.
    let own: HashMap<u64, u64> = if img.sections.iter().any(|s| s.name.starts_with(".plt")) {
        img.relative.iter().copied().filter(|r| img.is_exec(r.1)).collect()
    } else {
        HashMap::new()
    };
    let mut forward: HashMap<u64, u64> = HashMap::new();

    let mut starts = seeds;
    let mut prev = 0;
    for x in &to {
        if x.kind == XKind::Call && x.to != prev && img.is_exec(x.to) && !inside(x.to) && img.va_to_off(x.to).is_some() {
            prev = x.to;
            starts.push(x.to);
        }
        // Small functions that call nothing have no unwind entry. If only a table
        // or a vtable leads to one, that pointer is all there is to go by.
        // Without unwind data it could just as well be a case of a switch.
        if x.kind == XKind::Ptr
            && !spans.is_empty()
            && !inside(x.to)
            && (img.arch != Arch::Arm64 || x.to.is_multiple_of(4))
            && img.is_exec(x.to)
            && img.va_to_off(x.to).is_some()
        {
            starts.push(x.to);
        }
        // A jump through an import slot is a thunk: `jmp [iat]` or a PLT entry.
        let via_slot = x.kind == XKind::Jump
            || (x.kind == XKind::Read && img.arch == Arch::Arm64 && (plt(x.from) || stub(img, x.from).is_some()));
        if via_slot
            && plt(x.from)
            && let Some(f) = own.get(&x.to)
        {
            forward.insert(plt_entry(img, x.from), *f);
        }
        if via_slot && let Some(name) = slots.get(&x.to) {
            let at = if plt(x.from) { plt_entry(img, x.from) } else { stub(img, x.from).unwrap_or(x.from) };
            a.thunks.insert(at, name.to_string());
            if plt(x.from) {
                starts.push(at);
            }
        }
    }
    if !forward.is_empty() {
        for s in img.symbols.iter().filter(|s| s.is_func) {
            for (at, _) in forward.iter().filter(|f| *f.1 == s.addr) {
                a.thunks.insert(*at, s.name.clone());
            }
        }
        for x in to.iter_mut().filter(|x| matches!(x.kind, XKind::Call | XKind::Jump)) {
            x.to = forward.get(&x.to).copied().unwrap_or(x.to);
        }
        to.par_sort_unstable();
    }
    for (at, name) in &img.stubs {
        a.thunks.insert(*at, name.clone());
    }
    if spans.is_empty() && img.arch.is_x86() {
        starts.extend(prologues(img));
    }
    starts.par_sort_unstable();
    starts.dedup();

    let known: HashMap<u64, u64> = img
        .symbols
        .iter()
        .filter(|s| s.is_func && s.size > 0)
        .filter_map(|s| s.addr.checked_add(s.size).map(|end| (s.addr, end)))
        .chain(spans.iter().copied())
        .collect();
    a.functions = starts
        .par_iter()
        .enumerate()
        .map(|(i, addr)| {
            let sec_end = img.section_at(*addr).and_then(|s| s.va.checked_add(s.fsize as u64)).unwrap_or(*addr);
            let limit = starts.get(i + 1).copied().unwrap_or(u64::MAX).min(sec_end);
            let mut end = known.get(addr).copied().unwrap_or(limit).min(limit).max(addr.saturating_add(1));
            if !known.contains_key(addr)
                && let Some(b) = img.bytes(*addr, (end - addr) as usize)
            {
                let keep = if img.arch == Arch::Arm64 { 4 } else { 1 };
                end = (end - padding(img.arch, b) as u64).max(addr.saturating_add(keep));
            }
            Function { addr: *addr, end }
        })
        .collect();
    let func = |v: u64| a.functions.partition_point(|f| f.addr <= v);
    let mut to: Vec<Xref> = to.into_par_iter().filter(|x| x.kind != XKind::Jump || func(x.from) != func(x.to)).collect();
    to.shrink_to_fit();
    let mut from = to.clone();
    from.par_sort_unstable_by_key(|x| (x.from, x.to));
    a.to = to;
    a.from = from;
}

/// Start of the PLT entry whose slot access is at `at`. Entries are 8, 16 or 24
/// bytes long depending on linker and hardening options.
fn plt_entry(img: &Image, at: u64) -> u64 {
    if img.arch != Arch::Arm64 {
        return if at.is_multiple_of(8) { at } else { at & !0xf };
    }
    let bti = img.bytes(at - 8, 4) == Some(&0xd503_245f_u32.to_le_bytes());
    if bti { at - 8 } else { at - 4 }
}

/// Bytes at the end of `b` that only fill the space before the next function.
fn padding(arch: Arch, b: &[u8]) -> usize {
    if arch == Arch::Arm64 {
        let fill = |w: &&[u8]| matches!(w, [0, 0, 0, 0] | [0x1f, 0x20, 0x03, 0xd5]);
        return b.len() % 4 + b[..b.len() & !3].rchunks(4).take_while(fill).count() * 4;
    }
    /// The long NOPs that assemblers use, longest first.
    const NOPS: &[&[u8]] = &[
        b"\x0f\x1f\x84\0\0\0\0\0",
        b"\x0f\x1f\x80\0\0\0\0",
        b"\x0f\x1f\x44\0\0",
        b"\x0f\x1f\x40\0",
        b"\x0f\x1f\0",
        b"\x90",
        b"\xcc",
    ];
    let mut d = b;
    loop {
        let zeros = d.iter().rev().take_while(|b| **b == 0).count();
        if let Some(n) = NOPS.iter().find(|n| d.ends_with(n)) {
            d = &d[..d.len() - n.len()];
            if **n != b"\xcc"[..] {
                // `cs` and operand-size prefixes make them longer still.
                d = d.strip_suffix(b"\x2e").unwrap_or(d);
                let more = d.iter().rev().take_while(|b| **b == 0x66).count();
                d = &d[..d.len() - more];
            }
        } else if zeros > 4 {
            // Fewer can be the end of a jump: `e9 10 00 00 00`.
            d = &d[..d.len() - zeros];
        } else {
            return b.len() - d.len();
        }
    }
}

/// Start of the arm64 import stub `adrp x16; ldr x16, [x16, …]; br x16` whose
/// load is at `at`.
fn stub(img: &Image, at: u64) -> Option<u64> {
    if img.arch != Arch::Arm64 {
        return None;
    }
    let word = |va: u64| Some(u32::from_le_bytes(img.bytes(va, 4)?.try_into().ok()?));
    let reg = word(at)? & 31;
    let jumps = word(at + 4)? == 0xd61f_0000 | reg << 5;
    let page = word(at.checked_sub(4)?)?;
    (jumps && page & 0x9f00_0000 == 0x9000_0000 && page & 31 == word(at)? >> 5 & 31).then(|| at - 4)
}

/// `push ebp; mov ebp, esp` and `endbr64` after padding, for images without
/// unwind data.
fn prologues(img: &Image) -> Vec<u64> {
    let mut out = Vec::new();
    for s in img.sections.iter().filter(|s| s.x) {
        let Some(d) = s.file_bytes(&img.data) else { continue };
        for pat in [&b"\x55\x8b\xec"[..], b"\x55\x89\xe5", b"\x55\x48\x89\xe5", b"\x8b\xff\x55\x8b\xec", b"\xf3\x0f\x1e\xfa"] {
            for i in memchr::memmem::find_iter(d, pat) {
                let Some(at) = s.va.checked_add(i as u64) else { continue };
                if i == 0 || (matches!(d[i - 1], 0xcc | 0x90 | 0xc3 | 0) && at.is_multiple_of(16)) {
                    out.push(at);
                }
            }
        }
    }
    out
}

/// Sections the linker writes for the loader; their pointers mean nothing here.
fn is_metadata(name: &str) -> bool {
    [".rel", ".dyn", ".gnu", ".hash", ".eh_frame", ".pdata", ".xdata", ".note", ".symtab"].iter().any(|p| name.starts_with(p))
        || ["__unwind_info", "__eh_frame", "__gcc_except_tab", ".gcc_except_table"].iter().any(|p| name.ends_with(p))
}

/// Aligned words in data sections that point into the image.
fn data_pointers(img: &Image, (lo, hi): (u64, u64)) -> Vec<Xref> {
    let step = if img.arch.bits() == 64 { 8usize } else { 4 };
    let lo = lo.max(0x1_0000);
    let mut out: Vec<Xref> = img
        .sections
        .par_iter()
        .filter(|s| {
            !s.x && !is_metadata(&s.name) && s.fsize >= step && img.format != super::image::Format::Raw && !img.big_endian
        })
        .flat_map_iter(|s| {
            let skip = (s.va as usize).wrapping_neg() % step;
            let full = s.file_bytes(&img.data).unwrap_or(&[]);
            let d = full.get(skip.min(full.len())..).unwrap_or(&[]);
            let va = s.va.checked_add(skip as u64).unwrap_or(s.va);
            d.chunks_exact(step).enumerate().filter_map(move |(i, w)| {
                let v = if step == 8 {
                    u64::from_le_bytes(w.try_into().unwrap())
                } else {
                    u32::from_le_bytes(w.try_into().unwrap()) as u64
                };
                let from = va.checked_add((i * step) as u64)?;
                (v >= lo && v < hi && img.section_at(v).is_some()).then_some(Xref { to: v, from, kind: XKind::Ptr })
            })
        })
        .collect();
    out.extend(img.relative.iter().map(|(from, to)| Xref { to: *to, from: *from, kind: XKind::Ptr }));
    out
}

fn printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r')
}

fn find_strings(img: &Image) -> Vec<Str> {
    let mut v: Vec<Str> = img
        .sections
        .par_iter()
        .flat_map_iter(|s| {
            let d = s.file_bytes(&img.data).unwrap_or(&[]);
            let mut out = Vec::new();
            let mut i = 0;
            while i < d.len() {
                if !printable(d[i]) {
                    i += 1;
                    continue;
                }
                let st = i;
                while i < d.len() && printable(d[i]) {
                    i += 1;
                }
                let (n, nul) = (i - st, d.get(i) == Some(&0));
                let Some(va) = s.va.checked_add(st as u64) else { break };
                // Machine code is full of short printable runs.
                let ok = if s.x { n >= 6 && nul } else { n >= 5 || (n >= 4 && nul) };
                if ok {
                    out.push(Str { va, len: n as u32, wide: false });
                } else if n == 1 && nul {
                    let mut j = st;
                    while j + 1 < d.len() && printable(d[j]) && d[j + 1] == 0 {
                        j += 2;
                    }
                    if j - st >= if s.x { 12 } else { 8 } {
                        out.push(Str { va, len: (j - st) as u32, wide: true });
                        i = j;
                    }
                }
            }
            out
        })
        .collect();
    v.sort_unstable_by_key(|s| s.va);
    v
}

/// Byte patterns that identify an algorithm, toolchain or packer.
const PATTERNS: &[(&[u8], &str, &str)] = &[
    (b"\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5\x30\x01\x67\x2b\xfe\xd7\xab\x76", "crypto", "AES S-box"),
    (b"\x52\x09\x6a\xd5\x30\x36\xa5\x38\xbf\x40\xa3\x9e\x81\xf3\xd7\xfb", "crypto", "AES inverse S-box"),
    (b"\xc6\x63\x63\xa5\xf8\x7c\x7c\x84\xee\x77\x77\x99", "crypto", "AES T-table (big endian)"),
    (b"\xa5\x63\x63\xc6\x84\x7c\x7c\xf8\x99\x77\x77\xee", "crypto", "AES T-table (little endian)"),
    (b"\x98\x2f\x8a\x42\x91\x44\x37\x71\xcf\xfb\xc0\xb5\xa5\xdb\xb5\xe9", "crypto", "SHA-256 round constants"),
    (b"\x22\xae\x28\xd7\x98\x2f\x8a\x42\xcd\x65\xef\x23\x91\x44\x37\x71", "crypto", "SHA-512 round constants"),
    (b"\x78\xa4\x6a\xd7\x56\xb7\xc7\xe8\xdb\x70\x20\x24\xee\xce\xbd\xc1", "crypto", "MD5 sine table"),
    (b"\x88\x6a\x3f\x24\xd3\x08\xa3\x85\x2e\x8a\x19\x13\x44\x73\x70\x03", "crypto", "Blowfish P-array"),
    (b"\x0e\x04\x0d\x01\x02\x0f\x0b\x08\x03\x0a\x06\x0c\x05\x09\x00\x07", "crypto", "DES S-box"),
    (b"expand 32-byte k", "crypto", "ChaCha20/Salsa20 (256-bit key)"),
    (b"expand 16-byte k", "crypto", "ChaCha20/Salsa20 (128-bit key)"),
    (b"\0\0\0\0\x96\x30\x07\x77\x2c\x61\x0e\xee\xba\x51\x09\x99", "checksum", "CRC-32 table"),
    (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", "encoding", "Base64 alphabet"),
    (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", "encoding", "Base64url alphabet"),
    (b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", "encoding", "Base58 alphabet"),
    (b"-----BEGIN ", "crypto", "PEM block"),
    (b"UPX!", "packer", "UPX"),
    (b"MEI\x0c\x0b\x0a\x0b\x0e", "packer", "PyInstaller archive"),
    (b"\xff Go build ID:", "toolchain", "Go"),
    (b"Go buildinf:", "toolchain", "Go"),
    (b"/rustc/", "toolchain", "Rust"),
    (b"GCC: (", "toolchain", "GCC"),
    (b"clang version ", "toolchain", "Clang"),
    (b"Rich", "toolchain", "MSVC linker (Rich header)"),
    (b"Nullsoft Install System", "packer", "NSIS installer"),
    (b"Inno Setup", "packer", "Inno Setup installer"),
    (b"Borland", "toolchain", "Borland/Delphi"),
    (b".vmp0", "packer", "VMProtect section"),
    (b".themida", "packer", "Themida section"),
    (b"AutoIt v3", "packer", "AutoIt script"),
    (b"LuaQ", "embedded", "Lua 5.1 bytecode"),
    (b"\x1bLua", "embedded", "Lua bytecode"),
    (b"SQLite format 3\0", "embedded", "SQLite"),
];

pub struct Signal {
    pub class: &'static str,
    pub name: String,
    pub at: Vec<u64>,
}

pub fn signals(img: &Image, a: &Analysis) -> Vec<Signal> {
    let mut out: Vec<Signal> = PATTERNS
        .par_iter()
        .filter_map(|(pat, class, name)| {
            // The Rich header sits between the DOS stub and the PE header.
            let hay = if *pat == b"Rich" { &img.data[..img.data.len().min(1024)] } else { &img.data[..] };
            if *pat == b"Rich" && img.format != super::image::Format::Pe {
                return None;
            }
            let hits: Vec<usize> = memchr::memmem::find_iter(hay, pat).take(4).collect();
            (!hits.is_empty()).then(|| Signal {
                class,
                name: name.to_string(),
                at: hits.iter().filter_map(|o| img.off_to_va(*o)).collect(),
            })
        })
        .collect();
    for (c, at) in &a.consts {
        if let Some(m) = MAGIC.iter().find(|m| m.0 == *c || m.0.wrapping_neg() == *c) {
            out.push(Signal { class: "constant", name: m.1.into(), at: at.iter().take(6).copied().collect() });
        }
    }
    for s in &img.sections {
        if s.entropy > 7.2 && s.fsize > 4096 {
            out.push(Signal {
                class: "entropy",
                name: format!("{} looks compressed or encrypted ({:.2} bits/byte)", s.name, s.entropy),
                at: vec![s.va],
            });
        }
        if s.w && s.x {
            out.push(Signal { class: "layout", name: format!("{} is writable and executable", s.name), at: vec![s.va] });
        }
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|s| seen.insert(s.name.clone()));
    out
}

/// What the imports suggest the program can do.
const CAPS: &[(&str, &[&str])] = &[
    (
        "network",
        &[
            "WSAStartup",
            "connect",
            "socket",
            "InternetOpen",
            "WinHttpOpen",
            "HttpSendRequest",
            "getaddrinfo",
            "recv",
            "URLDownloadToFile",
            "curl_easy_init",
            "SSL_connect",
        ],
    ),
    (
        "process injection",
        &[
            "WriteProcessMemory",
            "CreateRemoteThread",
            "VirtualAllocEx",
            "NtUnmapViewOfSection",
            "QueueUserAPC",
            "SetThreadContext",
            "ptrace",
            "process_vm_writev",
        ],
    ),
    (
        "process creation",
        &["CreateProcess", "ShellExecute", "WinExec", "system", "execve", "execvp", "posix_spawn", "popen", "fork"],
    ),
    ("dynamic loading", &["LoadLibrary", "GetProcAddress", "dlopen", "dlsym", "LdrLoadDll", "LdrGetProcedureAddress"]),
    (
        "anti-debugging",
        &[
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "OutputDebugString",
            "NtSetInformationThread",
        ],
    ),
    ("registry", &["RegOpenKey", "RegSetValue", "RegCreateKey", "RegQueryValue"]),
    ("services", &["CreateService", "OpenSCManager", "StartService", "StartServiceCtrlDispatcher"]),
    (
        "cryptography",
        &[
            "CryptEncrypt",
            "CryptDecrypt",
            "BCryptEncrypt",
            "BCryptDecrypt",
            "CryptAcquireContext",
            "BCryptOpenAlgorithmProvider",
            "EVP_EncryptInit",
            "EVP_DecryptInit",
            "CryptProtectData",
            "CryptUnprotectData",
            "CCCrypt",
        ],
    ),
    ("input capture", &["SetWindowsHookEx", "GetAsyncKeyState", "GetKeyState", "RegisterRawInputDevices"]),
    ("screen capture", &["BitBlt", "GetDC", "PrintWindow", "CGWindowListCreateImage"]),
    ("memory permissions", &["VirtualProtect", "VirtualAlloc", "mprotect", "NtProtectVirtualMemory"]),
    ("privileges", &["AdjustTokenPrivileges", "OpenProcessToken", "ImpersonateLoggedOnUser", "setuid"]),
    ("file system", &["CreateFile", "WriteFile", "DeleteFile", "FindFirstFile", "fopen", "open", "unlink"]),
    ("unsafe C strings", &["strcpy", "strcat", "sprintf", "gets", "vsprintf", "lstrcpy", "lstrcat"]),
];

pub fn capabilities(img: &Image) -> Vec<(&'static str, Vec<String>)> {
    CAPS.iter()
        .filter_map(|(cap, names)| {
            let mut hits: Vec<String> = img
                .imports
                .iter()
                .filter(|i| {
                    names.iter().any(|n| {
                        // Win32 names come in A/W/Ex flavours; C names must match exactly.
                        i.name == *n
                            || (n.starts_with(char::is_uppercase)
                                && i.name.strip_prefix(n).is_some_and(|r| matches!(r, "A" | "W" | "Ex" | "ExA" | "ExW" | "_ex")))
                    })
                })
                .map(|i| i.name.clone())
                .collect();
            hits.sort();
            hits.dedup();
            (!hits.is_empty()).then_some((*cap, hits))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_is_not_code() {
        let x = |b: &[u8]| padding(Arch::X64, b);
        assert_eq!(x(b"\xc3\xcc\xcc\xcc"), 3);
        assert_eq!(x(b"\xc3\x0f\x1f\x40\0"), 4);
        assert_eq!(x(b"\xc3\x66\x66\x2e\x0f\x1f\x84\0\0\0\0\0\x90"), 12);
        assert_eq!(x(&[&b"\xc3"[..], &[0; 40]].concat()), 40);
        assert_eq!(x(b"\xc3\x66\x90"), 2);
        assert_eq!(x(b"\xe9\x10\0\0\0"), 0, "the end of a jump");
        assert_eq!(x(b"\xe9\x10\0\0\0\x0f\x1f\0"), 3);
        let ret = 0xd65f_03c0_u32.to_le_bytes();
        let nop = 0xd503_201f_u32.to_le_bytes();
        assert_eq!(padding(Arch::Arm64, &[ret, nop, [0; 4]].concat()), 8);
        assert_eq!(padding(Arch::Arm64, &ret), 0);
        assert_eq!(padding(Arch::X64, b""), 0);
    }
}

//! Structs, and which registers point at them.
//!
//! The analyst or the model says once that a register holds a pointer to a
//! struct. This follows the value from there: through copies, the stack and
//! fields that are pointers themselves.

use super::Binary;
use super::analysis::{Function, XKind};
use super::image::{Arch, Format};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    /// As in C: `int`, `float[3]`, `Player*`.
    #[serde(rename = "type", default)]
    pub ty: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comment: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Struct {
    /// 0 when it is not known.
    #[serde(default)]
    pub size: u32,
    pub fields: BTreeMap<u32, Field>,
}

/// At this address, this register points at this struct.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Typed {
    pub at: u64,
    pub reg: String,
    pub name: String,
    /// It follows from another one, through a call.
    #[serde(default)]
    pub derived: bool,
}

pub type Structs = BTreeMap<String, Struct>;

/// Size of a type, if that can be told from its name.
pub fn size_of(ty: &str, all: &Structs, pointer: u32) -> Option<u32> {
    sized(ty, all, pointer, 0)
}

fn sized(ty: &str, all: &Structs, pointer: u32, depth: u32) -> Option<u32> {
    let t = ty.trim().trim_start_matches("const ").trim_start_matches("struct ").trim();
    if depth > 8 {
        return None;
    }
    if let Some((inner, n)) = t.strip_suffix(']').and_then(|t| t.rsplit_once('[')) {
        return sized(inner, all, pointer, depth + 1)?.checked_mul(super::parse_num(n)? as u32);
    }
    if t.ends_with('*') {
        return Some(pointer);
    }
    Some(match t.to_lowercase().trim_end_matches("_t") {
        "char" | "bool" | "byte" | "int8" | "uint8" | "i8" | "u8" | "unsigned char" | "signed char" => 1,
        "short" | "word" | "int16" | "uint16" | "i16" | "u16" | "wchar" | "unsigned short" => 2,
        "int" | "unsigned" | "unsigned int" | "dword" | "float" | "int32" | "uint32" | "i32" | "u32" | "f32" | "__int32" => 4,
        "double" | "qword" | "int64" | "uint64" | "i64" | "u64" | "f64" | "long long" | "unsigned long long" | "__int64" => 8,
        "size" | "ptrdiff" | "uintptr" | "intptr" | "pointer" | "handle" | "usize" | "isize" => pointer,
        _ => return all.get(t).map(|s| s.size).filter(|s| *s > 0),
    })
}

/// The struct that a pointer type points at.
fn pointee<'a>(ty: &'a str, all: &Structs) -> Option<&'a str> {
    let t = ty.trim().strip_suffix('*')?.trim().trim_start_matches("const ").trim_start_matches("struct ").trim();
    all.contains_key(t).then_some(t)
}

/// What a register or a place on the stack holds.
#[derive(Clone, Debug, PartialEq)]
enum Val {
    /// This many bytes into this struct.
    In(String, i64),
    /// This far from where the stack pointer was on entry.
    Stack(i64),
}

#[derive(Clone, Debug)]
enum Op {
    Copy { to: u8, from: u8, add: i64 },
    Load { to: Option<u8>, base: u8, at: i64, size: u32 },
    Store { from: Option<u8>, base: u8, at: i64, size: u32 },
    Lose(u8),
    Call(Option<u64>),
}

struct Step {
    addr: u64,
    ops: Vec<Op>,
    /// Whether the next instruction can follow.
    falls: bool,
    jump: Option<u64>,
}

const SP: u8 = 32;

/// Use of a struct that no field accounts for.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Unknown {
    pub name: String,
    pub offset: u32,
    pub size: u32,
}

#[derive(Default)]
pub struct Found {
    /// What to say at each instruction.
    pub comments: HashMap<u64, String>,
    pub unknown: Vec<(Unknown, u64)>,
    /// Functions called with a struct in an argument: (function, register, struct).
    pub passed: Vec<(u64, u8, String)>,
}

// ---- registers ---------------------------------------------------------------

const X64: [&str; 16] =
    ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
const X86: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];

fn number(r: Register) -> Option<u8> {
    let r = r.full_register();
    (r.is_gpr()).then(|| if r == Register::RSP { SP } else { r.number() as u8 })
}

/// The number of a register by its usual name.
pub fn register(b: &Binary, name: &str) -> Option<u8> {
    let n = name.trim().to_lowercase();
    match b.img.arch {
        Arch::X64 => X64.iter().position(|r| *r == n).map(|i| i as u8),
        Arch::X86 => X86.iter().position(|r| *r == n).map(|i| i as u8),
        Arch::Arm64 => n.strip_prefix('x').and_then(|n| n.parse().ok()).filter(|n| *n < 31),
        Arch::Other => None,
    }
    .filter(|r| b.img.arch == Arch::Arm64 || *r != 4)
}

pub fn register_name(b: &Binary, r: u8) -> String {
    match b.img.arch {
        Arch::X64 => X64.get(r as usize).copied().unwrap_or("?").into(),
        Arch::X86 => X86.get(r as usize).copied().unwrap_or("?").into(),
        _ => format!("x{r}"),
    }
}

/// Registers that hold arguments, and all that a call can change.
fn convention(b: &Binary) -> (&'static [u8], &'static [u8]) {
    match (b.img.arch, b.img.format) {
        (Arch::X64, Format::Pe) => (&[1, 2, 8, 9], &[0, 1, 2, 8, 9, 10, 11]),
        (Arch::X64, _) => (&[7, 6, 2, 1, 8, 9], &[0, 1, 2, 6, 7, 8, 9, 10, 11]),
        (Arch::X86, _) => (&[1], &[0, 1, 2]),
        _ => (&[0, 1, 2, 3, 4, 5, 6, 7], &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18]),
    }
}

/// Which argument a register holds at the start of a function, from 0.
pub fn argument(b: &Binary, r: u8) -> Option<usize> {
    convention(b).0.iter().position(|a| *a == r)
}

// ---- lifting -----------------------------------------------------------------

fn lift(b: &Binary, f: Function) -> Vec<Step> {
    let Some(code) = b.img.bytes(f.addr, (f.end - f.addr) as usize) else { return vec![] };
    match b.img.arch {
        Arch::X86 | Arch::X64 => lift_x86(b, f, code),
        Arch::Arm64 => lift_arm64(f, code),
        Arch::Other => vec![],
    }
}

fn lift_x86(b: &Binary, f: Function, code: &[u8]) -> Vec<Step> {
    let bits = b.img.arch.bits();
    let mut info = InstructionInfoFactory::new();
    let mut out = vec![];
    for i in &mut Decoder::with_ip(bits, code, f.addr, DecoderOptions::NONE) {
        let mut ops = vec![];
        x86_ops(&i, bits, &mut info, &mut ops);
        let flow = i.flow_control();
        let near = matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64);
        let call = matches!(flow, FlowControl::Call | FlowControl::IndirectCall);
        out.push(Step {
            addr: i.ip(),
            ops,
            falls: !matches!(flow, FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch),
            jump: (near && !call).then(|| i.near_branch_target()),
        });
    }
    out
}

fn x86_ops(i: &Instruction, bits: u32, info: &mut InstructionInfoFactory, ops: &mut Vec<Op>) {
    let word = bits as i64 / 8;
    let whole = |r: Register| r.size() as i64 == word;
    let mem = |k: u32| i.op_kind(k) == OpKind::Memory && !i.is_ip_rel_memory_operand();
    let reg = |k: u32| (i.op_kind(k) == OpKind::Register).then(|| i.op_register(k));
    let base = number(i.memory_base());
    let at = if bits == 32 { i.memory_displacement32() as i32 as i64 } else { i.memory_displacement64() as i64 };
    let size = i.memory_size().size() as u32;
    let plain = i.memory_index() == Register::None;
    match i.mnemonic() {
        Mnemonic::Mov => match (reg(0), reg(1)) {
            (Some(t), Some(s)) if whole(t) => {
                if let (Some(to), Some(from)) = (number(t), number(s)) {
                    return ops.push(Op::Copy { to, from, add: 0 });
                }
            }
            (Some(t), None) if mem(1) => {
                if let (Some(base), Some(to)) = (base, number(t)) {
                    return ops.push(Op::Load { to: Some(to), base, at, size });
                }
            }
            (from, _) if mem(0) && from.is_none() => {
                if let Some(base) = base {
                    let from = reg(1).filter(|r| whole(*r)).and_then(number);
                    return ops.push(Op::Store { from, base, at, size });
                }
            }
            _ => {}
        },
        Mnemonic::Lea => {
            if let (Some(to), Some(from), true) = (reg(0).and_then(number), base, plain) {
                return ops.push(Op::Copy { to, from, add: at });
            }
        }
        Mnemonic::Add | Mnemonic::Sub => {
            let imm = !matches!(i.op_kind(1), OpKind::Register | OpKind::Memory);
            if let (Some(r), true) = (reg(0).filter(|r| whole(*r)).and_then(number), imm) {
                let v = i.immediate(1) as i64;
                let add = if i.mnemonic() == Mnemonic::Add { v } else { -v };
                return ops.push(Op::Copy { to: r, from: r, add });
            }
        }
        Mnemonic::Push => {
            ops.push(Op::Copy { to: SP, from: SP, add: -word });
            return ops.push(Op::Store { from: reg(0).and_then(number), base: SP, at: 0, size: word as u32 });
        }
        Mnemonic::Pop => {
            ops.push(Op::Load { to: reg(0).and_then(number), base: SP, at: 0, size: word as u32 });
            return ops.push(Op::Copy { to: SP, from: SP, add: word });
        }
        Mnemonic::Call => {
            let near = matches!(i.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch64);
            if let (Some(base), true) = (base, mem(0)) {
                ops.push(Op::Load { to: None, base, at, size });
            }
            return ops.push(Op::Call(near.then(|| i.near_branch_target())));
        }
        // A jump to another function is a call as far as arguments go.
        Mnemonic::Jmp => return ops.push(Op::Call(Some(i.near_branch_target()).filter(|t| *t != 0))),
        _ => {}
    }
    // Anything else: it reads or writes memory, and its results are unknown.
    if let (Some(base), false) = (base, i.mnemonic() == Mnemonic::Lea) {
        let k = (0..i.op_count()).find(|k| mem(*k));
        if let Some(k) = k {
            let first = k == 0 && !matches!(i.mnemonic(), Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Comiss | Mnemonic::Ucomiss);
            ops.push(if first { Op::Store { from: None, base, at, size } } else { Op::Load { to: None, base, at, size } });
        }
    }
    for r in info.info(i).used_registers() {
        let writes = matches!(r.access(), OpAccess::Write | OpAccess::ReadWrite | OpAccess::CondWrite | OpAccess::ReadCondWrite);
        if let (true, Some(r)) = (writes, number(r.register())) {
            ops.push(Op::Lose(r));
        }
    }
}

fn lift_arm64(f: Function, code: &[u8]) -> Vec<Step> {
    let sx = |v: u32, bits: u32| ((v << (32 - bits)) as i32 >> (32 - bits)) as i64;
    let mut out = vec![];
    for (n, w) in code.as_chunks::<4>().0.iter().enumerate() {
        let (w, pc) = (u32::from_le_bytes(*w), f.addr + n as u64 * 4);
        // Register 31 is the stack pointer as a base, and zero elsewhere.
        let (d, n) = ((w & 31) as u8, (w >> 5 & 31) as u8);
        let base = if n == 31 { SP } else { n };
        let gpr = |r: u8| (r != 31).then_some(r);
        let mut s = Step { addr: pc, ops: vec![], falls: true, jump: None };
        let to = |off: i64| pc.wrapping_add_signed(off * 4);
        if w >> 26 == 0b100101 {
            s.ops.push(Op::Call(Some(to(sx(w & 0x3ff_ffff, 26)))));
        } else if w >> 26 == 0b000101 {
            let t = to(sx(w & 0x3ff_ffff, 26));
            (s.falls, s.jump) = (false, Some(t));
            if !(f.addr..f.end).contains(&t) {
                s.ops.push(Op::Call(Some(t)));
            }
        } else if w & 0xff00_0010 == 0x5400_0000 || w & 0x7e00_0000 == 0x3400_0000 {
            s.jump = Some(to(sx(w >> 5 & 0x7ffff, 19)));
        } else if w & 0x7e00_0000 == 0x3600_0000 {
            s.jump = Some(to(sx(w >> 5 & 0x3fff, 14)));
        } else if w & 0xffff_fc1f == 0xd63f_0000 {
            s.ops.push(Op::Call(None)); // blr
        } else if w & 0xff9f_fc1f == 0xd61f_0000 {
            s.falls = false; // br, ret
        } else if w & 0xffe0_ffe0 == 0xaa00_03e0 {
            match (gpr(d), gpr((w >> 16 & 31) as u8)) {
                (Some(to), Some(from)) => s.ops.push(Op::Copy { to, from, add: 0 }),
                (Some(to), None) => s.ops.push(Op::Lose(to)),
                _ => {}
            }
        } else if w & 0xbf80_0000 == 0x9100_0000 {
            let v = ((w >> 10 & 0xfff) as i64) << if w >> 22 & 1 == 1 { 12 } else { 0 };
            let to = if d == 31 { SP } else { d };
            s.ops.push(Op::Copy { to, from: base, add: if w >> 30 & 1 == 1 { -v } else { v } });
        } else if w & 0x3b00_0000 == 0x3900_0000 {
            let vector = w >> 26 & 1 == 1;
            let scale = if vector && w >> 23 & 1 == 1 { 4 } else { w >> 30 };
            let (at, size) = (((w >> 10 & 0xfff) as i64) << scale, 1 << scale);
            let store = if vector { w >> 22 & 1 == 0 } else { w >> 22 & 3 == 0 };
            let r = gpr(d).filter(|_| !vector);
            s.ops.push(if store {
                Op::Store { from: r.filter(|_| size == 8), base, at, size }
            } else {
                Op::Load { to: r, base, at, size }
            });
        } else if w & 0x3a00_0000 == 0x2800_0000 {
            // Pairs, which save and restore registers.
            let vector = w >> 26 & 1 == 1;
            let size: i64 = if vector {
                4 << (w >> 30)
            } else if w >> 31 == 1 {
                8
            } else {
                4
            };
            let (off, mode) = (sx(w >> 15 & 0x7f, 7) * size, w >> 23 & 3);
            let at = if mode == 1 { 0 } else { off };
            let load = w >> 22 & 1 == 1;
            for (r, at) in [(d, at), ((w >> 10 & 31) as u8, at + size)] {
                let r = gpr(r).filter(|_| !vector);
                s.ops.push(if load {
                    Op::Load { to: r, base, at, size: size as u32 }
                } else {
                    Op::Store { from: r.filter(|_| size == 8), base, at, size: size as u32 }
                });
            }
            if mode & 1 == 1 {
                s.ops.push(Op::Copy { to: base, from: base, add: off });
            }
        } else if let Some(d) = gpr(d) {
            s.ops.push(Op::Lose(d));
        }
        out.push(s);
    }
    out
}

// ---- following values ----------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq)]
struct State {
    regs: BTreeMap<u8, Val>,
    stack: BTreeMap<i64, Val>,
}

impl State {
    fn put(&mut self, r: u8, v: Option<Val>) {
        match v {
            Some(v) => drop(self.regs.insert(r, v)),
            None => drop(self.regs.remove(&r)),
        }
    }

    /// Keep only what holds on both ways here. True if that changed anything.
    fn meet(&mut self, o: &State) -> bool {
        let before = (self.regs.len(), self.stack.len());
        self.regs.retain(|r, v| o.regs.get(r) == Some(v));
        self.stack.retain(|r, v| o.stack.get(r) == Some(v));
        before != (self.regs.len(), self.stack.len())
    }
}

/// The field at or around an offset: (its path, its type if the offset is its
/// start, the struct and offset it was found in last).
fn field(all: &Structs, name: &str, offset: i64, pointer: u32) -> Option<(String, Option<String>)> {
    let mut path = name.to_string();
    let (mut name, mut offset) = (name.to_string(), u32::try_from(offset).ok()?);
    for _ in 0..8 {
        let s = all.get(&name)?;
        let (at, f) = s.fields.range(..=offset).next_back()?;
        let into = offset - at;
        let size = size_of(&f.ty, all, pointer);
        if into > 0 && into >= size.unwrap_or(1) {
            return None;
        }
        path = format!("{path}.{}", f.name);
        // An array: say which element.
        let mut ty = f.ty.trim().to_string();
        let mut rest = into;
        while let Some((inner, _)) = ty.strip_suffix(']').and_then(|t| t.rsplit_once('[')) {
            let each = size_of(inner, all, pointer)?.max(1);
            path = format!("{path}[{}]", rest / each);
            (rest, ty) = (rest % each, inner.trim().to_string());
        }
        if !all.contains_key(&ty) {
            let whole = rest == 0;
            return Some((if whole { path } else { format!("{path}+{rest:#x}") }, whole.then_some(ty)));
        }
        // A struct inside the struct.
        if all[&ty].fields.is_empty() {
            return Some((path, Some(ty)));
        }
        (name, offset) = (ty, rest);
    }
    None
}

/// Work out what one function does with structs.
pub fn follow(b: &Binary, f: Function, typed: &[Typed], all: &Structs) -> Found {
    let mut found = Found::default();
    let mine: Vec<(u64, u8, &str)> = typed
        .iter()
        .filter(|t| (f.addr..f.end).contains(&t.at) && all.contains_key(&t.name))
        .filter_map(|t| Some((t.at, register(b, &t.reg)?, t.name.as_str())))
        .collect();
    if mine.is_empty() {
        return found;
    }
    let steps = lift(b, f);
    let at: HashMap<u64, usize> = steps.iter().enumerate().map(|(i, s)| (s.addr, i)).collect();
    let pointer = b.img.arch.bits() / 8;
    let (args, clobbered) = convention(b);
    let mut states: Vec<Option<State>> = vec![None; steps.len()];
    let Some(first) = states.first_mut() else { return found };
    *first = Some(State { regs: BTreeMap::from([(SP, Val::Stack(0))]), ..Default::default() });
    let mut todo = vec![0];
    let mut indirect: Option<(usize, State)> = None;
    let mut rounds = 0;
    loop {
        while let Some(i) = todo.pop() {
            rounds += 1;
            if rounds > 200_000 {
                break;
            }
            let Some(mut s) = states[i].clone() else { continue };
            run(&steps[i], &mut s, &mine, all, pointer, clobbered, f, None);
            let next = steps[i].falls.then_some(i + 1).filter(|n| *n < steps.len());
            let jump = steps[i].jump.and_then(|t| at.get(&t).copied());
            if next.is_none() && jump.is_none() {
                indirect = Some((i, s.clone()));
            }
            for n in [next, jump].into_iter().flatten() {
                let changed = match &mut states[n] {
                    Some(old) => old.meet(&s),
                    none => {
                        *none = Some(s.clone());
                        true
                    }
                };
                if changed {
                    todo.push(n);
                }
            }
        }
        // Cases of a switch are only reached through a table. What held at the
        // jump is the best there is to say about them.
        let Some((from, s)) = indirect.take() else { break };
        let lost = b.xrefs_from(steps[from].addr, steps[from].addr + 1).iter().filter(|x| x.kind == XKind::Jump);
        let lost: Vec<usize> = lost.filter_map(|x| at.get(&x.to).copied()).filter(|n| states[*n].is_none()).collect();
        for n in lost {
            states[n] = Some(s.clone());
            todo.push(n);
        }
        if todo.is_empty() {
            break;
        }
    }
    for (i, s) in steps.iter().enumerate() {
        if let Some(mut st) = states[i].clone() {
            run(s, &mut st, &mine, all, pointer, clobbered, f, Some((&mut found, args)));
        }
    }
    found.unknown.sort();
    found.unknown.dedup();
    found
}

#[allow(clippy::too_many_arguments)]
fn run(
    s: &Step,
    st: &mut State,
    typed: &[(u64, u8, &str)],
    all: &Structs,
    pointer: u32,
    clobbered: &[u8],
    f: Function,
    mut out: Option<(&mut Found, &[u8])>,
) {
    for (_, r, name) in typed.iter().filter(|t| t.0 == s.addr) {
        st.put(*r, Some(Val::In(name.to_string(), 0)));
    }
    for op in &s.ops {
        match op {
            Op::Copy { to, from, add } => {
                let v = st.regs.get(from).map(|v| match v {
                    Val::In(n, o) => Val::In(n.clone(), o + add),
                    Val::Stack(o) => Val::Stack(o + add),
                });
                // The address of a field is worth a word, too.
                if let (Some((found, _)), Some(Val::In(n, o)), true) = (&mut out, &v, *add != 0)
                    && let Some((path, _)) = field(all, n, *o, pointer)
                {
                    found.comments.insert(s.addr, format!("&{path}"));
                }
                st.put(*to, v);
            }
            Op::Load { base, at, size, .. } | Op::Store { base, at, size, .. } => {
                let mut ty = None;
                let place = st.regs.get(base).cloned();
                if let Some(Val::In(n, o)) = &place {
                    match field(all, n, o + at, pointer) {
                        Some((path, t)) => {
                            ty = t;
                            if let Some((found, _)) = &mut out {
                                found.comments.insert(s.addr, path);
                            }
                        }
                        None => {
                            if let (Some((found, _)), Ok(offset)) = (&mut out, u32::try_from(o + at)) {
                                found.unknown.push((Unknown { name: n.clone(), offset, size: *size }, s.addr));
                            }
                        }
                    }
                }
                let slot = if let Some(Val::Stack(o)) = place { Some(o + at) } else { None };
                match op {
                    Op::Load { to: Some(to), .. } => {
                        let v = slot.and_then(|o| st.stack.get(&o).cloned());
                        let v = v.or_else(|| ty.and_then(|t| Some(Val::In(pointee(&t, all)?.into(), 0))));
                        st.put(*to, v.filter(|_| *size == pointer));
                    }
                    Op::Store { from, .. } => {
                        if let Some(o) = slot {
                            match from.and_then(|r| st.regs.get(&r).cloned()).filter(|_| *size == pointer) {
                                Some(v) => drop(st.stack.insert(o, v)),
                                // Whatever it overlaps is gone.
                                None => st.stack.retain(|k, _| *k + pointer as i64 <= o || *k >= o + *size as i64),
                            }
                        }
                    }
                    _ => {}
                }
            }
            Op::Lose(r) => st.put(*r, None),
            // A jump inside the function.
            Op::Call(Some(t)) if *t > f.addr && *t < f.end => {}
            Op::Call(t) => {
                if let (Some((found, args)), Some(t)) = (&mut out, t) {
                    for r in args.iter() {
                        if let Some(Val::In(n, 0)) = st.regs.get(r) {
                            found.passed.push((*t, *r, n.clone()));
                        }
                    }
                }
                clobbered.iter().for_each(|r| st.put(*r, None));
            }
        }
    }
}

/// Carry types into the functions that get them as arguments. Gives back what
/// to add. Where two callers disagree, nothing is added.
pub fn spread(b: &Binary, start: u64, typed: &[Typed], all: &Structs) -> Vec<Typed> {
    const MOST: usize = 400;
    let mut known = typed.to_vec();
    let mut todo = vec![start];
    let mut added = vec![];
    let mut seen = std::collections::HashSet::new();
    while let Some(at) = todo.pop() {
        let Some(f) = b.function_at(at) else { continue };
        if !seen.insert(f.addr) || seen.len() > MOST {
            continue;
        }
        for (to, r, name) in follow(b, f, &known, all).passed {
            // Only the start of a function has arguments in known places.
            let real = b.function(to).is_some() && !b.an.thunks.contains_key(&to);
            let reg = register_name(b, r);
            if !real || known.iter().any(|t| t.at == to && t.reg == reg) {
                continue;
            }
            let t = Typed { at: to, reg, name, derived: true };
            known.push(t.clone());
            added.push(t);
            todo.push(to);
        }
    }
    added
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Structs {
        let s = |size, f: &[(u32, &str, &str)]| Struct {
            size,
            fields: f
                .iter()
                .map(|(o, n, t)| (*o, Field { name: n.to_string(), ty: t.to_string(), ..Default::default() }))
                .collect(),
        };
        BTreeMap::from([
            ("Vec3".into(), s(12, &[(0, "x", "float"), (4, "y", "float"), (8, "z", "float")])),
            (
                "Player".into(),
                s(0, &[(0, "vtable", "void*"), (8, "pos", "Vec3"), (20, "ammo", "int[4]"), (40, "next", "Player*")]),
            ),
        ])
    }

    #[test]
    fn sizes() {
        let a = all();
        for (t, n) in [
            ("int", Some(4)),
            ("uint64_t", Some(8)),
            ("char [16]", Some(16)),
            ("Vec3[2]", Some(24)),
            ("Player*", Some(8)),
            ("Foo", None),
        ] {
            assert_eq!(size_of(t, &a, 8), n, "{t}");
        }
        // Structs that contain each other must not run forever.
        let loops = BTreeMap::from([(
            "A".to_string(),
            Struct { size: 0, fields: BTreeMap::from([(0, Field { ty: "A".into(), ..Default::default() })]) },
        )]);
        assert_eq!(size_of("A[2]", &loops, 8), None);
        assert!(field(&loops, "A", 0, 8).is_none());
    }

    #[test]
    fn fields_are_found_by_offset() {
        let a = all();
        let f = |o| field(&a, "Player", o, 8).map(|f| f.0);
        assert_eq!(f(0).as_deref(), Some("Player.vtable"));
        assert_eq!(f(12).as_deref(), Some("Player.pos.y"));
        assert_eq!(f(28).as_deref(), Some("Player.ammo[2]"));
        assert_eq!(f(30).as_deref(), Some("Player.ammo[2]+0x2"));
        assert_eq!((f(36), f(48), f(-8)), (None, None, None));
    }
}

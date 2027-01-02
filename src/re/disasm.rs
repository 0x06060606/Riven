//! Turning bytes into annotated instructions.

use super::Binary;
use super::analysis::Got;
use super::image::Arch;
use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, IntelFormatter, OpKind, Register, SymbolResolver, SymbolResult};
use std::sync::{Arc, Mutex};
use yaxpeax_arch::{Decoder as _, U8Reader};

#[derive(Clone, Debug)]
pub struct Insn {
    pub addr: u64,
    pub len: usize,
    pub text: String,
    /// Address the instruction calls, jumps to or references.
    pub target: Option<u64>,
    pub comment: Option<String>,
    pub ends_block: bool,
}

/// Names for the operands of the instruction being printed. The formatter wants
/// an owned resolver, so these are looked up first and handed over.
#[derive(Clone, Default)]
struct Names(Arc<Mutex<Vec<(u64, String)>>>);

impl SymbolResolver for Names {
    fn symbol(&mut self, _: &iced_x86::Instruction, _: u32, _: Option<u32>, address: u64, _: u32) -> Option<SymbolResult<'_>> {
        let names = self.0.lock().unwrap();
        names.iter().find(|n| n.0 == address).map(|n| SymbolResult::with_string(address, n.1.clone()))
    }
}

pub fn disassemble(bin: &Binary, va: u64, max_bytes: usize, max: usize) -> Vec<Insn> {
    let Some(code) = bin.img.bytes(va, max_bytes) else { return vec![] };
    let mut v = match bin.img.arch {
        Arch::X86 | Arch::X64 => x86(bin, va, code, max),
        Arch::Arm64 => arm64(bin, va, code, max),
        Arch::Other => vec![],
    };
    if let Some(f) = bin.function_at(va) {
        let fields = bin.fields_in(f);
        for i in v.iter_mut().filter(|_| !fields.is_empty()) {
            if let Some(c) = fields.get(&i.addr) {
                i.comment = Some(i.comment.take().map_or_else(|| c.clone(), |o| format!("{c} | {o}")));
            }
        }
    }
    v
}

fn x86(bin: &Binary, va: u64, code: &[u8], max: usize) -> Vec<Insn> {
    let mut dec = Decoder::with_ip(bin.img.arch.bits(), code, va, DecoderOptions::NONE);
    let names = Names::default();
    let mut fmt = IntelFormatter::with_options(Some(Box::new(names.clone())), None);
    let o = fmt.options_mut();
    o.set_hex_prefix("0x");
    o.set_hex_suffix("");
    o.set_uppercase_hex(false);
    o.set_space_after_operand_separator(true);
    o.set_rip_relative_addresses(false);
    o.set_branch_leading_zeros(false);
    o.set_small_hex_numbers_in_decimal(true);
    let got = Got::of(&bin.img);
    let mut out = Vec::new();
    while dec.can_decode() && out.len() < max {
        let i = dec.decode();
        let near = matches!(i.op0_kind(), OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64);
        let mem = (0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory);
        let imm = (0..i.op_count())
            .filter(|k| matches!(i.op_kind(*k), OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64))
            .map(|k| i.immediate(k))
            .find(|v| *v > 0xffff && bin.img.section_at(*v).is_some());
        let via_got = if mem { got.and_then(|g| g.resolve(&bin.img, &i)) } else { None };
        let target = if near {
            Some(i.near_branch_target())
        } else if via_got.is_some() {
            via_got
        } else if mem && i.is_ip_rel_memory_operand() {
            Some(i.ip_rel_memory_address())
        } else if mem && (i.memory_base() == Register::None || bin.img.arch == Arch::X86) {
            Some(i.memory_displacement64()).filter(|v| *v > 0xffff && bin.img.section_at(*v).is_some()).or(imm)
        } else {
            imm
        };
        *names.0.lock().unwrap() = [target, imm].into_iter().flatten().filter_map(|t| bin.label(t).map(|l| (t, l))).collect();
        let mut text = String::new();
        if i.is_invalid() {
            text.push_str("(bad)");
        } else {
            fmt.format(&i, &mut text);
        }
        out.push(Insn {
            addr: i.ip(),
            len: i.len().max(1),
            text,
            target,
            comment: bin.comment_for(i.ip(), target, near).or_else(|| via_got.and_then(|t| bin.label(t))),
            ends_block: matches!(
                i.flow_control(),
                FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
            ),
        });
    }
    out
}

fn arm64(bin: &Binary, va: u64, code: &[u8], max: usize) -> Vec<Insn> {
    let dec = yaxpeax_arm::armv8::a64::InstDecoder::default();
    let mut out: Vec<Insn> = Vec::new();
    let sx = |v: u32, bits: u32| ((v << (32 - bits)) as i32 >> (32 - bits)) as i64;
    // Remember ADRP pages so the ADD or LDR that completes one can be resolved.
    let mut page = [None::<u64>; 32];
    for (n, w) in code.as_chunks::<4>().0.iter().take(max).enumerate() {
        let pc = va + n as u64 * 4;
        let word = u32::from_le_bytes(*w);
        let mut text = match dec.decode(&mut U8Reader::new(w)) {
            Ok(i) => i.to_string(),
            Err(_) => format!(".word {word:#010x}"),
        };
        let (rd, rn) = ((word & 31) as usize, (word >> 5 & 31) as usize);
        let mut branch = None;
        let mut data = None;
        let mut new_page = None;
        if word >> 26 & 0x1f == 0b00101 {
            branch = Some(sx(word & 0x3ff_ffff, 26) * 4);
        } else if word & 0xff00_0010 == 0x5400_0000 || word & 0x7e00_0000 == 0x3400_0000 {
            branch = Some(sx(word >> 5 & 0x7ffff, 19) * 4);
        } else if word & 0x7e00_0000 == 0x3600_0000 {
            branch = Some(sx(word >> 5 & 0x3fff, 14) * 4);
        } else if word & 0x1f00_0000 == 0x1000_0000 {
            let imm = sx((word >> 5 & 0x7ffff) << 2 | (word >> 29 & 3), 21);
            if word >> 31 == 1 {
                let p = (pc & !0xfff).wrapping_add_signed(imm << 12);
                new_page = Some(p);
                text = format!("adrp x{rd}, {p:#x}");
            } else {
                let t = pc.wrapping_add_signed(imm);
                data = Some(t);
                text = format!("adr x{rd}, {}", bin.label(t).unwrap_or_else(|| format!("{t:#x}")));
            }
        } else if word & 0xff80_0000 == 0x9100_0000 {
            let imm = ((word >> 10 & 0xfff) as u64) << if word >> 22 & 1 == 1 { 12 } else { 0 };
            data = page[rn].map(|p| p + imm);
            new_page = data;
        } else if word & 0x3b00_0000 == 0x3900_0000 {
            let scale = if word >> 26 & 1 == 1 && word >> 23 & 1 == 1 { 4 } else { word >> 30 };
            data = page[rn].map(|p| p + (((word >> 10 & 0xfff) as u64) << scale));
        }
        let branch = branch.map(|d| pc.wrapping_add_signed(d));
        if let Some(t) = branch {
            // The decoder prints branch targets relative to the instruction.
            if let Some(i) = text.rfind("$") {
                text.truncate(i);
                text.push_str(&bin.label(t).unwrap_or_else(|| format!("{t:#x}")));
            }
        }
        let is_store = word & 0x3b40_0000 == 0x3900_0000;
        if branch.is_none() && !is_store {
            page[rd] = new_page;
        }
        let target = branch.or(data);
        out.push(Insn {
            addr: pc,
            len: 4,
            text,
            target,
            comment: bin.comment_for(pc, target, branch.is_some()),
            ends_block: word >> 26 == 0b000101 || word & 0xfe9f_fc1f == 0xd61f_0000 || word & 0xffff_fc1f == 0xd65f_0000,
        });
    }
    out
}

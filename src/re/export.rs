//! Names, comments, findings and structs as a script for another tool.

use super::Binary;
use super::types::{self, Structs};
use anyhow::{Result, bail};
use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Tool {
    Ida,
    Ghidra,
}

impl Tool {
    pub fn parse(s: &str) -> Option<Tool> {
        match s.to_lowercase().as_str() {
            "ida" => Some(Tool::Ida),
            "ghidra" => Some(Tool::Ghidra),
            _ => None,
        }
    }

    /// The name the script has to have. Ghidra wants a class of that name.
    pub fn file_name(self, b: &Binary) -> String {
        let n: String = b.img.file_name().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
        match self {
            Tool::Ida => format!("riven_{n}_ida.py"),
            Tool::Ghidra => format!("Riven_{n}.java"),
        }
    }

    pub fn how(self) -> &'static str {
        match self {
            Tool::Ida => "In IDA, open the same binary, then File > Script file",
            Tool::Ghidra => {
                "In Ghidra, open and analyse the same binary. Put the script into one of the folders that the Script Manager lists, and run it there"
            }
        }
    }
}

/// A field in terms that other tools understand.
struct Plain {
    at: u32,
    name: String,
    /// int, uint, float, ptr, struct or bytes.
    kind: &'static str,
    count: u32,
    each: u32,
    /// The struct it is or points at.
    about: String,
    comment: String,
}

fn plain(all: &Structs, name: &str, ptr: u32) -> (u32, Vec<Plain>) {
    let s = &all[name];
    let v: Vec<_> = s.fields.iter().collect();
    let mut out = vec![];
    let mut end = 0;
    for (i, (at, f)) in v.iter().enumerate() {
        let room = v.get(i + 1).map(|n| *n.0).or(Some(s.size).filter(|n| *n > **at)).map(|n| n - **at);
        let (mut base, mut count) = (f.ty.trim(), 1u32);
        while let Some((inner, n)) = base.strip_suffix(']').and_then(|t| t.rsplit_once('[')) {
            count = count.saturating_mul(super::parse_num(n).unwrap_or(1) as u32);
            base = inner.trim_end();
        }
        let base = base.trim_start_matches("const ").trim_start_matches("struct ").trim();
        let low = base.to_lowercase();
        let (kind, each, about) = if let Some(to) = base.strip_suffix('*') {
            let to = to.trim();
            ("ptr", Some(ptr), if all.contains_key(to) { to.to_string() } else { String::new() })
        } else if all.contains_key(base) {
            let inner = if depth(all, base, 0) > 6 { None } else { Some(plain(all, base, ptr).0).filter(|n| *n > 0) };
            ("struct", inner, base.to_string())
        } else {
            let float = matches!(low.as_str(), "float" | "double" | "f32" | "f64");
            let unsigned =
                low.starts_with('u') || matches!(low.as_str(), "byte" | "word" | "dword" | "qword" | "bool" | "size_t");
            (
                if float {
                    "float"
                } else if unsigned {
                    "uint"
                } else {
                    "int"
                },
                types::size_of(base, all, ptr),
                String::new(),
            )
        };
        let (kind, each, count) = match each {
            Some(n) if room.is_none_or(|r| n.saturating_mul(count) <= r) => (kind, n, count.max(1)),
            // An unknown type takes the place up to the next field.
            _ => ("bytes", 1, room.unwrap_or(1)),
        };
        end = **at + each * count;
        out.push(Plain { at: **at, name: f.name.clone(), kind, count, each, about, comment: f.comment.clone() });
    }
    (s.size.max(end), out)
}

fn depth(all: &Structs, name: &str, d: u32) -> u32 {
    if d > 8 {
        return d;
    }
    let inner = all[name].fields.values().filter(|f| all.contains_key(f.ty.split('[').next().unwrap_or("").trim()));
    inner.map(|f| depth(all, f.ty.split('[').next().unwrap_or("").trim(), d + 1)).max().unwrap_or(d)
}

/// One fact a line, with tabs between its parts.
fn facts(b: &Binary) -> Vec<String> {
    let n = b.notes.read().unwrap().clone();
    let clean = |s: &str| s.replace(['\t', '\r', '\n'], " ");
    let mut v = vec![];
    for (at, name) in &n.names {
        let kind = if b.function(*at).is_some() { 'F' } else { 'N' };
        v.push(format!("{kind}\t{at:x}\t{}", clean(name)));
    }
    // What the disassembly says about fields, in the functions where it does.
    let mut functions: Vec<_> = n.typed.iter().filter_map(|t| b.function_at(t.at)).collect();
    functions.sort_by_key(|f| f.addr);
    functions.dedup_by_key(|f| f.addr);
    let mut said: std::collections::BTreeMap<u64, String> =
        functions.into_iter().flat_map(|f| types::follow(b, f, &n.typed, &n.structs).comments).collect();
    for (at, c) in &n.comments {
        said.entry(*at).and_modify(|s| *s = format!("{c} | {s}")).or_insert_with(|| c.clone());
    }
    v.extend(said.iter().map(|(at, c)| format!("C\t{at:x}\t{}", clean(c))));
    for f in &n.findings {
        if let Some(at) = f.addr {
            v.push(format!("B\t{at:x}\t{}", clean(&format!("[{}, {}] {}", f.severity, f.confidence, f.title))));
        }
    }
    let ptr = b.img.arch.bits() / 8;
    for name in n.structs.keys() {
        let (size, fields) = plain(&n.structs, name, ptr);
        v.push(format!("S\t{}\t{size}", clean(name)));
        for f in fields {
            let (name, about, comment) = (clean(&f.name), clean(&f.about), clean(&f.comment));
            v.push(format!("M\t{}\t{}\t{}\t{}\t{about}\t{name}\t{comment}", f.at, f.kind, f.count, f.each));
        }
    }
    for t in n.typed.iter().filter(|t| b.function(t.at).is_some()) {
        if let Some(i) = types::register(b, &t.reg).and_then(|r| types::argument(b, r)) {
            v.push(format!("P\t{:x}\t{i}\t{}", t.at, clean(&t.name)));
        }
    }
    v
}

pub fn script(b: &Binary, to: Tool) -> Result<String> {
    if b.notes.read().unwrap().is_empty() {
        bail!("there is nothing to export yet: no names, comments, findings or structs for {}", b.img.file_name());
    }
    let (facts, hash, base) = (facts(b), &b.img.sha256, b.img.base);
    Ok(match to {
        Tool::Ida => {
            let data: String = facts.iter().map(|f| format!("    {},\n", serde_json::to_string(f).unwrap())).collect();
            IDA.replace("@HASH@", hash).replace("@BASE@", &format!("{base:#x}")).replace("@DATA@", &data)
        }
        Tool::Ghidra => {
            let class = to.file_name(b);
            let (mut parts, mut calls) = (String::new(), String::new());
            let mut chunks = vec![String::new()];
            for f in &facts {
                let s = java(&format!("{f}\n"));
                // Java allows 65535 bytes for one text.
                if chunks.last().unwrap().len() + s.len() > 50_000 {
                    chunks.push(String::new());
                }
                chunks.last_mut().unwrap().push_str(&s);
            }
            for (i, c) in chunks.iter().enumerate() {
                let _ = writeln!(parts, "    private static String data{i}() {{\n        return \"{c}\";\n    }}\n");
                let _ = writeln!(calls, "        all.append(data{i}());");
            }
            let s = GHIDRA.replace("@CLASS@", class.trim_end_matches(".java")).replace("@HASH@", hash);
            s.replace("@BASE@", &format!("{base:#x}L")).replace("@CALLS@", calls.trim_end()).replace("@PARTS@", parts.trim_end())
        }
    })
}

/// Write the script into a folder, replacing an earlier one.
pub fn save(b: &Binary, to: Tool, dir: &std::path::Path) -> Result<std::path::PathBuf> {
    let s = script(b, to)?;
    let p = dir.join(to.file_name(b));
    crate::config::write_atomic(&p, s.as_bytes())?;
    Ok(p)
}

fn java(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\t' => o.push_str("\\t"),
            ' '..='~' => o.push(c),
            c if (c as u32) < 32 => o.push(' '),
            c => c.encode_utf16(&mut [0; 2]).iter().for_each(|u| {
                let _ = write!(o, "\\u{u:04x}");
            }),
        }
    }
    o
}

const IDA: &str = include_str!("export_ida.py");
const GHIDRA: &str = include_str!("export_ghidra.java");

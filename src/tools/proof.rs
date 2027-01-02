//! Comparing a rewritten function with the original.
//!
//! The original runs in an engine's emulator, the rewrite as a program of the
//! project. The rewrite is given the inputs but never the expected results, and
//! Riven does the comparing, so `verified` does not rest on the model's word.

use super::{Args, Output, Tools, def, system};
use crate::llm::ToolDef;
use crate::re::Binary;
use crate::re::notes::Port;
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use std::fmt::Write;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub const TOOL: &str = "check_rewrite";

const MAX_CASES: usize = 64;
/// Fewer results than this prove too little.
const ENOUGH: usize = 8;

pub fn definition() -> ToolDef {
    def(
        TOOL,
        "Compare a rewritten function with the original on real inputs. This is the only way a function becomes `verified`. \
         Riven emulates the original on your cases and on variations of them, then runs your program and compares the results itself. \
         Your program reads the file named in the environment variable RIVEN_CASES: one case per line, as `<number> int:0x5 bytes:616200`, with one item per argument; `bytes` is a buffer in hex whose address the original gets. \
         For each case it prints a line `RIVEN <number> <return value> <buffer after the call in hex>…`, with one buffer per `bytes` argument and `-` for no return value. \
         Call it without `command` first to see what the original does. A test harness that answers from a table proves nothing; call the rewritten function.",
        json!({
            "target": {"type": "string", "description": "The original function"},
            "file": {"type": "string", "description": "Binary in the workspace. Default: the current target"},
            "cases": {"type": "array", "description": "Inputs, each a list of arguments: integers, or `str:abc` (with NUL), `wstr:abc`, `hex:00ff`, `buf:64` (zeroed) for pointers. Cover each branch", "items": {"type": "array", "items": {"type": ["string", "integer"]}}},
            "vary": {"type": "integer", "description": "How many variations Riven adds, default 24"},
            "returns": {"type": "string", "enum": ["none", "8", "16", "32", "64", "f32", "f64"], "description": "How many bits of the return value count, or its float type. Default 32"},
            "stubs": {"type": "array", "description": "For calls that leave the function, as the engine's emulate_function takes them, such as {\"function\": \"puts\", \"return\": \"0\"}", "items": {"type": "object"}},
            "command": {"type": "string", "description": "Runs your program, such as `cargo run -q --example check_parse`"},
            "path": {"type": "string", "description": "Source file of the rewrite, optionally with :line"}
        }),
        &["target", "cases"],
    )
}

#[derive(Clone, Debug, PartialEq)]
enum Input {
    Int(u64),
    Bytes(Vec<u8>),
    /// A string that ends at its first NUL, which variations respect.
    Text(Vec<u8>),
}

impl Input {
    fn parse(v: &Value) -> Result<Input> {
        let s = match v {
            Value::Number(n) => {
                let n = n.as_u64().or_else(|| n.as_i64().map(|n| n as u64));
                return Ok(Input::Int(n.ok_or_else(|| anyhow!("{v} is not an integer"))?));
            }
            Value::String(s) => s.as_str(),
            _ => bail!("{v} is not an argument; give an integer or text such as `str:abc`"),
        };
        if let Some(t) = s.strip_prefix("str:") {
            return Ok(Input::Text([t.as_bytes(), &[0]].concat()));
        }
        if let Some(t) = s.strip_prefix("wstr:") {
            return Ok(Input::Bytes(t.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()));
        }
        if let Some(t) = s.strip_prefix("hex:") {
            return Ok(Input::Bytes(unhex(t).with_context(|| format!("`{s}`"))?));
        }
        if let Some(n) = s.strip_prefix("buf:") {
            let n = crate::re::parse_num(n).filter(|n| (1..=1 << 16).contains(n));
            return Ok(Input::Bytes(vec![0; n.ok_or_else(|| anyhow!("`{s}` must be 1 to 65536 bytes"))? as usize]));
        }
        let n = crate::re::parse_num(s).or_else(|| s.trim().parse::<i64>().ok().map(|n| n as u64));
        Ok(Input::Int(n.ok_or_else(|| anyhow!("`{s}` is not an argument"))?))
    }

    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Input::Int(_) => None,
            Input::Bytes(b) | Input::Text(b) => Some(b),
        }
    }

    /// As the emulator takes it.
    fn engine(&self) -> String {
        self.bytes().map_or_else(
            || if let Input::Int(n) = self { format!("{n:#x}") } else { String::new() },
            |b| format!("hex:{}", hex(b)),
        )
    }

    fn line(&self) -> String {
        match self {
            Input::Int(n) => format!("int:{n:#x}"),
            x => format!("bytes:{}", hex(x.bytes().unwrap_or_default())),
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::with_capacity(b.len() * 2), |mut o, x| {
        let _ = write!(o, "{x:02x}");
        o
    })
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !s.len().is_multiple_of(2) || !s.iter().all(u8::is_ascii_hexdigit) {
        bail!("not hex with two digits for each byte");
    }
    Ok(s.chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect())
}

/// Inputs like the given ones, the same each time: limits, neighbours, noise.
fn vary(given: &[Vec<Input>], n: usize, seed: u64) -> Vec<Vec<Input>> {
    let mut x = seed | 1;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    const EDGES: [u64; 9] = [0, 1, 2, 0x7f, 0xff, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, u64::MAX];
    let mut out: Vec<Vec<Input>> = vec![];
    for k in 0..n * 4 {
        if out.len() == n {
            break;
        }
        let Some(base) = given.get(k % given.len().max(1)) else { break };
        let v: Vec<Input> = base
            .iter()
            .map(|a| match a {
                Input::Int(i) => Input::Int(match next() % 5 {
                    0 => EDGES[next() as usize % EDGES.len()],
                    1 => i.wrapping_add(next() % 5).wrapping_sub(2),
                    2 => next() & 0xffff_ffff,
                    3 => next() % 64,
                    _ => *i,
                }),
                Input::Text(t) => {
                    let mut t = t[..t.len() - 1].to_vec();
                    match next() % 3 {
                        0 => t = (0..next() % 24).map(|_| b' ' + (next() % 95) as u8).collect(),
                        1 => t.truncate(next() as usize % (t.len() + 1)),
                        _ if !t.is_empty() => {
                            let i = next() as usize % t.len();
                            t[i] = b' ' + (next() % 95) as u8;
                        }
                        _ => {}
                    }
                    t.push(0);
                    Input::Text(t)
                }
                Input::Bytes(b) => {
                    let mut b = b.clone();
                    for _ in 0..next() % 4 {
                        let i = next() as usize % b.len().max(1);
                        if let Some(x) = b.get_mut(i) {
                            *x = next() as u8;
                        }
                    }
                    Input::Bytes(b)
                }
            })
            .collect();
        if !given.contains(&v) && !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

/// What counts of a return value.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Returns {
    None,
    Bits(u32),
    Float(u32),
}

impl Returns {
    fn parse(s: &str) -> Result<Returns> {
        Ok(match s {
            "none" => Returns::None,
            "8" | "16" | "32" | "64" => Returns::Bits(s.parse()?),
            "f32" => Returns::Float(32),
            "f64" => Returns::Float(64),
            _ => bail!("`returns` must be none, 8, 16, 32, 64, f32 or f64"),
        })
    }

    fn cut(self, v: u64) -> u64 {
        match self {
            Returns::None => 0,
            Returns::Bits(n) | Returns::Float(n) => v & (u64::MAX >> (64 - n)),
        }
    }

    /// What the program printed: hex, or a decimal number of either kind.
    fn read(self, s: &str) -> Option<u64> {
        if self == Returns::None {
            return Some(0);
        }
        let s = s.trim();
        let (neg, t) = s.strip_prefix('-').map_or((false, s), |t| (true, t));
        if let Some(h) = t.strip_prefix("0x") {
            let v = u64::from_str_radix(h, 16).ok()?;
            return Some(self.cut(if neg { v.wrapping_neg() } else { v }));
        }
        match self {
            Returns::Float(32) => s.parse::<f32>().ok().map(|f| f.to_bits() as u64),
            Returns::Float(_) => s.parse::<f64>().ok().map(f64::to_bits),
            _ => s.parse::<i64>().ok().map(|v| v as u64).or_else(|| s.parse().ok()).map(|v| self.cut(v)),
        }
    }

    fn show(self, v: u64) -> String {
        match self {
            Returns::None => "-".into(),
            Returns::Float(32) => format!("{:?}", f32::from_bits(v as u32)),
            Returns::Float(_) => format!("{:?}", f64::from_bits(v)),
            Returns::Bits(_) => format!("{v:#x}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Outcome {
    ret: u64,
    buffers: Vec<Vec<u8>>,
}

/// Read what the emulator reports. Err says why the run proves nothing.
fn outcome(v: &Value, input: &[Input], returns: Returns) -> Result<(Outcome, bool), String> {
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    if v["stop"]["reason"] != "returned" || v["status"] != "complete" {
        let s = &v["stop"];
        let why = [&s["reason"], &s["name"], &s["target"], &s["at"], &v["message"]].map(text);
        return Err(why.into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" "));
    }
    let num = |v: &Value| v.as_str().and_then(crate::re::parse_num);
    let r = &v["return"];
    let ret = match returns {
        Returns::None => Some(0),
        Returns::Float(_) => num(&r["xmm0_low64"]).or_else(|| num(&r["d0"])),
        Returns::Bits(_) => num(&r["rax"]).or_else(|| num(&r["x0"])).or_else(|| num(&r["eax"])).or_else(|| num(&r["low32"])),
    };
    let ret = returns.cut(ret.ok_or("the engine does not report this kind of return value")?);
    let w = &v["memory_written"];
    let ranges = w["ranges"].as_array().cloned().unwrap_or_default();
    if w["total_ranges"].as_u64().is_some_and(|n| n as usize > ranges.len()) {
        return Err("it writes to too many places to compare".into());
    }
    let mut elsewhere = false;
    let mut buffers = vec![];
    for (i, a) in input.iter().enumerate() {
        let Some(b) = a.bytes() else { continue };
        let at = num(&v["entry"]["arguments"][i]["value"]).ok_or("the engine does not say where it put the buffers")?;
        buffers.push((at, b.to_vec()));
    }
    for x in &ranges {
        let (Some(at), Some(n)) = (num(&x["address"]), x["length"].as_u64()) else {
            return Err("unreadable list of writes".into());
        };
        let Some((start, b)) = buffers.iter_mut().find(|(s, b)| at >= *s && at < *s + b.len() as u64) else {
            elsewhere = true;
            continue;
        };
        let new = unhex(x["bytes"].as_str().unwrap_or_default()).unwrap_or_default();
        let from = (at - *start) as usize;
        if new.len() as u64 != n || from + new.len() > b.len() {
            return Err("it writes past the end of a buffer, or more than the engine lists".into());
        }
        b[from..from + new.len()].copy_from_slice(&new);
    }
    Ok((Outcome { ret, buffers: buffers.into_iter().map(|b| b.1).collect() }, elsewhere))
}

/// The lines of the rewrite's output that hold results.
fn results(out: &str, returns: Returns) -> std::collections::HashMap<usize, Result<Outcome, String>> {
    let lines = out.lines().filter_map(|l| l.trim().strip_prefix("RIVEN "));
    lines
        .filter_map(|l| {
            let mut p = l.split_whitespace();
            let n = p.next()?.parse().ok()?;
            let ret = p.next().unwrap_or("");
            let r = match returns.read(ret) {
                None => Err(format!("`{ret}` is not a return value")),
                Some(ret) => p
                    .map(unhex)
                    .collect::<Result<Vec<_>>>()
                    .map(|buffers| Outcome { ret, buffers })
                    .map_err(|e| format!("a buffer is {e}")),
            };
            Some((n, r))
        })
        .collect()
}

/// The engine tool that can run a function of a target.
pub fn emulator(t: &Tools) -> Option<String> {
    t.mcp.all().into_iter().find(|t| t.raw == "emulate_function" && t.claims_safe).map(|t| t.name)
}

pub async fn run(t: &Tools, args: &Value, cancel: &CancellationToken) -> Result<Output> {
    let a = Args(args);
    let (ws, file, target) = (t.ws.clone(), a.opt("file"), a.str("target")?);
    let (b, f) = tokio::task::spawn_blocking(move || -> Result<_> {
        let b: Arc<Binary> = ws.pick(file.as_deref())?;
        let va = b.resolve(&target)?;
        let f = b.function(va).ok_or_else(|| anyhow!("{va:#x} is not the start of a known function"))?;
        Ok((b, f))
    })
    .await??;
    let tool = emulator(t).ok_or_else(|| {
        anyhow!("no connected engine can emulate functions; zword can. Without one, test the rewrite yourself and mark it as `written`")
    })?;
    let returns = Returns::parse(&a.opt("returns").map_or("32".into(), |r| r.trim_start_matches("0x").to_string()))?;
    let given: Vec<Vec<Input>> = args["cases"]
        .as_array()
        .filter(|c| !c.is_empty())
        .ok_or_else(|| anyhow!("give at least one case"))?
        .iter()
        .map(|c| match c {
            Value::Array(v) => v.iter().map(Input::parse).collect(),
            Value::Object(o) if o.contains_key("args") => c["args"].as_array().into_iter().flatten().map(Input::parse).collect(),
            one => Ok(vec![Input::parse(one)?]),
        })
        .collect::<Result<_>>()?;
    if given.iter().any(|c| c.len() != given[0].len()) {
        bail!("every case needs the same number of arguments");
    }
    if given.len() > MAX_CASES {
        bail!("at most {MAX_CASES} cases");
    }
    let more = a.num("vary", 24).min(MAX_CASES);
    let mut cases = given.clone();
    cases.extend(vary(&given, more, f.addr));

    // The original.
    let mut want: Vec<Option<Outcome>> = vec![];
    let (mut skipped, mut elsewhere) = (vec![], false);
    for c in &cases {
        if cancel.is_cancelled() {
            bail!("cancelled by the user");
        }
        let call = json!({
            "path": b.img.path.display().to_string(), "address": format!("{:#x}", f.addr), "detail": "full", "limit": 64,
            "args": c.iter().map(Input::engine).collect::<Vec<_>>(), "stubs": args["stubs"].as_array().cloned().unwrap_or_default()
        });
        let (hub, ws, name) = (t.mcp.clone(), t.ws.clone(), tool.clone());
        let call = tokio::task::spawn_blocking(move || hub.share(&ws, &name, call)).await??;
        let o = t.mcp.run(&tool, call, cancel).await?;
        let r = match serde_json::from_str::<Value>(&o.text) {
            Ok(v) => outcome(&v, c, returns),
            Err(_) => Err(o.text.chars().take(200).collect()),
        };
        want.push(match r {
            Ok((o, e)) => {
                elsewhere |= e;
                Some(o)
            }
            Err(why) => {
                skipped.push(why);
                None
            }
        });
    }
    let good = want.iter().flatten().count();
    let title = b.place(f.addr);
    if good == 0 {
        bail!("the original did not run to its end on any case: {}. Add stubs for calls, or other inputs.", tally(&skipped));
    }
    let mut o = format!("{title}: the original ran to its end on {good} of {} cases", cases.len());
    if !skipped.is_empty() {
        let _ = write!(o, "\nleft out, because the original did not return: {}", tally(&skipped));
    }
    if elsewhere {
        o.push_str("\nit also writes to memory outside the buffers, such as globals, which is not compared");
    }
    let lines: String = (0..cases.len())
        .filter(|i| want[*i].is_some())
        .map(|i| format!("{i} {}\n", cases[i].iter().map(Input::line).collect::<Vec<_>>().join(" ")))
        .collect();
    let Some(cmd) = a.opt("command") else {
        o.push_str("\n\nyour cases, and what the original returns and leaves in the buffers:");
        for i in 0..given.len() {
            let _ = match &want[i] {
                Some(w) => write!(o, "\n{i} {} -> {}", clip(&line(&given[i])), show(w, returns)),
                None => write!(o, "\n{i} {} -> did not return", clip(&line(&given[i]))),
            };
        }
        o.push_str("\n\nCall again with `command` to compare the rewrite. It gets these cases and the variations.");
        return Ok(Output::text(o).at(f.addr, f.end));
    };
    let to = crate::config::data_dir().join("cases").join(format!("{}-{:x}.txt", &b.img.sha256[..12], f.addr));
    crate::config::write_atomic(&to, lines.as_bytes())?;
    let ran = system::command(&t.ws.project(), &cmd, Duration::from_secs(600), &[("RIVEN_CASES", &to)], cancel).await?;
    let got = results(&ran.text, returns);
    let (mut right, mut wrong) = (0, vec![]);
    for (i, w) in want.iter().enumerate().filter_map(|(i, w)| Some((i, w.as_ref()?))) {
        let what = match got.get(&i) {
            Some(Ok(g)) if g == w => {
                right += 1;
                continue;
            }
            Some(Ok(g)) => show(g, returns),
            Some(Err(e)) => e.clone(),
            None => "no result".into(),
        };
        wrong.push(format!("{i} {}\n    original {}\n    rewrite  {what}", clip(&line(&cases[i])), show(w, returns)));
    }
    let proven = ran.ok && wrong.is_empty() && right >= ENOUGH;
    let _ = write!(o, "\nthe rewrite agrees on {right} of {good}");
    {
        let mut n = b.notes.write().unwrap();
        let old = n.ports.get(&f.addr).cloned();
        let path = a.opt("path").or(old.as_ref().map(|p| p.path.clone()));
        if let Some(path) = path {
            // A failure also takes back what an earlier version had earned.
            let (status, checked) = if proven { ("verified", right as u32) } else { ("partial", 0) };
            if proven || old.is_some() {
                n.ports.insert(f.addr, Port { path, status: status.into(), checked });
                n.source = b.img.file_name();
                n.save()?;
                let _ = write!(o, "; marked as {status}");
            }
        } else if proven {
            o.push_str("; give `path` to record it");
        }
    }
    if !wrong.is_empty() {
        let _ = write!(o, "\n\ndifferences:\n{}", wrong[..wrong.len().min(6)].join("\n"));
        if wrong.len() > 6 {
            let _ = write!(o, "\n… {} more", wrong.len() - 6);
        }
    } else if right < ENOUGH {
        let _ = write!(o, "\nthat is too few to prove anything; at least {ENOUGH} cases have to run");
    }
    if !ran.ok || got.is_empty() {
        let tail: Vec<&str> = ran.text.lines().rev().take(30).collect();
        let _ = write!(o, "\n\nend of the program's output:\n{}", tail.into_iter().rev().collect::<Vec<_>>().join("\n"));
    }
    Ok(Output { ok: proven, ..Output::text(o).at(f.addr, f.end) })
}

fn line(c: &[Input]) -> String {
    c.iter().map(Input::line).collect::<Vec<_>>().join(" ")
}

fn clip(s: &str) -> String {
    if s.len() <= 300 { s.into() } else { format!("{}… ({} characters)", &s[..300], s.len()) }
}

fn show(o: &Outcome, r: Returns) -> String {
    let b: Vec<String> = o.buffers.iter().map(|b| clip(&hex(b))).collect();
    format!("{} {}", r.show(o.ret), b.join(" ")).trim_end().into()
}

fn tally(v: &[String]) -> String {
    let mut by: std::collections::BTreeMap<&str, usize> = Default::default();
    v.iter().for_each(|s| *by.entry(s).or_default() += 1);
    let mut v: Vec<_> = by.into_iter().collect();
    v.sort_by_key(|x| std::cmp::Reverse(x.1));
    v.iter().take(4).map(|(s, n)| format!("{s} ({n}×)")).collect::<Vec<_>>().join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inputs_and_results_are_read() {
        let p = |v: Value| Input::parse(&v).unwrap();
        assert_eq!(
            (p(json!(-1)), p(json!("0x10")), p(json!("-2"))),
            (Input::Int(u64::MAX), Input::Int(16), Input::Int(u64::MAX - 1))
        );
        assert_eq!((p(json!("str:a")).line().as_str(), p(json!("hex:00 ff")).line().as_str()), ("bytes:6100", "bytes:00ff"));
        assert!(
            Input::parse(&json!("hex:0")).is_err()
                && Input::parse(&json!("what")).is_err()
                && Input::parse(&json!("buf:0")).is_err()
        );
        let r = results("noise\nRIVEN 0 -1 6100\nRIVEN 1 0xffffffffffffffff\n RIVEN 2 x\n", Returns::Bits(32));
        assert_eq!(r[&0], Ok(Outcome { ret: 0xffff_ffff, buffers: vec![vec![0x61, 0]] }));
        assert_eq!(r[&1].as_ref().unwrap().ret, 0xffff_ffff);
        assert!(r[&2].is_err() && r.len() == 3);
        assert_eq!(Returns::Float(32).read("1.5"), Some(1.5f32.to_bits() as u64));
        assert_eq!(Returns::None.read("-"), Some(0));
    }

    #[test]
    fn variations_are_new_and_repeatable() {
        let given = vec![vec![Input::Int(5), Input::Text(b"abc\0".to_vec())]];
        let v = vary(&given, 24, 0x1000);
        assert_eq!((v.len(), &v), (24, &vary(&given, 24, 0x1000)));
        assert!(!v.contains(&given[0]));
        for c in &v {
            let Input::Text(t) = &c[1] else { panic!() };
            assert_eq!(t.iter().position(|b| *b == 0), Some(t.len() - 1), "still one string");
        }
        assert!(vary(&[vec![]], 24, 1).is_empty(), "nothing to vary");
    }
}

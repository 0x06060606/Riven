//! Tools backed by the built-in analysis engine.

use super::{Args, Output, Workspace, def};
use crate::llm::ToolDef;
use crate::re::analysis::XKind;
use crate::re::image::{Arch, Format};
use crate::re::notes::Finding;
use crate::re::{Binary, parse_num};
use crate::workspace::State;
use anyhow::{Context, Result, anyhow, bail};
use regex::RegexBuilder;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashSet};
use std::fmt::Write;

const TARGET: &str = "Address (0x…), function or import name, `name+0x10`, or `off:0x…` for a file offset";

pub fn has(name: &str) -> bool {
    NAMES.contains(&name)
}

pub const NAMES: &[&str] = &[
    "workspace",
    "find_binaries",
    "add_to_workspace",
    "search_workspace",
    "mark_rewritten",
    "open_target",
    "overview",
    "functions",
    "function",
    "disassemble",
    "xrefs",
    "call_graph",
    "strings",
    "imports",
    "read_bytes",
    "search_bytes",
    "decode",
    "annotate",
    "record_finding",
    "patch_bytes",
    "compare_versions",
    "carry_notes",
    "define_struct",
    "use_struct",
    "structs",
];

pub fn defs() -> Vec<ToolDef> {
    let page = |mut v: Value| {
        v["offset"] = json!({"type": "integer", "description": "Rows to skip"});
        v["limit"] = json!({"type": "integer", "description": "Rows to return"});
        v
    };
    let t = json!({"type": "string", "description": TARGET});
    let mut v = vec![
        def(
            "workspace",
            "List the binaries in the workspace with their kind, size, function count, rewrite progress and which of the others they import from. Use this first when several files are open.",
            json!({"filter": {"type": "string", "description": "Case-insensitive regex on the path"}}),
            &[],
        ),
        def(
            "find_binaries",
            "Find executable files on disk around the open ones, whether or not they are open yet. Takes a file name, part of a path, or a pattern such as `*.dll`.",
            json!({"pattern": {"type": "string"}}),
            &["pattern"],
        ),
        def(
            "add_to_workspace",
            "Open more binaries yourself, without asking the analyst. Takes file names, paths as the program itself uses them (`bin\\win64\\launcher.dll`), full paths, folders, or patterns such as `bin/win64/*.dll`. Files are found near the open ones. The current target stays the same; read the new files by passing `file` to the other tools.",
            json!({"paths": {"type": "array", "items": {"type": "string"}}}),
            &["paths"],
        ),
        def(
            "search_workspace",
            "Search every analysed binary at once for strings, function names, imports or exports. Use it to find which file something lives in.",
            json!({"pattern": {"type": "string", "description": "Case-insensitive regex"},
                "in": {"type": "string", "enum": ["all", "strings", "functions", "imports", "exports"]},
                "limit": {"type": "integer", "description": "Hits per file, default 15"}}),
            &["pattern"],
        ),
        def(
            "open_target",
            "Make a binary the current target and return its overview. Takes a name from the workspace or a path to any file; a folder adds every binary in it to the workspace.",
            json!({"path": {"type": "string"}}),
            &["path"],
        ),
        def(
            "overview",
            "Summary of the current target: format, sections with entropy, hardening, detected algorithms and packers, capabilities suggested by imports, and names and findings saved earlier. Start here.",
            json!({}),
            &[],
        ),
        def(
            "functions",
            "List functions with size, caller count and name. A ✓ marks those already rewritten.",
            page(json!({
                "rewritten": {"type": "boolean", "description": "Only functions that are (true) or are not yet (false) marked as rewritten"},
                "filter": {"type": "string", "description": "Case-insensitive regex on the name"},
                "sort": {"type": "string", "enum": ["address", "size", "callers"]}
            })),
            &[],
        ),
        def(
            "function",
            "Everything about one function in one call: callers, callees, strings, and annotated disassembly. Accepts any address inside the function.",
            page(json!({"target": t})),
            &["target"],
        ),
        def(
            "disassemble",
            "Disassemble from an exact address, whether or not it is a known function.",
            json!({"target": t, "count": {"type": "integer", "description": "Instructions, default 40"}}),
            &["target"],
        ),
        def(
            "xrefs",
            "Every reference to an address, string, import or function: calls, jumps, reads, writes and pointers in data. Import names cover their thunks.",
            page(json!({"target": t})),
            &["target"],
        ),
        def(
            "call_graph",
            "Tree of callers or callees around a function.",
            json!({"target": t,
                "direction": {"type": "string", "enum": ["callees", "callers"]},
                "depth": {"type": "integer", "description": "1 to 6, default 2"}}),
            &["target"],
        ),
        def(
            "strings",
            "Search ASCII and UTF-16 strings. Shows the functions that use each one.",
            page(json!({"filter": {"type": "string", "description": "Case-insensitive regex on the text"},
                "referenced": {"type": "boolean", "description": "Only strings that code refers to"}})),
            &[],
        ),
        def(
            "imports",
            "Imported functions by library with the number of references, plus exports.",
            json!({"filter": {"type": "string", "description": "Case-insensitive regex"}}),
            &[],
        ),
        def(
            "read_bytes",
            "Read raw bytes as a hex dump, or as an array of integers or pointers.",
            json!({"target": t, "length": {"type": "integer", "description": "Bytes, default 128, at most 4096"},
                "as": {"type": "string", "enum": ["hex", "u8", "u16", "u32", "u64", "pointers"]}}),
            &["target"],
        ),
        def(
            "search_bytes",
            "Find a byte pattern. `??` matches any byte.",
            json!({"pattern": {"type": "string", "description": "For example `48 8b ?? 24 08`"},
                "limit": {"type": "integer"}}),
            &["pattern"],
        ),
        def(
            "decode",
            "Transform bytes without running code: decrypt or decode data from the target or given inline. Use this instead of computing by hand.",
            json!({
                "target": {"type": "string", "description": format!("Read input here. {TARGET}")},
                "length": {"type": "integer", "description": "Bytes to read at target"},
                "hex": {"type": "string", "description": "Inline input as hex"},
                "text": {"type": "string", "description": "Inline input as text"},
                "steps": {"type": "array", "description": "Applied in order", "items": {"type": "object", "properties": {
                    "op": {"type": "string", "enum": ["xor", "add", "sub", "rol", "ror", "not", "reverse", "rc4", "base64", "hex", "inflate", "xor_brute"]},
                    "key": {"type": "string", "description": "Hex (`0x41`, `de ad be ef`) or `text:secret`"}},
                    "required": ["op"]}}}),
            &["steps"],
        ),
        def(
            "annotate",
            "Name an address or attach a comment. Shown in every later disassembly and saved for future sessions. Rename functions as soon as you understand them.",
            json!({"target": t, "name": {"type": "string"}, "comment": {"type": "string"}}),
            &["target"],
        ),
        def(
            "record_finding",
            "Save a conclusion worth keeping, with the address that proves it.",
            json!({"title": {"type": "string"}, "detail": {"type": "string"}, "target": t,
                "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                "confidence": {"type": "string", "enum": ["confirmed", "inferred"], "description": "confirmed only when read directly from code or bytes"}}),
            &["title", "confidence"],
        ),
        def(
            "mark_rewritten",
            "Record that a function has been rewritten in project code, so progress on a larger rewrite is tracked across sessions.",
            json!({"target": t, "path": {"type": "string", "description": "Source file, optionally with :line"},
                "status": {"type": "string", "enum": ["partial", "written", "verified"], "description": "verified only after comparing behaviour with the original. Use check_rewrite for that if it is available; it sets this by itself"}}),
            &["target", "path", "status"],
        ),
        def(
            "patch_bytes",
            "Write a patched copy of the target. The original is never changed. Needs approval.",
            json!({"output": {"type": "string", "description": "Path of the new file"},
                "patches": {"type": "array", "items": {"type": "object", "properties": {
                    "target": {"type": "string"}, "bytes": {"type": "string", "description": "Hex"}}, "required": ["target", "bytes"]}}}),
            &["output", "patches"],
        ),
        def(
            "compare_versions",
            "Compare a file with an earlier version of it: which functions changed, were added or removed. Also works when the old file is gone, if Riven has notes on it.",
            page(
                json!({"old": {"type": "string", "description": "The earlier version, in the workspace. Default: the latest one with the same name that Riven has notes on"},
                "show": {"type": "string", "enum": ["changed", "added", "removed"]}}),
            ),
            &[],
        ),
        def(
            "carry_notes",
            "Take names, comments, findings and rewrite marks from an earlier version over to this file, matching functions by their code. Existing notes stay. It says which ones sit on code that changed.",
            json!({"old": {"type": "string", "description": "As for compare_versions"}}),
            &[],
        ),
        def(
            "use_struct",
            "Say that a register holds a pointer to a struct. Riven follows it through copies, the stack and calls, and disassembly then shows `Player.health` beside `[rbx + 0x14]`. It also lists offsets that are used but not defined yet, so start here when you recover a layout; the struct need not exist.",
            json!({"target": {"type": "string", "description": format!("Where it holds: the start of a function for an argument, or an exact instruction. {TARGET}")},
                "register": {"type": "string", "description": "Such as rcx, rdi or x0"},
                "name": {"type": "string", "description": "The struct"},
                "follow_calls": {"type": "boolean", "description": "Carry it into called functions, default true"},
                "remove": {"type": "boolean"}}),
            &["target", "register"],
        ),
        def(
            "define_struct",
            "Create a struct or change some of its fields. Saved with the file and shared with everyone working on it. Fields you do not mention stay.",
            json!({"name": {"type": "string"},
                "size": {"type": "integer", "description": "Bytes, if known, for example from an allocation"},
                "fields": {"type": "array", "items": {"type": "object", "properties": {
                    "offset": {"type": ["integer", "string"], "description": "Such as 20 or 0x14"},
                    "name": {"type": "string", "description": "Leave out to delete the field at this offset"},
                    "type": {"type": "string", "description": "As in C: `int`, `float[3]`, `Weapon*`, or another struct"},
                    "comment": {"type": "string"}}, "required": ["offset"]}},
                "remove": {"type": "boolean", "description": "Delete the whole struct"}}),
            &["name"],
        ),
        def(
            "structs",
            "Show structs as C, where they are used, and which offsets are used but not defined.",
            json!({"name": {"type": "string", "description": "Only this one"}}),
            &[],
        ),
    ];
    for d in v.iter_mut().filter(|d| {
        !matches!(d.name.as_str(), "workspace" | "find_binaries" | "add_to_workspace" | "search_workspace" | "open_target")
    }) {
        d.parameters["properties"]["file"] =
            json!({"type": "string", "description": "Binary in the workspace, by name or path. Default: the current target"});
    }
    v
}

pub fn run(ws: &Workspace, name: &str, args: &Value) -> Result<Output> {
    let a = Args(args);
    match name {
        "open_target" => return open_target(ws, &a.str("path")?),
        "add_to_workspace" => return add_to_workspace(ws, args),
        "find_binaries" => return find_binaries(ws, &a.str("pattern")?),
        "workspace" => return Ok(Output::text(list(ws, regex(&a)?))),
        "search_workspace" => return search_workspace(ws, a),
        // Inline input needs no binary.
        "decode" if a.opt("hex").is_some() || a.opt("text").is_some() => return decode(None, a),
        _ => {}
    }
    let b = ws.pick(a.opt("file").as_deref())?;
    let file = b.img.path.clone();
    let b = &*b;
    let out = match name {
        "overview" => Ok(Output::text(overview(b))),
        "functions" => functions(b, a),
        "function" => function(ws, b, a),
        "disassemble" => disassemble(b, a),
        "xrefs" => xrefs(ws, b, a),
        "call_graph" => call_graph(b, a),
        "strings" => strings(b, a),
        "imports" => imports(b, a),
        "read_bytes" => read_bytes(b, a),
        "search_bytes" => search_bytes(b, a),
        "decode" => decode(Some(b), a),
        "annotate" => annotate(b, a),
        "record_finding" => record_finding(b, a),
        "mark_rewritten" => mark_rewritten(ws, b, a),
        "patch_bytes" => patch_bytes(ws, b, a),
        "compare_versions" => super::versions::compare(ws, b, a),
        "carry_notes" => super::versions::carry(ws, b, a),
        "define_struct" => super::types::define(b, a),
        "use_struct" => super::types::apply(b, a),
        "structs" => super::types::list(b, a),
        _ => bail!("there is no tool named `{name}`"),
    }?;
    Ok(Output { file: Some(file), ..out })
}

fn open_target(ws: &Workspace, path: &str) -> Result<Output> {
    let p = match ws.pick(Some(path)) {
        Ok(b) => b.img.path.clone(),
        Err(_) => match &ws.locate(path)[..] {
            [] => bail!("{path} was not found. Try find_binaries with part of the name, or give the full path."),
            [p] => p.clone(),
            v => bail!("`{path}` matches several files; give one of these paths:\n{}", paths(v, 20)),
        },
    };
    if p.is_dir() {
        let n = ws.add_folder(&p, false)?;
        ws.analyse(|| {});
        return Ok(Output { opened: true, ..Output::text(format!("{n} binaries found\n{}", list(ws, None))) });
    }
    let b = ws.open(&p)?;
    Ok(Output { opened: true, file: Some(b.img.path.clone()), ..Output::text(format!("{}{}", overview(&b), related(ws, &b))) })
}

fn paths(v: &[std::path::PathBuf], max: usize) -> String {
    let mut l: Vec<String> = v.iter().take(max).map(|p| format!("  {}", p.display())).collect();
    if v.len() > max {
        l.push(format!("  … {} more", v.len() - max));
    }
    l.join("\n")
}

/// Files a binary refers to that could be added next.
pub fn related(ws: &Workspace, b: &Binary) -> String {
    let v = ws.related(b);
    if v.is_empty() {
        return String::new();
    }
    format!(
        "\nfiles {} refers to that are on disk but not open (add_to_workspace opens them):\n{}\n",
        b.img.file_name(),
        paths(&v, 25)
    )
}

fn find_binaries(ws: &Workspace, pattern: &str) -> Result<Output> {
    let v = ws.locate(pattern);
    let open: HashSet<std::path::PathBuf> = ws.entries().into_iter().map(|e| e.path).collect();
    let mut o = String::new();
    for p in v.iter().take(200) {
        let size = std::fs::metadata(p).map_or(0, |m| m.len());
        let _ = writeln!(o, "{size:>10}  {}{}", p.display(), if open.contains(p) { "  (open)" } else { "" });
    }
    let _ = write!(o, "[{} files{}]", v.len(), if v.len() > 200 { ", 200 shown" } else { "" });
    if v.is_empty() {
        o.push_str("\nOnly folders of open programs are searched. list_dir shows any other folder.");
    }
    Ok(Output::text(o))
}

/// Most files one call may open; a folder can be added for more.
const MAX_ADD: usize = 100;

/// The paths an `add_to_workspace` call names.
pub fn wanted(args: &Value) -> Vec<String> {
    match &args["paths"] {
        Value::Array(v) => v.iter().filter_map(|p| p.as_str().map(String::from)).collect(),
        Value::String(s) => vec![s.clone()],
        _ => vec![],
    }
}

fn add_to_workspace(ws: &Workspace, args: &Value) -> Result<Output> {
    use rayon::prelude::*;
    let want = wanted(args);
    if want.is_empty() {
        bail!("missing argument `paths`");
    }
    let mut o = String::new();
    let mut files = vec![];
    let mut added = 0;
    for w in &want {
        let v = ws.locate(w);
        match &v[..] {
            [] => {
                let _ =
                    writeln!(o, "{w}: not found near the open files. Try find_binaries with part of the name, or a full path.");
            }
            [d] if d.is_dir() => {
                let n = ws.add_folder(d, false)?;
                ws.analyse(|| {});
                added += n;
                let _ = writeln!(o, "{}: {n} binaries; call workspace to list them", d.display());
            }
            v if v.len() > 1 && !w.contains('*') => {
                let _ = writeln!(o, "{w}: several files match; name one by its path:\n{}", paths(v, 20));
            }
            v => files.extend(v.iter().cloned()),
        }
    }
    files.dedup();
    if files.len() > MAX_ADD {
        let _ = writeln!(o, "only the first {MAX_ADD} of {} files were opened; add the folder to open all", files.len());
        files.truncate(MAX_ADD);
    }
    let before = ws.current();
    let done: Vec<_> = files.par_iter().map(|p| (p, ws.load(p))).collect();
    for (p, r) in done {
        let _ = match r {
            Ok(b) => {
                added += 1;
                let ex: Vec<String> = b.img.exports.iter().take(8).map(|e| e.0.clone()).collect();
                let ex = match b.img.exports.len() {
                    0 => String::new(),
                    n => format!("; {n} exports: {}{}", ex.join(", "), if n > 8 { ", …" } else { "" }),
                };
                writeln!(
                    o,
                    "opened {} ({}): {}, {} functions{ex}",
                    b.img.file_name(),
                    p.display(),
                    b.img.kind,
                    b.an.functions.len()
                )
            }
            Err(e) => writeln!(o, "{}: {e:#}", p.display()),
        };
    }
    // The first file ever opened has to be the target.
    if before.is_none()
        && let Some(b) = ws.ready().first()
    {
        ws.target(b.clone());
    }
    let _ = write!(o, "[{} binaries in the workspace]", ws.entries().len());
    Ok(Output { ok: added > 0, opened: added > 0, ..Output::text(o) })
}

/// (functions rewritten, functions, bytes rewritten, bytes).
pub fn progress(b: &Binary) -> (usize, usize, u64, u64) {
    let n = b.notes.read().unwrap();
    let own = b.an.functions.iter().filter(|f| !b.an.thunks.contains_key(&f.addr));
    own.fold((0, 0, 0, 0), |(d, t, db, tb), f| {
        let (done, size) = (n.ports.contains_key(&f.addr), f.end - f.addr);
        (d + usize::from(done), t + 1, db + if done { size } else { 0 }, tb + size)
    })
}

/// The workspace as text.
pub fn list(ws: &Workspace, filter: Option<regex::Regex>) -> String {
    let all = ws.entries();
    let cur = ws.current().map(|b| b.img.path.clone());
    let mut o = format!("project folder (code goes here): {}\n", ws.project().display());
    for f in ws.folders() {
        let _ = writeln!(o, "folder: {}", f.display());
    }
    let hits: Vec<_> = all.iter().filter(|e| filter.as_ref().is_none_or(|r| r.is_match(&e.label))).collect();
    for e in hits.iter().take(150) {
        let mark = if cur.as_ref() == Some(&e.path) { "*" } else { " " };
        let _ = write!(o, "{mark} {}  {}  {} bytes", e.label, e.kind, e.size);
        match &e.state {
            State::Ready(b) => {
                let _ = write!(o, "  {} functions", b.an.functions.len());
                let (d, t, db, tb) = progress(b);
                if d > 0 {
                    let _ = write!(o, "  rewritten {d}/{t} ({}% of code)", db * 100 / tb.max(1));
                }
                let file = |l: &str| l.trim_end_matches(" (delay)").rsplit(['/', '\\']).next().unwrap_or(l).to_lowercase();
                let libs: Vec<String> = b.img.libs.iter().map(|l| file(l)).collect();
                let uses: Vec<String> = all.iter().map(|x| file(&x.label)).filter(|n| libs.contains(n)).collect();
                if !uses.is_empty() {
                    let _ = write!(o, "  uses {}", join(&uses, 12));
                }
            }
            State::Pending => o.push_str("  still being analysed"),
            State::OnDemand => o.push_str("  not analysed yet; name it in a call to load it"),
            State::Failed(e) => {
                let _ = write!(o, "  failed: {e}");
            }
        }
        o.push('\n');
    }
    if hits.len() > 150 {
        let _ = writeln!(o, "… {} more; use a filter", hits.len() - 150);
    }
    let _ = write!(o, "[{} binaries; * is the current target]", all.len());
    if let Some(b) = ws.current().filter(|_| filter.is_none()) {
        o.push_str(&related(ws, &b));
    }
    o
}

fn search_workspace(ws: &Workspace, a: Args) -> Result<Output> {
    use rayon::prelude::*;
    let re = RegexBuilder::new(&a.str("pattern")?).case_insensitive(true).build().map_err(|e| anyhow!("bad pattern: {e}"))?;
    let kind = a.opt("in").unwrap_or_else(|| "all".into());
    let want = |k: &str| kind == "all" || kind == k;
    let lim = a.num("limit", 15).clamp(1, 200);
    let ready = ws.ready();
    let parts: Vec<(usize, String)> = ready
        .par_iter()
        .filter_map(|b| {
            let mut hits = vec![];
            if want("exports") {
                hits.extend(
                    b.img.exports.iter().filter(|e| re.is_match(&e.0)).map(|e| format!("  export    {:#x}  {}", e.1, e.0)),
                );
            }
            if want("imports") {
                hits.extend(
                    b.img
                        .imports
                        .iter()
                        .filter(|i| re.is_match(&i.name))
                        .map(|i| format!("  import    {:#x}  {} from {}", i.slot, i.name, i.lib)),
                );
            }
            if want("functions") {
                let named = b.an.functions.iter().filter_map(|f| Some((f.addr, b.name(f.addr)?)));
                hits.extend(named.filter(|f| re.is_match(&f.1)).map(|f| format!("  function  {:#x}  {}", f.0, f.1)));
            }
            if want("strings") {
                hits.extend(b.an.strings.iter().filter(|s| re.is_match(&b.text(**s))).map(|s| {
                    let by = b.xrefs_to(s.va, s.va + s.len as u64).iter().find_map(|x| b.function_at(x.from));
                    let by = by.map(|f| format!("  <- {}", b.place(f.addr))).unwrap_or_default();
                    format!("  string    {:#x}  {}{by}", s.va, b.quoted(*s, 120))
                }));
            }
            if hits.is_empty() {
                return None;
            }
            let n = hits.len();
            hits.truncate(lim);
            let more = if n > lim { format!("\n  … {} more", n - lim) } else { String::new() };
            Some((n, format!("{} ({n})\n{}{more}\n", b.img.file_name(), hits.join("\n"))))
        })
        .collect();
    let total: usize = parts.iter().map(|p| p.0).sum();
    let mut o: String = parts.iter().map(|p| p.1.as_str()).collect();
    let _ = write!(o, "[{total} hits in {} of {} analysed binaries]", parts.len(), ready.len());
    let (done, all) = (ready.len(), ws.entries().len());
    if done < all {
        let _ = write!(o, "\n{} binaries are not analysed yet and were not searched", all - done);
    }
    Ok(Output::text(o))
}

fn mark_rewritten(ws: &Workspace, b: &Binary, a: Args) -> Result<Output> {
    let va = b.resolve(&a.str("target")?)?;
    let f = b.function_at(va).ok_or_else(|| anyhow!("{va:#x} is not inside a known function"))?;
    let path = a.str("path")?;
    let file = path.rsplit_once(':').filter(|x| x.1.parse::<u32>().is_ok()).map_or(path.as_str(), |x| x.0);
    let full = ws.resolve(file);
    if crate::workspace::is_remote(&full) && !ws.may_read(&full) || !full.is_file() {
        bail!("{file} does not exist in the project");
    }
    let status =
        a.opt("status").filter(|s| ["partial", "written", "verified"].contains(&s.as_str())).unwrap_or_else(|| "written".into());
    {
        let mut n = b.notes.write().unwrap();
        n.ports.insert(f.addr, crate::re::notes::Port { path: path.clone(), status: status.clone(), checked: 0 });
        n.source = b.img.file_name();
        n.save()?;
    }
    crate::re::prints::keep(b)?;
    let (d, t, db, tb) = progress(b);
    Ok(Output::text(format!(
        "{} is {status} in {path}; {d} of {t} functions, {}% of code",
        b.place(f.addr),
        db * 100 / tb.max(1)
    ))
    .at(f.addr, f.end))
}

fn regex(a: &Args) -> Result<Option<regex::Regex>> {
    a.opt("filter")
        .map(|f| RegexBuilder::new(&f).case_insensitive(true).build().map_err(|e| anyhow!("bad filter: {e}")))
        .transpose()
}

fn rows(shown: usize, offset: usize, total: usize) -> String {
    let end = offset + shown;
    if end < total { format!("[rows {offset}–{end} of {total}; next offset {end}]") } else { format!("[{total} total]") }
}

fn need_code(b: &Binary) -> Result<()> {
    if !b.supports_disasm() {
        bail!(
            "the built-in engine cannot disassemble {} ({}). Strings, bytes and imports still work; use an MCP engine for code.",
            b.img.arch_name,
            b.img.kind
        );
    }
    Ok(())
}

pub fn overview(b: &Binary) -> String {
    let i = &b.img;
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{}\npath: {}\nkind: {}\nsize: {} bytes\nsha256: {}",
        i.file_name(),
        i.path.display(),
        i.kind,
        i.data.len(),
        i.sha256
    );
    if i.format != Format::Raw {
        let _ = writeln!(o, "image base: {:#x}", i.base);
    }
    if let Some(e) = i.entry {
        let _ = writeln!(o, "entry: {e:#x}");
    }
    for (k, v) in &i.facts {
        let _ = writeln!(o, "{k}: {v}");
    }
    if !i.hardening.is_empty() {
        let h: Vec<String> = i.hardening.iter().map(|(n, on)| format!("{n} {}", if *on { "yes" } else { "NO" })).collect();
        let _ = writeln!(o, "hardening: {}", h.join(", "));
    }
    let _ = writeln!(
        o,
        "analysis: {} functions, {} instructions, {} xrefs, {} strings, {} imports, {} exports in {:.0?}",
        b.an.functions.len(),
        b.an.instructions,
        b.an.to.len(),
        b.an.strings.len(),
        i.imports.len(),
        i.exports.len(),
        b.took
    );
    let _ = writeln!(o, "\nsections (address, size, permissions, entropy):");
    for s in i.sections.iter().take(40) {
        let _ = writeln!(o, "  {:<18} {:<#14x} {:>9} {} {:.2}", s.name, s.va, s.vsize, s.perms(), s.entropy);
    }
    if i.sections.len() > 40 {
        let _ = writeln!(o, "  … {} more", i.sections.len() - 40);
    }
    if !b.signals.is_empty() {
        let _ = writeln!(o, "\nsignals:");
        for s in &b.signals {
            let at: Vec<String> = s.at.iter().map(|a| b.place(*a)).collect();
            let _ = writeln!(
                o,
                "  [{}] {}{}",
                s.class,
                s.name,
                if at.is_empty() { String::new() } else { format!(" at {}", at.join(", ")) }
            );
        }
    }
    if !b.caps.is_empty() {
        let _ = writeln!(o, "\ncapabilities suggested by imports (not proof of use):");
        for (c, n) in &b.caps {
            let more = if n.len() > 8 { format!(" +{}", n.len() - 8) } else { String::new() };
            let _ = writeln!(o, "  {c}: {}{more}", n[..n.len().min(8)].join(", "));
        }
    }
    if !i.libs.is_empty() {
        let _ = writeln!(o, "\nlibraries: {}", i.libs.iter().take(40).cloned().collect::<Vec<_>>().join(", "));
    }
    let (d, t, db, tb) = progress(b); // before taking the lock it also needs
    let n = b.notes.read().unwrap();
    if !n.names.is_empty() {
        let l: Vec<String> = n.names.iter().take(60).map(|(a, n)| format!("{n} ({a:#x})")).collect();
        let _ = writeln!(o, "\nnames given earlier ({}): {}", n.names.len(), l.join(", "));
    }
    if !n.ports.is_empty() {
        let _ = writeln!(o, "\nrewritten so far: {d} of {t} functions, {}% of code", db * 100 / tb.max(1));
    }
    if !n.findings.is_empty() {
        let _ = writeln!(o, "\nfindings so far:");
        for f in &n.findings {
            let _ = writeln!(
                o,
                "  [{}, {}] {}{}",
                f.severity,
                f.confidence,
                f.title,
                f.addr.map_or(String::new(), |a| format!(" at {a:#x}"))
            );
        }
    }
    if n.is_empty()
        && let Some((_, e)) = super::versions::earlier(b)
    {
        let _ = writeln!(
            o,
            "\nnew version: Riven has {} names and {} findings on an earlier {}. carry_notes brings them over; compare_versions shows what changed.",
            e.names.len(),
            e.findings.len(),
            i.file_name()
        );
    }
    if i.format == Format::Raw {
        let _ = writeln!(
            o,
            "\nNot a native executable the built-in engine parses. Strings, bytes and search work; use an MCP engine for its contents."
        );
    } else if i.kind.contains(".NET") {
        let _ = writeln!(
            o,
            "\nManaged code: the interesting logic is CIL, which native disassembly does not show. Prefer an MCP engine that reads .NET."
        );
    }
    o
}

fn functions(b: &Binary, a: Args) -> Result<Output> {
    need_code(b)?;
    let re = regex(&a)?;
    let (off, lim) = (a.num("offset", 0), a.num("limit", 60).clamp(1, 500));
    let ported: HashSet<u64> = b.notes.read().unwrap().ports.keys().copied().collect();
    let only = a.0["rewritten"].as_bool();
    let mut v: Vec<(u64, u64, usize, String)> = b
        .an
        .functions
        .iter()
        .filter(|f| only.is_none_or(|w| ported.contains(&f.addr) == w && (w || !b.an.thunks.contains_key(&f.addr))))
        .filter_map(|f| {
            let n = b.label(f.addr)?;
            re.as_ref().is_none_or(|r| r.is_match(&n)).then(|| (f.addr, f.end - f.addr, b.xrefs_to(f.addr, f.addr + 1).len(), n))
        })
        .collect();
    match a.opt("sort").as_deref() {
        Some("size") => v.sort_by_key(|f| std::cmp::Reverse(f.1)),
        Some("callers") => v.sort_by_key(|f| std::cmp::Reverse(f.2)),
        _ => {}
    }
    let mut o = String::from("address            size  refs  name\n");
    let page: Vec<_> = v.iter().skip(off).take(lim).collect();
    for (addr, size, refs, n) in &page {
        let _ = writeln!(o, "{addr:<#14x} {size:>8} {refs:>5}  {}{n}", if ported.contains(addr) { "✓ " } else { "" });
    }
    o.push_str(&rows(page.len(), off, v.len()));
    Ok(Output::text(o))
}

fn join(v: &[String], max: usize) -> String {
    let more = if v.len() > max { format!(" … +{}", v.len() - max) } else { String::new() };
    format!("{}{more}", v[..v.len().min(max)].join(", "))
}

fn insn_line(o: &mut String, i: &crate::re::disasm::Insn) {
    let _ = match &i.comment {
        Some(c) => writeln!(o, "{:#x}  {}  ; {c}", i.addr, i.text),
        None => writeln!(o, "{:#x}  {}", i.addr, i.text),
    };
}

fn function(ws: &Workspace, b: &Binary, a: Args) -> Result<Output> {
    need_code(b)?;
    let want = a.str("target")?;
    let va = b.resolve(&want)?;
    let Some(f) = b.function_at(va) else {
        if let Some(i) = b.img.imports.iter().find(|i| i.slot == va && va != 0) {
            let c: Vec<String> = b.callers(va).iter().map(|c| b.place(*c)).collect();
            return Ok(Output::text(format!(
                "{} is imported from {}; its code is not in this file.\ncallers ({}): {}",
                i.name,
                i.lib,
                c.len(),
                join(&c, 40)
            )));
        }
        bail!("{want} ({va:#x}) is not inside a known function. Try disassemble or read_bytes.");
    };
    let code = b.disasm_fn(f);
    let targets: BTreeSet<u64> = code.iter().filter_map(|i| i.target).filter(|t| *t > f.addr && *t < f.end).collect();
    let back = code.iter().filter(|i| i.target.is_some_and(|t| t <= i.addr && t >= f.addr)).count();
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{} at {:#x}–{:#x}: {} bytes, {} instructions, {} branch targets, {} backward branches",
        b.label(f.addr).unwrap_or_default(),
        f.addr,
        f.end,
        f.end - f.addr,
        code.len(),
        targets.len(),
        back
    );
    let named = |v: Vec<u64>| v.iter().map(|c| b.place(*c)).collect::<Vec<_>>();
    let (up, down) = (named(b.callers(f.addr)), named(b.callees(f)));
    let _ = writeln!(o, "callers ({}): {}", up.len(), join(&up, 20));
    let _ = writeln!(o, "calls ({}): {}", down.len(), join(&down, 50));
    let ptrs: Vec<String> = b
        .xrefs_to(f.addr, f.addr + 1)
        .iter()
        .filter(|x| matches!(x.kind, XKind::Ptr | XKind::Ref))
        .map(|x| b.place(x.from))
        .collect();
    if !ptrs.is_empty() {
        let _ = writeln!(o, "address taken at ({}): {}", ptrs.len(), join(&ptrs, 10));
    }
    // Links to the other binaries of the workspace.
    let there: Vec<String> = b
        .callees(f)
        .into_iter()
        .filter_map(|c| Workspace::import_at(b, c))
        .filter_map(|i| ws.implementation(b, i).map(|(o, va)| format!("{} = {}:{va:#x}", i.name, o.img.file_name())))
        .collect();
    if !there.is_empty() {
        let _ = writeln!(o, "implemented in this workspace: {}", join(&there, 30));
    }
    let used: Vec<String> =
        ws.importers(b, f.addr).iter().map(|(o, r)| format!("{} ({} refs)", o.img.file_name(), r.len())).collect();
    if !used.is_empty() {
        let _ = writeln!(o, "imported by: {}", join(&used, 20));
    }
    if let Some(p) = b.notes.read().unwrap().ports.get(&f.addr) {
        let proof = if p.checked > 0 { format!(", compared on {} cases", p.checked) } else { String::new() };
        let _ = writeln!(o, "rewritten in {} ({}{proof})", p.path, p.status);
    }
    let strs = b.strings_of(f);
    if !strs.is_empty() {
        let _ = writeln!(o, "strings ({}):", strs.len());
        for (_, s) in strs.iter().take(30) {
            let _ = writeln!(o, "  {:#x} {}", s.va, b.quoted(*s, 120));
        }
    }
    let (off, lim) = (a.num("offset", 0), a.num("limit", 250).clamp(1, 1500));
    let _ = writeln!(o, "\ndisassembly:");
    let page: Vec<_> = code.iter().skip(off).take(lim).collect();
    for i in &page {
        if targets.contains(&i.addr) {
            let _ = writeln!(o, "loc_{:x}:", i.addr);
        }
        insn_line(&mut o, i);
    }
    o.push_str(&rows(page.len(), off, code.len()));
    Ok(Output::text(o).at(f.addr, f.end))
}

fn disassemble(b: &Binary, a: Args) -> Result<Output> {
    need_code(b)?;
    let va = b.resolve(&a.str("target")?)?;
    let n = a.num("count", 40).clamp(1, 1000);
    let code = b.disasm(va, n * 15, n);
    let Some(last) = code.last() else { bail!("no file-backed bytes at {va:#x}") };
    let end = last.addr + last.len as u64;
    let mut o = format!("{} ({va:#x})\n", b.place(va));
    if let Some(f) = b.function_at(va)
        && let Some(i) = b.disasm_fn(f).iter().find(|i| va > i.addr && va < i.addr + i.len as u64)
    {
        let _ = writeln!(o, "[warning: this is inside the instruction at {:#x}, so the first lines are probably wrong]", i.addr);
    }
    code.iter().for_each(|i| insn_line(&mut o, i));
    Ok(Output::text(o).at(va, end))
}

fn xrefs(ws: &Workspace, b: &Binary, a: Args) -> Result<Output> {
    let va = b.resolve(&a.str("target")?)?;
    let v = b.refs(va);
    let (off, lim) = (a.num("offset", 0), a.num("limit", 60).clamp(1, 500));
    let what = b.string_at(va).filter(|s| s.va == va).map(|s| b.quoted(s, 80)).unwrap_or_else(|| b.place(va));
    let mut o = format!("references to {what} ({va:#x}):\n");
    let page: Vec<_> = v.iter().skip(off).take(lim).collect();
    for x in &page {
        let text = if b.img.is_exec(x.from) { b.disasm(x.from, 16, 1).pop().map(|i| i.text) } else { None };
        let _ = writeln!(o, "{:#x}  {:<5} {:<32} {}", x.from, x.kind.name(), b.place(x.from), text.unwrap_or_default());
    }
    o.push_str(&rows(page.len(), off, v.len()));
    let far = if off == 0 { ws.importers(b, va) } else { vec![] };
    for (other, refs) in &far {
        let _ = write!(o, "\nin {} ({}):", other.img.file_name(), refs.len());
        for x in refs.iter().take(12) {
            let _ = write!(o, "\n  {:#x}  {:<5} {}", x.from, x.kind.name(), other.place(x.from));
        }
    }
    if let Some((other, at)) = Workspace::import_at(b, va).and_then(|i| ws.implementation(b, i)) {
        let _ = write!(o, "\nimplemented in {} at {at:#x}", other.img.file_name());
    }
    if v.is_empty() && far.is_empty() {
        o.push_str("\nNone found. Computed addresses are not tracked, so this is not proof that it is unused.");
    }
    Ok(Output { focus: Some(va), touched: page.iter().map(|x| (x.from, x.from + 4)).collect(), ..Output::text(o) })
}

fn call_graph(b: &Binary, a: Args) -> Result<Output> {
    need_code(b)?;
    let va = b.resolve(&a.str("target")?)?;
    let up = a.opt("direction").as_deref() == Some("callers");
    let depth = a.num("depth", 2).clamp(1, 6);
    let root = b.function_at(va).map_or(va, |f| f.addr);
    let mut o = format!("{} of {}\n", if up { "callers" } else { "callees" }, b.place(root));
    let mut seen = HashSet::from([root]);
    let mut touched = vec![];
    let mut stack: Vec<(u64, usize)> = vec![(root, 0)];
    let mut n = 0;
    while let Some((at, d)) = stack.pop() {
        let _ = writeln!(o, "{}{}", "  ".repeat(d), b.place(at));
        n += 1;
        if n >= 400 {
            o.push_str("… stopped at 400 nodes; use a smaller depth\n");
            break;
        }
        if d >= depth {
            continue;
        }
        let next = if up { b.callers(at) } else { b.function(at).map(|f| b.callees(f)).unwrap_or_default() };
        if let Some(f) = b.function(at) {
            touched.push((f.addr, f.end));
        }
        for c in next.into_iter().rev() {
            if seen.insert(c) {
                stack.push((c, d + 1));
            }
        }
    }
    o.push_str("(each function is listed once)");
    Ok(Output { focus: Some(root), touched, ..Output::text(o) })
}

fn strings(b: &Binary, a: Args) -> Result<Output> {
    let re = regex(&a)?;
    let used = a.flag("referenced");
    let (off, lim) = (a.num("offset", 0), a.num("limit", 60).clamp(1, 500));
    let hits: Vec<_> =
        b.an.strings
            .iter()
            .filter(|s| re.as_ref().is_none_or(|r| r.is_match(&b.text(**s))))
            .filter(|s| !used || !b.xrefs_to(s.va, s.va + s.len as u64).is_empty())
            .collect();
    let mut o = String::new();
    let page: Vec<_> = hits.iter().skip(off).take(lim).collect();
    for s in &page {
        let mut by: Vec<String> = b
            .xrefs_to(s.va, s.va + s.len as u64)
            .iter()
            .map(|x| b.function_at(x.from).map_or_else(|| b.place(x.from), |f| b.place(f.addr)))
            .collect();
        by.dedup();
        let by = if by.is_empty() { String::new() } else { format!("  <- {}", join(&by, 4)) };
        let _ = writeln!(o, "{:#x}  {}{by}", s.va, b.quoted(***s, 200));
    }
    o.push_str(&rows(page.len(), off, hits.len()));
    Ok(Output { touched: page.iter().map(|s| (s.va, s.va + s.len as u64)).collect(), ..Output::text(o) })
}

fn imports(b: &Binary, a: Args) -> Result<Output> {
    let re = regex(&a)?;
    let ok = |s: &str| re.as_ref().is_none_or(|r| r.is_match(s));
    let mut o = String::new();
    let mut lib = None;
    let mut n = 0;
    for i in b.img.imports.iter().filter(|i| ok(&i.name) || ok(&i.lib)) {
        if n == 400 {
            o.push_str("… more; use a filter\n");
            break;
        }
        if lib != Some(&i.lib) {
            let _ = writeln!(o, "{}:", if i.lib.is_empty() { "(library not recorded)" } else { &i.lib });
            lib = Some(&i.lib);
        }
        let refs = if i.slot == 0 { 0 } else { b.refs(i.slot).iter().filter(|x| x.kind != XKind::Ptr).count() };
        let _ = writeln!(o, "  {:<40} {:#x}  {refs} refs", i.name, i.slot);
        n += 1;
    }
    let ex: Vec<String> = b.img.exports.iter().filter(|e| ok(&e.0)).map(|(n, a)| format!("  {a:#x}  {n}")).collect();
    let _ = write!(o, "{n} imports shown");
    if !ex.is_empty() {
        let _ = write!(o, "\nexports ({}):\n{}", ex.len(), ex[..ex.len().min(200)].join("\n"));
    }
    Ok(Output::text(o))
}

pub fn hexdump(va: u64, d: &[u8]) -> String {
    let mut o = String::new();
    for (i, row) in d.chunks(16).enumerate() {
        let hex: Vec<String> = row.iter().map(|b| format!("{b:02x}")).collect();
        let asc: String = row.iter().map(|b| if (0x20..0x7f).contains(b) { *b as char } else { '.' }).collect();
        let _ = writeln!(o, "{:#x}  {:<47}  {asc}", va + i as u64 * 16, hex.join(" "));
    }
    o
}

fn read_bytes(b: &Binary, a: Args) -> Result<Output> {
    let va = b.resolve(&a.str("target")?)?;
    let n = a.num("length", 128).clamp(1, 4096);
    let d = b.img.bytes(va, n).ok_or_else(|| match b.img.section_at(va) {
        Some(s) => anyhow!("{va:#x} is in {} but has no bytes in the file (zero-filled at run time)", s.name),
        None => anyhow!("{va:#x} is not mapped"),
    })?;
    let ints = |w: usize| -> String {
        d.chunks_exact(w)
            .map(|c| {
                let mut v = [0u8; 8];
                v[..w].copy_from_slice(c);
                format!("{:#x}", u64::from_le_bytes(v))
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let body = match a.opt("as").as_deref() {
        Some("u8") => ints(1),
        Some("u16") => ints(2),
        Some("u32") => ints(4),
        Some("u64") => ints(8),
        Some("pointers") => {
            let w = b.img.arch.bits() as u64 / 8;
            let mut o = String::new();
            for i in 0..d.len() as u64 / w {
                let at = va + i * w;
                let p = b.img.ptr(at).unwrap_or(0);
                let to = if p != 0 && b.img.section_at(p).is_some() {
                    b.string_at(p)
                        .filter(|s| s.va == p && !b.img.is_exec(p))
                        .map(|s| b.quoted(s, 80))
                        .unwrap_or_else(|| b.place(p))
                } else {
                    String::new()
                };
                let _ = writeln!(o, "{at:#x}  {p:#x}  {to}");
            }
            o
        }
        _ => hexdump(va, d),
    };
    let short = if d.len() < n { format!("\n[section ends after {} bytes]", d.len()) } else { String::new() };
    Ok(Output::text(format!("{} ({va:#x})\n{body}{short}", b.place(va))).at(va, va + d.len() as u64))
}

fn search_bytes(b: &Binary, a: Args) -> Result<Output> {
    let pat = a.str("pattern")?;
    let compact: String = pat.replace("0x", "").chars().filter(|c| !c.is_whitespace() && *c != ',').collect();
    if compact.is_empty() || !compact.is_ascii() || !compact.len().is_multiple_of(2) {
        bail!("`{pat}` is not a byte pattern; write two hex digits per byte, such as `48 8b ?? 08`");
    }
    let mut re = String::from("(?s-u)");
    for p in compact.as_bytes().chunks(2) {
        match p {
            b"??" => re.push('.'),
            _ => {
                let s = std::str::from_utf8(p)?;
                let v = u8::from_str_radix(s, 16).map_err(|_| anyhow!("`{s}` is not a hex byte"))?;
                let _ = write!(re, "\\x{v:02x}");
            }
        }
    }
    let re = regex::bytes::Regex::new(&re)?;
    let lim = a.num("limit", 40).clamp(1, 500);
    let hits: Vec<usize> = re.find_iter(&b.img.data).map(|m| m.start()).take(lim + 1).collect();
    let mut o = String::new();
    let mut touched = vec![];
    for h in hits.iter().take(lim) {
        let _ = match b.img.off_to_va(*h) {
            Some(va) => {
                touched.push((va, va + compact.len() as u64 / 2));
                writeln!(o, "{va:#x}  {}  (file offset {h:#x})", b.place(va))
            }
            None => writeln!(o, "file offset {h:#x} (not mapped)"),
        };
    }
    let _ = write!(o, "[{}{} matches]", hits.len().min(lim), if hits.len() > lim { "+" } else { "" });
    Ok(Output { touched, ..Output::text(o) })
}

fn hex_bytes(s: &str) -> Result<Vec<u8>> {
    let mut out = vec![];
    for t in s.replace("0x", " ").replace("0X", " ").replace("\\x", " ").split([' ', '\t', '\r', '\n', ',']) {
        if !t.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("`{s}` is not hex");
        }
        // A digit too many or too few would shift every byte after it.
        if t.len() > 1 && t.len() % 2 == 1 {
            bail!("`{t}` has an odd number of hex digits; write two for each byte");
        }
        out.extend(t.as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()));
    }
    Ok(out)
}

/// Bytes given as hex text. A bare JSON number is refused: whether 90 means
/// 0x90 or 0x5a is anyone's guess, and a wrong guess goes unnoticed.
fn hex_arg(a: &Args, k: &str) -> Result<Vec<u8>> {
    if a.0[k].is_number() {
        bail!("`{k}` must be hex in a string, such as \"90 90\", not a number");
    }
    hex_bytes(&a.str(k)?)
}

fn base64(d: &[u8]) -> Result<Vec<u8>> {
    let (mut acc, mut bits, mut out) = (0u32, 0, vec![]);
    for c in d {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | 0 => break,
            c if c.is_ascii_whitespace() => continue,
            _ => bail!("byte {c:#04x} is not base64"),
        };
        acc = acc << 6 | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}

fn rc4(d: &mut [u8], key: &[u8]) {
    let mut s: Vec<u8> = (0..=255).collect();
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let (mut i, mut j) = (0u8, 0u8);
    for b in d {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[i as usize]);
        s.swap(i as usize, j as usize);
        *b ^= s[s[i as usize].wrapping_add(s[j as usize]) as usize];
    }
}

/// The deflate stream inside a gzip member.
fn gzip_body(d: &[u8]) -> Option<&[u8]> {
    let flags = *d.strip_prefix(&[0x1f, 0x8b, 8])?.first()?;
    let mut at = 10;
    if flags & 4 != 0 {
        at += 2 + u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?) as usize;
    }
    for f in [8, 16] {
        if flags & f != 0 {
            at += d.get(at..)?.iter().position(|b| *b == 0)? + 1;
        }
    }
    d.get(at + if flags & 2 != 0 { 2 } else { 0 }..)
}

pub fn transform(mut d: Vec<u8>, steps: &[Value]) -> Result<(Vec<u8>, String)> {
    let mut notes = String::new();
    for st in steps {
        let op = st["op"].as_str().ok_or_else(|| anyhow!("each step needs an `op`"))?;
        let key = match &st["key"] {
            Value::String(s) => match s.strip_prefix("text:") {
                Some(t) => t.as_bytes().to_vec(),
                None => hex_bytes(s).context("key (use `text:` for a text key)")?,
            },
            Value::Number(n) => {
                let byte = n.as_u64().and_then(|n| u8::try_from(n).ok());
                vec![byte.ok_or_else(|| anyhow!("a key of more than one byte must be hex in a string, such as \"12 34\""))?]
            }
            _ => vec![],
        };
        let keyed = |d: &mut Vec<u8>, f: fn(u8, u8) -> u8| -> Result<()> {
            if key.is_empty() {
                bail!("`{op}` needs a key");
            }
            d.iter_mut().zip(key.iter().cycle()).for_each(|(b, k)| *b = f(*b, *k));
            Ok(())
        };
        match op {
            "xor" => keyed(&mut d, |b, k| b ^ k)?,
            "add" => keyed(&mut d, u8::wrapping_add)?,
            "sub" => keyed(&mut d, u8::wrapping_sub)?,
            "rol" => keyed(&mut d, |b, k| b.rotate_left(k as u32 & 7))?,
            "ror" => keyed(&mut d, |b, k| b.rotate_right(k as u32 & 7))?,
            "not" => d.iter_mut().for_each(|b| *b = !*b),
            "reverse" => d.reverse(),
            "rc4" if key.is_empty() => bail!("`rc4` needs a key"),
            "rc4" => rc4(&mut d, &key),
            "base64" => d = base64(&d)?,
            "hex" => d = hex_bytes(std::str::from_utf8(&d).context("input is not hex text")?)?,
            "inflate" => {
                // Accept zlib, gzip and raw deflate.
                const MAX: usize = 64 << 20;
                let raw = gzip_body(&d).unwrap_or(&d);
                d = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&d, MAX)
                    .or_else(|_| miniz_oxide::inflate::decompress_to_vec_with_limit(raw, MAX))
                    .map_err(|e| anyhow!("not deflate data: {e}"))?;
            }
            "xor_brute" => {
                let score = |k: u8| {
                    d.iter()
                        .map(|b| match b ^ k {
                            b' ' | b'a'..=b'z' => 3i64,
                            b'A'..=b'Z' | b'0'..=b'9' => 2,
                            0x20..0x7f | b'\n' | b'\r' | b'\t' | 0 => 1,
                            _ => -4,
                        })
                        .sum::<i64>()
                };
                let mut ks: Vec<(i64, u8)> = (0..=255).map(|k| (score(k), k)).collect();
                ks.sort_by_key(|k| std::cmp::Reverse(k.0));
                let _ = writeln!(notes, "single-byte xor candidates:");
                for (_, k) in ks.iter().take(4) {
                    let t: String = d
                        .iter()
                        .take(60)
                        .map(|b| b ^ k)
                        .map(|b| if (0x20..0x7f).contains(&b) { b as char } else { '.' })
                        .collect();
                    let _ = writeln!(notes, "  {k:#04x}: {t}");
                }
                let k = ks[0].1;
                d.iter_mut().for_each(|b| *b ^= k);
            }
            _ => bail!("unknown op `{op}`"),
        }
    }
    Ok((d, notes))
}

fn decode(b: Option<&Binary>, a: Args) -> Result<Output> {
    let mut out = Output::text("");
    let input = if a.opt("hex").is_some() {
        hex_arg(&a, "hex")?
    } else if let Some(t) = a.opt("text") {
        t.into_bytes()
    } else {
        let b = b.ok_or_else(|| anyhow!("no target is open"))?;
        let va = b.resolve(&a.str("target").context("give `target`, `hex` or `text`")?)?;
        let n = match a.num("length", 0) {
            0 => b.string_at(va).map_or(64, |s| (s.va + s.len as u64 - va) as usize),
            n => n.min(1 << 20),
        };
        let d = b.img.bytes(va, n).ok_or_else(|| anyhow!("no file-backed bytes at {va:#x}"))?;
        out = out.at(va, va + d.len() as u64);
        d.to_vec()
    };
    let steps = a.0["steps"].as_array().cloned().unwrap_or_default();
    let (d, notes) = transform(input, &steps)?;
    let text = String::from_utf8_lossy(&d);
    let clean =
        !d.is_empty() && text.chars().filter(|c| c.is_control() && !c.is_whitespace() || *c == '\u{fffd}').count() * 10 < d.len();
    let cut = d.len().min(1024);
    out.text = format!("{notes}{} bytes\n{}{}", d.len(), hexdump(0, &d[..cut]), if cut < d.len() { "…\n" } else { "" });
    if clean {
        let t: String = text.chars().take(4000).collect();
        let _ = write!(out.text, "text: {t:?}");
    }
    Ok(out)
}

fn annotate(b: &Binary, a: Args) -> Result<Output> {
    let va = b.resolve(&a.str("target")?)?;
    let (name, comment) = (a.opt("name"), a.opt("comment"));
    if name.is_none() && comment.is_none() {
        bail!("give a `name`, a `comment`, or both");
    }
    let before = b.place(va);
    let spot = crate::re::prints::spot(b, va).filter(|s| s.0 != va);
    let mut n = b.notes.write().unwrap();
    if let Some(x) = &name {
        let x = x.trim();
        if x.chars().any(|c| c.is_whitespace() || c.is_control()) || x.len() > 200 {
            bail!("a name cannot contain spaces");
        }
        if let Some((o, _)) = n.names.iter().find(|(o, v)| v.as_str() == x && **o != va) {
            bail!("`{x}` already names {o:#x}");
        }
        n.names.insert(va, x.into());
    }
    if let Some(c) = &comment {
        n.comments.insert(va, c.replace(['\n', '\r'], " "));
    }
    if let Some(s) = spot {
        n.spots.insert(va, s);
    }
    n.source = b.img.file_name();
    n.save()?;
    drop(n);
    crate::re::prints::keep(b)?;
    let end = b.function(va).map_or(va + 1, |f| f.end);
    Ok(Output::text(match (name, comment) {
        (Some(x), None) => format!("{va:#x}: {before} is now {x}"),
        (Some(x), Some(c)) => format!("{va:#x}: {before} is now {x}  ; {c}"),
        (_, c) => format!("{va:#x} {before}  ; {}", c.unwrap_or_default()),
    })
    .at(va, end))
}

fn record_finding(b: &Binary, a: Args) -> Result<Output> {
    let addr = a.opt("target").map(|t| b.resolve(&t)).transpose()?;
    let f = Finding {
        title: a.str("title")?,
        detail: a.opt("detail").unwrap_or_default(),
        addr,
        severity: a.opt("severity").unwrap_or_else(|| "info".into()),
        confidence: a.opt("confidence").unwrap_or_else(|| "inferred".into()),
    };
    let mut n = b.notes.write().unwrap();
    // The same title again is an update, not a second finding.
    n.findings.retain(|x| x.title != f.title);
    n.findings.push(f);
    n.source = b.img.file_name();
    n.save()?;
    let count = n.findings.len();
    drop(n);
    crate::re::prints::keep(b)?;
    Ok(Output { focus: addr, ..Output::text(format!("saved as finding {count} for this file")) })
}

fn patch_bytes(ws: &Workspace, b: &Binary, a: Args) -> Result<Output> {
    if b.img.facts.iter().any(|f| f.0 == "universal" || f.0 == "layout") {
        bail!("patching universal binaries and object files is not supported");
    }
    let out = ws.resolve(&a.str("output")?);
    let mut d = b.img.data.clone();
    let mut log = String::new();
    let mut o = Output::text("");
    for p in a.0["patches"].as_array().filter(|p| !p.is_empty()).ok_or_else(|| anyhow!("`patches` is empty"))? {
        let p = Args(p);
        let va = b.resolve(&p.str("target")?)?;
        let new = hex_arg(&p, "bytes")?;
        let off = b.img.va_to_off(va).ok_or_else(|| anyhow!("no file-backed bytes at {va:#x}"))?;
        let room = b.img.bytes(va, new.len()).map_or(0, <[u8]>::len);
        if room < new.len() {
            bail!("the patch at {va:#x} runs past the end of its section");
        }
        let old: Vec<String> = d[off..off + new.len()].iter().map(|b| format!("{b:02x}")).collect();
        d[off..off + new.len()].copy_from_slice(&new);
        let _ = writeln!(
            log,
            "{va:#x}: {} -> {}",
            old.join(" "),
            new.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
        );
        o = o.at(va, va + new.len() as u64);
    }
    use std::io::Write as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&out)
        .with_context(|| format!("cannot create {} (existing files are not replaced)", out.display()))?;
    f.write_all(&d)?;
    o.text = format!("{log}wrote {}", out.display());
    if b.img.hardening.iter().any(|h| h.0 == "Signed" && h.1) || b.img.arch == Arch::Arm64 && b.img.format == Format::MachO {
        o.text.push_str("\nThe code signature no longer matches.");
    }
    Ok(o)
}

/// Shared with the UI: parse an address-looking word.
pub fn address_word(b: &Binary, w: &str) -> Option<u64> {
    let w = w.trim_matches(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '$' | '@' | '?')));
    if let Some(v) = w.strip_prefix("0x").and_then(|_| parse_num(w)) {
        return b.img.section_at(v).map(|_| v);
    }
    if w.len() < 3 {
        return None;
    }
    b.resolve(w).ok().filter(|v| b.img.section_at(*v).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn go(input: &[u8], steps: Value) -> Vec<u8> {
        transform(input.to_vec(), steps.as_array().unwrap()).unwrap().0
    }

    #[test]
    fn transforms() {
        assert_eq!(go(b"aGVsbG8=", json!([{"op": "base64"}])), b"hello");
        assert_eq!(go(b"hello", json!([{"op": "xor", "key": "0x41"}, {"op": "xor", "key": "text:A"}])), b"hello");
        // RFC 6229-style check: "Plaintext" under "Key".
        assert_eq!(go(b"Plaintext", json!([{"op": "rc4", "key": "text:Key"}])), hex_bytes("BBF316E8D940AF0AD3").unwrap());
        let secret: Vec<u8> = b"this is a secret message".iter().map(|b| b ^ 0x5a).collect();
        assert_eq!(go(&secret, json!([{"op": "xor_brute"}])), b"this is a secret message");
        let z = miniz_oxide::deflate::compress_to_vec_zlib(b"zzz", 6);
        assert_eq!(go(&z, json!([{"op": "inflate"}])), b"zzz");
        assert!(transform(vec![1], &[json!({"op": "xor"})]).is_err());
        assert_eq!(go(b"a", json!([{"op": "xor", "key": 65}])), [b'a' ^ 65]);
        assert!(transform(vec![1], &[json!({"op": "xor", "key": 0x1234})]).is_err());
    }

    #[test]
    fn hex_is_never_guessed() {
        for s in ["de ad be ef", "0xde, 0xad,0xbe 0xef", "deadbeef", r"\xde\xad\xbe\xef", "0xDEADBEEF"] {
            assert_eq!(hex_bytes(s).unwrap(), [0xde, 0xad, 0xbe, 0xef], "{s}");
        }
        assert_eq!(hex_bytes("0x5 0x41").unwrap(), [5, 0x41]);
        assert!(hex_bytes("abc").is_err() && hex_bytes("zz").is_err() && hex_bytes("+1").is_err());
        assert!(hex_arg(&Args(&json!({"bytes": 90})), "bytes").is_err());
        assert_eq!(hex_arg(&Args(&json!({"bytes": "90"})), "bytes").unwrap(), [0x90]);
    }
}

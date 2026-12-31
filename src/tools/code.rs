//! Reading and writing project files.

use super::{Args, Output, def};
use crate::llm::ToolDef;
use crate::workspace::Workspace;
use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};
use std::fmt::Write;
use std::path::PathBuf;

pub fn has(name: &str) -> bool {
    matches!(name, "read_file" | "write_file" | "edit_file" | "search_files" | "list_dir")
}

pub fn is_edit(name: &str) -> bool {
    matches!(name, "write_file" | "edit_file")
}

pub fn defs() -> Vec<ToolDef> {
    vec![
        def(
            "read_file",
            "Read a text file. Paths are relative to the project folder.",
            json!({"path": {"type": "string"}, "offset": {"type": "integer", "description": "First line, from 0"}, "limit": {"type": "integer", "description": "Lines, default 600"}}),
            &["path"],
        ),
        def(
            "write_file",
            "Create a file, or replace all of one you have read. Creates folders as needed. Use edit_file for changes to existing files.",
            json!({"path": {"type": "string"}, "content": {"type": "string"}}),
            &["path", "content"],
        ),
        def(
            "edit_file",
            "Replace exact text in a file. `old` must match exactly, with its indentation, and appear once unless `all` is true.",
            json!({"path": {"type": "string"}, "old": {"type": "string"}, "new": {"type": "string"}, "all": {"type": "boolean"}}),
            &["path", "old", "new"],
        ),
        def(
            "search_files",
            "Search the project's text files with a regex. Returns path:line: text.",
            json!({"pattern": {"type": "string"}, "path": {"type": "string", "description": "Only paths containing this, such as `src/` or `.rs`"}, "limit": {"type": "integer"}}),
            &["pattern"],
        ),
        def(
            "list_dir",
            "List a folder with file sizes. Without a path, list every text file in the project.",
            json!({"path": {"type": "string"}}),
            &[],
        ),
    ]
}

/// A file change that has been worked out but not made.
pub struct Edit {
    pub path: PathBuf,
    pub before: String,
    pub after: String,
}

/// Work out what `write_file` or `edit_file` would do.
pub fn plan(ws: &Workspace, name: &str, args: &Value) -> Result<Edit> {
    let a = Args(args);
    let path = ws.resolve(&a.str("path")?);
    if path.is_dir() {
        bail!("{} is a folder", path.display());
    }
    let old = match std::fs::read(&path) {
        Ok(d) => Some(d),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    if old.as_ref().is_some_and(|d| d.iter().take(8000).any(|b| *b == 0)) {
        bail!("{} is a binary file and will not be overwritten", path.display());
    }
    if name == "write_file" {
        let after = args["content"].as_str().ok_or_else(|| anyhow!("missing argument `content`"))?.to_string();
        if let Some(d) = &old {
            ws.check_fresh(&path, d)?;
        }
        let before = old.map(|d| String::from_utf8_lossy(&d).into_owned()).unwrap_or_default();
        return Ok(Edit { path, before, after });
    }
    let old = old.ok_or_else(|| anyhow!("{} does not exist; use write_file to create it", path.display()))?;
    let before = String::from_utf8(old).map_err(|_| anyhow!("{} is not UTF-8 text", path.display()))?;
    let want = args["old"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("`old` is empty; use write_file to create files"))?;
    let new = args["new"].as_str().ok_or_else(|| anyhow!("missing argument `new`"))?;
    // Models write \n even when the file uses \r\n.
    let crlf = before.contains("\r\n") && !want.contains("\r\n");
    let conv = |s: &str| if crlf { s.replace('\n', "\r\n") } else { s.to_string() };
    let (want, new) = (conv(want), conv(new));
    if want == new {
        bail!("`old` and `new` are the same");
    }
    let n = before.matches(&want).count();
    let after = match n {
        0 => bail!("`old` was not found in {}. Read the file again and copy the text exactly.", path.display()),
        1 => before.replacen(&want, &new, 1),
        _ if a.flag("all") => before.replace(&want, &new),
        _ => {
            let lines: Vec<String> =
                before.match_indices(&want).take(8).map(|m| (before[..m.0].matches('\n').count() + 1).to_string()).collect();
            bail!("`old` appears {n} times, at lines {}. Include more surrounding text, or set `all`.", lines.join(", "));
        }
    };
    Ok(Edit { path, before, after })
}

/// A unified diff with a one-line summary on top.
pub fn diff(name: &str, before: &str, after: &str) -> String {
    let d = similar::TextDiff::configure().timeout(std::time::Duration::from_millis(300)).diff_lines(before, after);
    let (mut add, mut del) = (0, 0);
    for c in d.iter_all_changes() {
        match c.tag() {
            similar::ChangeTag::Insert => add += 1,
            similar::ChangeTag::Delete => del += 1,
            similar::ChangeTag::Equal => {}
        }
    }
    let kind = if before.is_empty() { " (new file)" } else { "" };
    let mut o = format!("{name}{kind}  +{add} -{del}\n");
    for h in d.unified_diff().context_radius(3).iter_hunks() {
        let _ = write!(o, "{h}");
    }
    o
}

fn show(ws: &Workspace, p: &std::path::Path) -> String {
    p.strip_prefix(ws.project()).unwrap_or(p).display().to_string()
}

pub fn preview(ws: &Workspace, e: &Edit) -> String {
    diff(&show(ws, &e.path), &e.before, &e.after)
}

pub fn run(ws: &Workspace, name: &str, args: &Value) -> Result<Output> {
    let a = Args(args);
    match name {
        "write_file" | "edit_file" => {
            let e = plan(ws, name, args)?;
            let d = preview(ws, &e);
            let first = first_change(&e.before, &e.after);
            ws.write(&e.path, e.after.into_bytes())?;
            let head = d.lines().next().unwrap_or_default().to_string();
            Ok(Output { diff: Some(d), changed: Some((e.path, first)), ..Output::text(format!("wrote {head}")) })
        }
        "read_file" => {
            let p = ws.resolve(&a.str("path")?);
            let d = std::fs::read(&p).with_context(|| format!("cannot read {}", p.display()))?;
            if d.iter().take(8000).any(|b| *b == 0) {
                bail!("{} is binary; open it with open_target", p.display());
            }
            ws.note_read(&p, &d);
            let t = String::from_utf8_lossy(&d);
            let (off, lim) = (a.num("offset", 0), a.num("limit", 600).clamp(1, 5000));
            let total = t.lines().count();
            let mut o: String = t.lines().skip(off).take(lim).map(|l| format!("{l}\n")).collect();
            if off + lim < total {
                let _ = write!(o, "[lines {off}–{} of {total}]", off + lim);
            }
            Ok(Output::text(if d.is_empty() { "[empty file]".into() } else { o }))
        }
        "search_files" => {
            let re = regex::Regex::new(&a.str("pattern")?).map_err(|e| anyhow!("bad pattern: {e}"))?;
            ws.need_project()?;
            let part = a.opt("path").unwrap_or_default().replace('\\', "/");
            let lim = a.num("limit", 100).clamp(1, 1000);
            let (mut o, mut n) = (String::new(), 0);
            for (f, _) in ws.project_files(20_000) {
                let rel = f.to_string_lossy().replace('\\', "/");
                // Hidden files need approval, which only read_file asks for.
                if !rel.contains(&part) || crate::workspace::hidden(&f) {
                    continue;
                }
                let Ok(d) = std::fs::read(ws.project().join(&f)) else { continue };
                if d.iter().take(1000).any(|b| *b == 0) {
                    continue;
                }
                for (i, l) in String::from_utf8_lossy(&d).lines().enumerate().filter(|l| re.is_match(l.1)) {
                    n += 1;
                    if n <= lim {
                        let l: String = l.trim().chars().take(240).collect();
                        let _ = writeln!(o, "{rel}:{}: {l}", i + 1);
                    }
                }
            }
            let _ = write!(o, "[{n} matches{}]", if n > lim { format!(", {lim} shown") } else { String::new() });
            Ok(Output::text(o))
        }
        "list_dir" => {
            let Some(p) = a.opt("path") else {
                ws.need_project()?;
                let v = ws.project_files(1000);
                let mut o = format!("{}\n", ws.project().display());
                for (f, n) in &v {
                    let _ = writeln!(o, "{n:>10}  {}", f.display());
                }
                let _ = write!(o, "[{} text files]", v.len());
                return Ok(Output::text(o));
            };
            let p = ws.resolve(&p);
            let mut v = vec![];
            for e in std::fs::read_dir(&p).with_context(|| format!("cannot list {}", p.display()))?.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                v.push(match e.metadata() {
                    Ok(m) if m.is_dir() => (n.to_lowercase(), format!("{:>12}  {n}/", "")),
                    Ok(m) => (n.to_lowercase(), format!("{:>12}  {n}", m.len())),
                    Err(_) => (n.to_lowercase(), format!("{:>12}  {n}", "?")),
                });
            }
            v.sort();
            let n = v.len();
            let l: Vec<String> = v.into_iter().take(500).map(|x| x.1).collect();
            Ok(Output::text(format!("{}\n{}\n[{n} entries]", p.display(), l.join("\n"))))
        }
        _ => bail!("there is no tool named `{name}`"),
    }
}

/// Line number of the first difference in the new text.
fn first_change(a: &str, b: &str) -> usize {
    a.lines().zip(b.lines()).take_while(|(x, y)| x == y).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ws() -> (tempfile::TempDir, Workspace) {
        let d = tempfile::tempdir().unwrap();
        let w = Workspace::new(d.path().canonicalize().unwrap());
        w.set_project(&w.project()).unwrap();
        (d, w)
    }

    #[test]
    fn write_read_edit() {
        let (_d, w) = ws();
        let go = |n: &str, a: Value| run(&w, n, &a);
        let o = go("write_file", json!({"path": "src/a.rs", "content": "fn a() {}\nfn b() {}\n"})).unwrap();
        assert!(o.text.contains("(new file)  +2 -0"), "{}", o.text);
        let o = go("edit_file", json!({"path": "src/a.rs", "old": "fn b() {}", "new": "fn b() -> u8 { 1 }"})).unwrap();
        assert!(o.diff.unwrap().contains("+fn b() -> u8 { 1 }"));
        assert_eq!(o.changed.unwrap().1, 1);
        assert!(
            go("edit_file", json!({"path": "src/a.rs", "old": "fn", "new": "pub fn"}))
                .unwrap_err()
                .to_string()
                .contains("2 times")
        );
        go("edit_file", json!({"path": "src/a.rs", "old": "fn", "new": "pub fn", "all": true})).unwrap();
        assert!(go("read_file", json!({"path": "src/a.rs"})).unwrap().text.starts_with("pub fn a"));
        assert!(go("search_files", json!({"pattern": "u8", "path": ".rs"})).unwrap().text.starts_with("src/a.rs:2:"));
        assert!(go("edit_file", json!({"path": "nope", "old": "a", "new": "b"})).is_err());
    }

    #[test]
    fn line_endings_survive_an_edit() {
        let (_d, w) = ws();
        std::fs::write(w.resolve("a.c"), "int a;\r\nint b;\r\n").unwrap();
        run(&w, "edit_file", &json!({"path": "a.c", "old": "int a;\nint b;", "new": "int a;\nint c;"})).unwrap();
        assert_eq!(std::fs::read_to_string(w.resolve("a.c")).unwrap(), "int a;\r\nint c;\r\n");
    }

    #[test]
    fn existing_and_binary_files_are_protected() {
        let (_d, w) = ws();
        std::fs::write(w.resolve("mine.txt"), "x").unwrap();
        std::fs::write(w.resolve("b.dat"), [0u8, 1, 2]).unwrap();
        let put = |p: &str| run(&w, "write_file", &json!({"path": p, "content": "y"}));
        assert!(put("mine.txt").unwrap_err().to_string().contains("Read it"));
        assert!(put("b.dat").unwrap_err().to_string().contains("binary"));
        run(&w, "read_file", &json!({"path": "mine.txt"})).unwrap();
        assert!(put("mine.txt").is_ok());
    }
}

//! The tools the model can call, and who has to agree before they run.

pub mod code;
pub mod native;
pub mod proof;
pub mod system;
pub mod types;
pub mod versions;

use crate::llm::ToolDef;
use crate::mcp::Hub;
pub use crate::workspace::Workspace;
use crate::workspace::is_remote;
use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Default)]
pub struct Output {
    pub text: String,
    pub ok: bool,
    /// Address ranges this call looked at.
    pub touched: Vec<(u64, u64)>,
    /// Where the UI should look to follow along.
    pub focus: Option<u64>,
    pub opened: bool,
    /// The binary the addresses belong to.
    pub file: Option<PathBuf>,
    /// What a file edit changed, for display.
    pub diff: Option<String>,
    /// The file written, and the first line that differs.
    pub changed: Option<(PathBuf, usize)>,
}

impl Output {
    pub fn text(t: impl Into<String>) -> Output {
        Output { text: t.into(), ok: true, ..Default::default() }
    }
    pub fn error(t: impl Into<String>) -> Output {
        Output { text: t.into(), ok: false, ..Default::default() }
    }
    pub fn at(mut self, lo: u64, hi: u64) -> Output {
        self.touched.push((lo, hi));
        self.focus = Some(lo);
        self
    }
}

/// Lenient access to arguments: models send numbers as strings and vice versa.
pub struct Args<'a>(pub &'a Value);

impl Args<'_> {
    pub fn opt(&self, k: &str) -> Option<String> {
        match &self.0[k] {
            Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
            Value::Number(n) => Some(n.as_u64().map_or_else(|| n.to_string(), |v| format!("{v:#x}"))),
            _ => None,
        }
    }
    pub fn str(&self, k: &str) -> Result<String> {
        self.opt(k).ok_or_else(|| anyhow!("missing argument `{k}`"))
    }
    pub fn num(&self, k: &str, default: usize) -> usize {
        match &self.0[k] {
            Value::Number(n) => n.as_u64().map(|v| v as usize).or(n.as_f64().map(|v| v.max(0.0) as usize)),
            Value::String(s) => crate::re::parse_num(s).map(|v| v as usize),
            _ => None,
        }
        .unwrap_or(default)
    }
    pub fn flag(&self, k: &str) -> bool {
        matches!(&self.0[k], Value::Bool(true)) || self.0[k].as_str() == Some("true")
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Risk {
    Safe,
    /// Reads something the analyst did not open. What is read goes to the
    /// provider, and a network path also contacts another computer.
    Read {
        what: String,
        scope: String,
    },
    /// Runs code or changes files.
    Act {
        /// What the user is agreeing to.
        what: String,
        /// What "always" covers: one exact command, one engine tool, or all
        /// edits inside the project.
        scope: String,
        /// An ordinary edit inside the project folder, which can be undone.
        edit: bool,
    },
}

pub struct Tools {
    pub ws: Arc<Workspace>,
    pub mcp: Arc<Hub>,
}

/// The scope that covers every edit inside the project.
pub const EDITS: &str = "edits";

fn def(name: &str, description: &str, props: Value, required: &[&str]) -> ToolDef {
    ToolDef {
        name: name.into(),
        description: description.into(),
        parameters: json!({"type": "object", "properties": props, "required": required}),
    }
}

impl Tools {
    pub fn defs(&self) -> Vec<ToolDef> {
        let mut v = native::defs();
        v.extend(code::defs());
        v.extend(system::defs());
        if proof::emulator(self).is_some() {
            v.push(proof::definition());
        }
        v.extend(self.mcp.defs());
        v
    }

    pub fn risk(&self, name: &str, args: &Value) -> Risk {
        let a = Args(args);
        let act = |what: String| Risk::Act { scope: format!("{name}: {what}"), what, edit: false };
        match name {
            crate::computer::TOOL => crate::computer::risk(args),
            crate::debug::TOOL => crate::debug::risk(&self.ws, args),
            // The same as running the command, so the same consent covers it.
            proof::TOOL => match a.opt("command") {
                Some(c) => Risk::Act { scope: format!("run_command: {c}"), what: c, edit: false },
                None => Risk::Safe,
            },
            "run_command" => act(a.opt("command").unwrap_or_default()),
            "read_file" | "list_dir" => match a.opt("path").map(|p| self.ws.resolve(&p)) {
                Some(p) if !self.ws.may_read(&p) => read_risk(&[p], name == "list_dir"),
                _ => Risk::Safe,
            },
            "open_target" => self.open_risk(&[a.opt("path").unwrap_or_default()]),
            // This one only tells whether a file is there.
            "find_binaries" => match self.ws.opens_outside(&a.opt("pattern").unwrap_or_default()) {
                Some(p) if is_remote(&p) => read_risk(&[p], false),
                _ => Risk::Safe,
            },
            "add_to_workspace" => self.open_risk(&native::wanted(args)),
            // Working out the change would already contact the other computer.
            "write_file" | "edit_file" if is_remote(&self.ws.resolve(&a.opt("path").unwrap_or_default())) => {
                let path = self.ws.resolve(&a.opt("path").unwrap_or_default());
                let text = |k: &str, sign: &str| -> String {
                    args[k].as_str().unwrap_or_default().lines().map(|l| format!("{sign}{l}\n")).collect()
                };
                let what = format!(
                    "{}\nON ANOTHER COMPUTER OR A DEVICE\n{}{}{}",
                    path.display(),
                    text("old", "-"),
                    text("new", "+"),
                    text("content", "+")
                );
                Risk::Act { scope: format!("write {}", path.display()), what, edit: false }
            }
            "write_file" | "edit_file" => match code::plan(&self.ws, name, args) {
                Ok(e) => {
                    let edit = self.ws.is_project_file(&e.path);
                    let scope = if edit { EDITS.into() } else { format!("write {}", e.path.display()) };
                    let what = code::preview(&self.ws, &e);
                    let why = if self.ws.has_project() {
                        "OUTSIDE THE PROJECT FOLDER, OR A HIDDEN FILE"
                    } else {
                        "NO PROJECT FOLDER IS SET (/project chooses one)"
                    };
                    let what = if edit { what } else { format!("{}\n{why}\n{what}", e.path.display()) };
                    Risk::Act { what, scope, edit }
                }
                // Still ask: a plan bug must not skip the prompt.
                Err(_) => {
                    let path = self.ws.resolve(&a.opt("path").unwrap_or_default());
                    Risk::Act {
                        what: format!("{}\nThe change could not be planned; approval is still required.", path.display()),
                        scope: format!("write {}", path.display()),
                        edit: false,
                    }
                }
            },
            "patch_bytes" => act(format!("write patched copy {}", a.opt("output").unwrap_or_default())),
            _ => self.mcp.risk(name, args),
        }
    }

    fn open_risk(&self, names: &[String]) -> Risk {
        let out: Vec<PathBuf> = names.iter().filter_map(|n| self.ws.opens_outside(n)).collect();
        if out.is_empty() { Risk::Safe } else { read_risk(&out, false) }
    }

    /// Run one call. Never fails: problems are reported to the model as text.
    pub async fn run(&self, name: &str, mut args: Value, cancel: &CancellationToken) -> Output {
        // Where it can be proven, it has to be.
        let claimed = name == "mark_rewritten" && args["status"] == "verified" && proof::emulator(self).is_some();
        if claimed {
            args["status"] = "written".into();
        }
        let mut o = self.run_as_is(name, args, cancel).await;
        if claimed && o.ok {
            o.text.push_str("\n[not `verified` yet: check_rewrite compares it with the original and sets that]");
        }
        o
    }

    async fn run_as_is(&self, name: &str, args: Value, cancel: &CancellationToken) -> Output {
        let r = if native::has(name) || code::has(name) {
            let wants_code = name == "function";
            let (ws, tool) = (self.ws.clone(), name.to_string());
            // A panic on a hostile file must not take the session down.
            let mut job = tokio::task::spawn_blocking(move || {
                if native::has(&tool) { native::run(&ws, &tool, &args) } else { code::run(&ws, &tool, &args) }
            });
            // What writes something is quick, and has to report what it did.
            let writes = code::is_edit(name)
                || matches!(
                    name,
                    "annotate"
                        | "record_finding"
                        | "mark_rewritten"
                        | "patch_bytes"
                        | "carry_notes"
                        | "define_struct"
                        | "use_struct"
                );
            let r = tokio::select! {
                biased;
                r = &mut job => r.unwrap_or_else(|e| Err(anyhow!("internal error: {}", panic_text(e)))),
                _ = cancel.cancelled(), if !writes => Err(anyhow!("cancelled by the user; files being opened may still appear in the workspace")),
            };
            r.map(|o| if wants_code { self.offer_pseudocode(o) } else { o })
        } else if system::has(name) {
            system::run(&self.ws.project(), name, &args, cancel).await
        } else if name == proof::TOOL {
            proof::run(self, &args, cancel).await
        } else if self.mcp.has(name) {
            let (hub, ws, tool) = (self.mcp.clone(), self.ws.clone(), name.to_string());
            // Copying a large file takes a moment.
            match tokio::task::spawn_blocking(move || hub.share(&ws, &tool, args)).await {
                Ok(Ok(args)) => self.mcp.run(name, args, cancel).await,
                Ok(Err(e)) => Err(e),
                Err(e) => Err(anyhow!("internal error: {}", panic_text(e))),
            }
        } else {
            Err(anyhow!("there is no tool named `{name}`"))
        };
        r.unwrap_or_else(|e| Output::error(format!("error: {e:#}")))
    }
}

impl Tools {
    /// Models tend to stay with the first tool that works, so say at the place
    /// where it matters that there is a better way to read long code.
    fn offer_pseudocode(&self, mut o: Output) -> Output {
        const LONG: u64 = 90; // bytes, about 30 instructions
        let long = o.touched.first().is_some_and(|(lo, hi)| hi - lo > LONG);
        if let Some(d) = self.mcp.decompilers().first().filter(|_| long) {
            o.text.push_str(&format!("\n[{d} gives pseudocode of this function]"));
        }
        o
    }
}

/// Ask to read these places. "Always" covers the folder each of them is in.
fn read_risk(paths: &[PathBuf], listing: bool) -> Risk {
    let folder = |p: &PathBuf| {
        let whole = listing || is_remote(p) || p.is_dir();
        if whole { p.clone() } else { p.parent().map_or_else(|| p.clone(), Path::to_path_buf) }
    };
    let mut scope: Vec<String> = paths.iter().map(|p| folder(p).display().to_string()).collect();
    scope.sort();
    scope.dedup();
    let line = |p: &PathBuf| {
        let why = if is_remote(p) { "on another computer or a device" } else { "outside what you opened, or hidden" };
        format!("{}  ({why})", p.display())
    };
    Risk::Read { what: paths.iter().map(line).collect::<Vec<_>>().join("\n"), scope: format!("read in {}", scope.join(", ")) }
}

fn panic_text(e: tokio::task::JoinError) -> String {
    match e.try_into_panic() {
        Ok(p) => p
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_else(|| "panic".into()),
        Err(e) => e.to_string(),
    }
}

/// Parse a model's arguments. An empty string means no arguments.
pub fn parse_args(s: &str) -> Result<Value> {
    if s.trim().is_empty() {
        return Ok(json!({}));
    }
    match serde_json::from_str::<Value>(s) {
        Ok(v @ Value::Object(_)) => Ok(v),
        // Some models encode the object twice.
        Ok(Value::String(inner)) => match serde_json::from_str(&inner) {
            Ok(v @ Value::Object(_)) => Ok(v),
            _ => bail!("arguments must be a JSON object"),
        },
        Ok(Value::Null) => Ok(json!({})),
        Ok(_) => bail!("arguments must be a JSON object"),
        Err(e) => bail!("arguments are not valid JSON ({e}). Send the call again with a valid object."),
    }
}

/// Cut long output in the middle, keeping whole lines and saying what is gone.
pub fn clip(s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut head = max * 3 / 4;
    let mut tail = s.len() - max / 4;
    while !s.is_char_boundary(head) {
        head -= 1;
    }
    while !s.is_char_boundary(tail) {
        tail += 1;
    }
    let head = s[..head].rfind('\n').unwrap_or(head);
    let tail = s[tail..].find('\n').map_or(tail, |i| tail + i + 1);
    format!("{}\n… {} characters omitted; narrow the request to see them …\n{}", &s[..head], tail - head, &s[tail..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_are_forgiving() {
        assert_eq!(parse_args("").unwrap(), json!({}));
        assert_eq!(parse_args("\"{\\\"a\\\":1}\"").unwrap(), json!({"a": 1}));
        assert!(parse_args("{oops").is_err());
        let v = json!({"n": "0x10", "addr": 4096});
        assert_eq!(Args(&v).num("n", 0), 16);
        assert_eq!(Args(&v).str("addr").unwrap(), "0x1000");
    }

    #[tokio::test]
    async fn a_running_tool_can_be_interrupted() {
        let d = tempfile::tempdir().unwrap();
        let ws = Workspace::new(d.path().into());
        let f = d.path().join("big.bin");
        // Large enough that hashing and searching it takes a while.
        std::fs::write(&f, "abcdefgh ".repeat(4 << 20)).unwrap();
        let t = Arc::new(Tools { ws: Arc::new(ws), mcp: Hub::start(&Default::default(), Default::default()) });
        let cancel = CancellationToken::new();
        let (t2, c2) = (t.clone(), cancel.clone());
        let job = tokio::spawn(async move { t2.run("open_target", json!({"path": f}), &c2).await });
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        cancel.cancel();
        let o = tokio::time::timeout(std::time::Duration::from_millis(500), job).await.expect("still waiting").unwrap();
        assert!(!o.ok && o.text.contains("cancelled"), "{}", o.text);
        // A change that was asked for is still reported as what it is.
        let o = t.run("write_file", json!({"path": d.path().join("a.txt"), "content": "x"}), &cancel).await;
        assert!(o.ok, "{}", o.text);
    }

    #[test]
    fn clip_respects_utf8() {
        let s = "é漢字\n".repeat(500);
        for m in 50..90 {
            assert!(clip(s.clone(), m).contains("omitted"));
        }
    }

    #[test]
    fn parse_failures_and_debug_actions_need_approval() {
        let d = tempfile::tempdir().unwrap();
        let t = Tools { ws: Arc::new(Workspace::new(d.path().into())), mcp: Hub::start(&Default::default(), Default::default()) };
        let asks = |name: &str, args: Value| match t.risk(name, &args) {
            Risk::Act { edit: false, .. } => true,
            x => panic!("{name} {args}: {x:?}"),
        };
        assert!(asks("write_file", json!({})));
        assert!(asks("write_file", json!({"path": "a.txt"})));
        assert!(asks("edit_file", json!({"path": "a.txt", "old": "x", "new": "y"})));
        assert!(asks("debug", json!({"action": "continue"})));
        assert!(asks("debug", json!({"action": "step"})));
        assert!(asks("debug", json!({"action": "break"})));
        assert!(asks("debug", json!({"action": "nope"})));
        assert!(asks("computer", json!({"action": "nonsense"})));
        assert!(asks("computer", json!({"action": "click", "x": 1})));
    }
}

//! Watching a program while it runs. 64-bit Windows programs only for now.
//!
//! This is the one place where Riven runs a target itself, so each program
//! needs the analyst's consent before it is started or attached to.

#[cfg(all(windows, target_arch = "x86_64"))]
mod win;

use crate::llm::ToolDef;
use crate::tools::{Args, Output, Risk, Workspace};
use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};
use std::path::PathBuf;
use tokio_util::sync::CancellationToken;

pub const TOOL: &str = "debug";

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Start { program: Option<String>, args: String },
    Attach { process: String },
    Status,
    Break { target: String, log: bool },
    Clear { target: Option<String> },
    Continue { seconds: u64 },
    Pause,
    Step { count: u32, over: bool },
    Registers,
    Stack,
    Read { target: String, length: usize, as_: Option<String> },
    Trace { filter: Option<String>, seconds: u64, fresh: bool },
    Stop,
}

pub fn def() -> ToolDef {
    ToolDef {
        name: TOOL.into(),
        description: "Run a 64-bit Windows program under a debugger, or attach to one that runs: breakpoints, stepping, registers, memory, and which functions run while the analyst does something. \
            Use it only when the analyst asked to run or debug the program, and never for malware outside a virtual machine. \
            Addresses and names are those of the file, as in every other tool; Riven translates them to where the module is loaded. \
            A program stopped at a breakpoint is frozen, so let it go on with `continue` or end with `stop` when you are done. \
            To find the code behind a button: `trace` once while nothing happens, then tell the analyst what to click and `trace` again with `fresh`.".into(),
        parameters: json!({"type": "object", "properties": {
            "action": {"type": "string", "enum": ["start", "attach", "status", "break", "clear", "continue", "pause", "step", "registers", "stack", "read", "trace", "stop"],
                "description": "stop ends a program that was started, and lets go of one that was attached to"},
            "file": {"type": "string", "description": "Binary in the workspace that addresses refer to. Default: the current target"},
            "program": {"type": "string", "description": "start: the program to run, if `file` is a library that it loads"},
            "args": {"type": "string", "description": "start: its command line"},
            "process": {"type": "string", "description": "attach: process id, or the name of its file"},
            "target": {"type": "string", "description": "break, clear, read: function, name or address in the file. read also takes `rcx`, `rcx+0x10`, `[rsp+0x28]`, or `rt:0x…` for an address in the running program"},
            "log": {"type": "boolean", "description": "break: note the arguments of each call and go on, instead of stopping"},
            "seconds": {"type": "integer", "description": "continue, trace: how long to wait, default 10, at most 120"},
            "count": {"type": "integer", "description": "step: instructions"},
            "over": {"type": "boolean", "description": "step: run called functions as one step"},
            "length": {"type": "integer", "description": "read: bytes"},
            "as": {"type": "string", "description": "read: hex (default), string, pointers, or the name of a struct"},
            "filter": {"type": "string", "description": "trace: only functions whose name matches this regex"},
            "fresh": {"type": "boolean", "description": "trace: leave out functions that an earlier trace saw"}
        }, "required": ["action"]}),
    }
}

impl Action {
    pub fn parse(args: &Value) -> Result<Action> {
        let a = Args(args);
        let seconds = a.num("seconds", 10).clamp(1, 120) as u64;
        Ok(match a.str("action")?.as_str() {
            "start" => Action::Start { program: a.opt("program"), args: a.opt("args").unwrap_or_default() },
            "attach" => {
                // A bare number is an id, which must not turn into hex.
                let p = args["process"].as_u64().map(|n| n.to_string()).or_else(|| a.opt("process"));
                Action::Attach { process: p.ok_or_else(|| anyhow!("missing argument `process`"))? }
            }
            "status" => Action::Status,
            "break" => Action::Break { target: a.str("target")?, log: a.flag("log") },
            "clear" => Action::Clear { target: a.opt("target") },
            "continue" => Action::Continue { seconds },
            "pause" => Action::Pause,
            "step" => Action::Step { count: a.num("count", 1).clamp(1, 1000) as u32, over: a.flag("over") },
            "registers" => Action::Registers,
            "stack" => Action::Stack,
            "read" => Action::Read { target: a.str("target")?, length: a.num("length", 128).clamp(1, 4096), as_: a.opt("as") },
            "trace" => Action::Trace { filter: a.opt("filter"), seconds, fresh: a.flag("fresh") },
            "stop" => Action::Stop,
            x => bail!("there is no action `{x}`"),
        })
    }
}

/// The program that `start` would run.
fn program(ws: &Workspace, file: Option<&str>, program: Option<&str>) -> Result<PathBuf> {
    match program {
        Some(p) => match &ws.locate(p)[..] {
            [p] if p.is_file() => Ok(p.clone()),
            [] => bail!("{p} was not found"),
            _ => bail!("`{p}` is not one file; give its full path"),
        },
        None => {
            let b = ws.pick(file)?;
            if b.img.kind.ends_with("DLL") {
                bail!("{} is a library; name the program that loads it in `program`", b.img.file_name());
            }
            Ok(b.img.path.clone())
        }
    }
}

pub fn risk(ws: &Workspace, args: &Value) -> Risk {
    let file = Args(args).opt("file");
    match Action::parse(args) {
        Ok(Action::Start { program: p, args }) => match program(ws, file.as_deref(), p.as_deref()) {
            Ok(p) => Risk::Act {
                what: format!(
                    "{} {args}\nThis really runs the program, with your rights. Do that to malware only in a virtual machine.",
                    p.display()
                ),
                scope: format!("debug {} {args}", p.display()),
                edit: false,
            },
            // It fails, and says why.
            Err(_) => Risk::Safe,
        },
        Ok(Action::Attach { process }) => Risk::Act {
            what: format!(
                "attach to {process}\nRiven can then read everything in this program, and it stands still while it is stopped."
            ),
            scope: format!("debug process {process}"),
            edit: false,
        },
        // All else works on a program the analyst has agreed to.
        _ => Risk::Safe,
    }
}

pub const fn supported() -> bool {
    cfg!(all(windows, target_arch = "x86_64"))
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub fn run(ws: &Workspace, args: &Value, cancel: &CancellationToken) -> Result<Output> {
    let file = Args(args).opt("file");
    win::run(ws, file.as_deref(), Action::parse(args)?, cancel)
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
pub fn run(ws: &Workspace, args: &Value, _: &CancellationToken) -> Result<Output> {
    let _ = program(ws, None, None);
    Action::parse(args)?;
    bail!("the debugger works only on 64-bit Windows so far")
}

/// What is being debugged, for the analyst.
pub fn held() -> Option<String> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    return win::held();
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    None
}

/// Let go of everything. Programs Riven started end; others go on.
pub fn finish() {
    #[cfg(all(windows, target_arch = "x86_64"))]
    win::finish();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_a_program_needs_consent_for_exactly_that_program() {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("a.exe");
        std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        let ws = Workspace::new(d.path().into());
        ws.open(&exe).unwrap();
        let scope = |v: Value| match risk(&ws, &v) {
            Risk::Act { scope, edit: false, .. } => Some(scope),
            Risk::Safe => None,
            x => panic!("{x:?}"),
        };
        let a = scope(json!({"action": "start"})).unwrap();
        let b = scope(json!({"action": "start", "args": "--delete"})).unwrap();
        assert!(a.contains("a.exe") && a != b, "other arguments are another question");
        assert_eq!(scope(json!({"action": "attach", "process": 1234})).unwrap(), "debug process 1234");
        assert_eq!(scope(json!({"action": "continue"})), None);
        assert_eq!(scope(json!({"action": "start", "program": "missing.exe"})), None, "that only fails");
        assert!(Action::parse(&json!({"action": "break"})).is_err() && Action::parse(&json!({"action": "x"})).is_err());
    }
}

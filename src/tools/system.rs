//! Running commands.

use super::{Args, Output, def};
use crate::llm::ToolDef;
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;

pub fn has(name: &str) -> bool {
    name == "run_command"
}

pub fn defs() -> Vec<ToolDef> {
    let shell = if cfg!(windows) { "PowerShell" } else { "sh" };
    vec![def(
        "run_command",
        &format!(
            "Run a {shell} command in the project folder: compilers, tests, solver scripts, external tools. Never run the target itself unless the user asked for that."
        ),
        json!({"command": {"type": "string"}, "timeout": {"type": "integer", "description": "Seconds, default 120, at most 1800"}}),
        &["command"],
    )]
}

pub async fn run(cwd: &Path, name: &str, args: &Value, cancel: &CancellationToken) -> Result<Output> {
    let a = Args(args);
    match name {
        "run_command" => {
            let secs = a.num("timeout", 120).clamp(1, 1800) as u64;
            command(cwd, &a.str("command")?, Duration::from_secs(secs), cancel).await
        }
        _ => bail!("there is no tool named `{name}`"),
    }
}

const KEEP: usize = 200_000;

async fn command(cwd: &Path, cmd: &str, limit: Duration, cancel: &CancellationToken) -> Result<Output> {
    let mut c = if cfg!(windows) {
        let mut c = tokio::process::Command::new("powershell.exe");
        // Without this PowerShell writes its output in the legacy code page.
        let cmd = format!("[Console]::OutputEncoding=[Text.Encoding]::UTF8; {cmd}");
        c.args(["-NoProfile", "-NonInteractive", "-Command", &cmd]);
        c
    } else {
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", cmd]);
        c
    };
    c.current_dir(cwd).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    #[cfg(unix)]
    c.process_group(0);
    let mut child = c.spawn().context("cannot start the shell")?;
    let pid = child.id();
    let (mut so, mut se) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let read = async {
        tokio::join!(drain(&mut so, &mut out), drain(&mut se, &mut err));
        child.wait().await
    };
    let end = tokio::select! {
        r = tokio::time::timeout(limit, read) => match r {
            Ok(s) => Ok(s?),
            Err(_) => Err(format!("stopped after {} seconds", limit.as_secs())),
        },
        _ = cancel.cancelled() => Err("cancelled".to_string()),
    };
    let (ok, status) = match end {
        Ok(s) => (s.success(), s.code().map_or("killed by a signal".into(), |c| format!("exit code {c}"))),
        Err(why) => {
            kill_tree(pid).await;
            (false, why)
        }
    };
    let mut text = String::from_utf8_lossy(&out).into_owned();
    if !err.is_empty() {
        text.push_str("\n[stderr]\n");
        text.push_str(&String::from_utf8_lossy(&err));
    }
    Ok(Output { ok, ..Output::text(format!("{}\n[{status}]", text.trim_end())) })
}

/// Read to the end so the child never blocks, but keep only the first part.
async fn drain(r: &mut (impl AsyncReadExt + Unpin), out: &mut Vec<u8>) {
    let mut buf = [0u8; 8192];
    while let Ok(n) = r.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let room = KEEP.saturating_sub(out.len());
        out.extend_from_slice(&buf[..n.min(room)]);
    }
}

/// Stop the shell and everything it started.
async fn kill_tree(pid: Option<u32>) {
    let Some(pid) = pid else { return };
    let mut k = if cfg!(windows) {
        let mut k = tokio::process::Command::new("taskkill");
        k.args(["/T", "/F", "/PID", &pid.to_string()]);
        k
    } else {
        let mut k = tokio::process::Command::new("kill");
        k.args(["-KILL", "--", &format!("-{pid}")]);
        k
    };
    let _ = k.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().await;
}

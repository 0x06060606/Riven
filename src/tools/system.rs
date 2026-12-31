//! Shell and file tools.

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
    matches!(name, "run_command" | "read_file" | "write_file" | "list_dir")
}

pub fn defs() -> Vec<ToolDef> {
    let shell = if cfg!(windows) { "PowerShell" } else { "sh" };
    vec![
        def(
            "run_command",
            &format!(
                "Run a {shell} command in the working directory. The user must approve it. Good for solver scripts and external tools. Never run the target itself unless the user asked for that."
            ),
            json!({"command": {"type": "string"}, "timeout": {"type": "integer", "description": "Seconds, default 60, at most 600"}}),
            &["command"],
        ),
        def(
            "read_file",
            "Read a text file.",
            json!({"path": {"type": "string"}, "offset": {"type": "integer", "description": "First line, from 0"}, "limit": {"type": "integer", "description": "Lines, default 400"}}),
            &["path"],
        ),
        def("list_dir", "List a directory with file sizes.", json!({"path": {"type": "string"}}), &[]),
        def(
            "write_file",
            "Create or replace a text file. The user must approve it.",
            json!({"path": {"type": "string"}, "content": {"type": "string"}}),
            &["path", "content"],
        ),
    ]
}

pub async fn run(cwd: &Path, name: &str, args: &Value, cancel: &CancellationToken) -> Result<Output> {
    let a = Args(args);
    match name {
        "run_command" => {
            let secs = a.num("timeout", 60).clamp(1, 600) as u64;
            command(cwd, &a.str("command")?, Duration::from_secs(secs), cancel).await
        }
        "read_file" => {
            let p = cwd.join(a.str("path")?);
            let d = tokio::fs::read(&p).await.with_context(|| format!("cannot read {}", p.display()))?;
            if d.iter().take(8000).any(|b| *b == 0) {
                bail!("{} is binary; open it with open_target", p.display());
            }
            let t = String::from_utf8_lossy(&d);
            let (off, lim) = (a.num("offset", 0), a.num("limit", 400).clamp(1, 5000));
            let total = t.lines().count();
            let mut o: String = t.lines().skip(off).take(lim).map(|l| format!("{l}\n")).collect();
            if off + lim < total {
                o.push_str(&format!("[lines {off}–{} of {total}]", off + lim));
            }
            Ok(Output::text(o))
        }
        "list_dir" => {
            let p = cwd.join(a.opt("path").unwrap_or_else(|| ".".into()));
            let mut rd = tokio::fs::read_dir(&p).await.with_context(|| format!("cannot list {}", p.display()))?;
            let mut v = vec![];
            while let Some(e) = rd.next_entry().await? {
                let n = e.file_name().to_string_lossy().into_owned();
                v.push(match e.metadata().await {
                    Ok(m) if m.is_dir() => format!("{:>12}  {n}/", ""),
                    Ok(m) => format!("{:>12}  {n}", m.len()),
                    Err(_) => format!("{:>12}  {n}", "?"),
                });
            }
            v.sort_by_key(|l| l[14..].to_lowercase());
            let n = v.len();
            v.truncate(500);
            Ok(Output::text(format!("{}\n{}\n[{n} entries]", p.display(), v.join("\n"))))
        }
        "write_file" => {
            let p = cwd.join(a.str("path")?);
            let c = a.0["content"].as_str().unwrap_or_default();
            if let Some(d) = p.parent() {
                tokio::fs::create_dir_all(d).await?;
            }
            tokio::fs::write(&p, c).await.with_context(|| format!("cannot write {}", p.display()))?;
            Ok(Output::text(format!("wrote {} bytes to {}", c.len(), p.display())))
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

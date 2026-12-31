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
        // Without the first, PowerShell writes its output in the legacy code page.
        // The second also makes Windows PowerShell's web requests much faster.
        let cmd = format!("[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; {cmd}");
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
    // A hidden console of its own: programs that write to the console directly
    // would otherwise draw over the interface.
    #[cfg(windows)]
    c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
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

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    async fn go(cmd: &str, secs: u64) -> Output {
        command(&std::env::temp_dir(), cmd, Duration::from_secs(secs), &CancellationToken::new()).await.unwrap()
    }

    #[tokio::test]
    async fn output_survives_the_hidden_console() {
        let o = go("'h\u{e9}llo \u{6f22}'; cmd /c 'echo inner'; [Console]::Error.WriteLine('bad'); exit 3", 30).await;
        for part in ["h\u{e9}llo \u{6f22}", "inner", "[stderr]", "bad", "[exit code 3]"] {
            assert!(o.text.contains(part), "{part}: {}", o.text);
        }
        assert!(!o.ok);
    }

    #[tokio::test]
    async fn a_timeout_stops_the_programs_it_started() {
        let marker = std::env::temp_dir().join(format!("riven-kill-{}", std::process::id()));
        let _ = std::fs::remove_file(&marker);
        let inner = format!("Start-Sleep 5; Set-Content -LiteralPath '{}' x", marker.display());
        let o = go(&format!("powershell -NoProfile -Command \"{inner}\""), 2).await;
        assert!(o.text.contains("stopped after 2 seconds"), "{}", o.text);
        tokio::time::sleep(Duration::from_secs(5)).await;
        let survived = marker.exists();
        let _ = std::fs::remove_file(&marker);
        assert!(!survived, "the inner program kept running");
    }
}

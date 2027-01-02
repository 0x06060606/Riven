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
            command(cwd, &a.str("command")?, Duration::from_secs(secs), &[], cancel).await
        }
        _ => bail!("there is no tool named `{name}`"),
    }
}

/// How much of each output stream is kept, from the start and from the end.
/// Builds and tests say at the end what went wrong.
const HEAD: usize = 100_000;
const TAIL: usize = 100_000;

#[derive(Default)]
struct Kept {
    head: Vec<u8>,
    tail: std::collections::VecDeque<u8>,
    total: usize,
}

impl Kept {
    fn push(&mut self, d: &[u8]) {
        self.total += d.len();
        let (a, b) = d.split_at(d.len().min(HEAD - self.head.len()));
        self.head.extend_from_slice(a);
        self.tail.extend(b);
        self.tail.drain(..self.tail.len().saturating_sub(TAIL));
    }

    fn text(mut self) -> String {
        let gone = self.total - self.head.len() - self.tail.len();
        if gone == 0 {
            self.head.extend(self.tail);
            return String::from_utf8_lossy(&self.head).into_owned();
        }
        let (head, tail) = (String::from_utf8_lossy(&self.head), Vec::from(self.tail));
        format!("{head}\n… {gone} bytes omitted …\n{}", String::from_utf8_lossy(&tail))
    }
}

pub async fn command(
    cwd: &Path,
    cmd: &str,
    limit: Duration,
    env: &[(&str, &Path)],
    cancel: &CancellationToken,
) -> Result<Output> {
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
    c.envs(env.iter().copied());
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
    let (mut out, mut err) = (Kept::default(), Kept::default());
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
    let mut text = out.text();
    if err.total > 0 {
        text.push_str("\n[stderr]\n");
        text.push_str(&err.text());
    }
    Ok(Output { ok, ..Output::text(format!("{}\n[{status}]", text.trim_end())) })
}

/// Read to the end so the child never blocks.
async fn drain(r: &mut (impl AsyncReadExt + Unpin), out: &mut Kept) {
    let mut buf = [0u8; 8192];
    while let Ok(n) = r.read(&mut buf).await {
        if n == 0 {
            break;
        }
        out.push(&buf[..n]);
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

#[cfg(test)]
mod kept_tests {
    use super::*;

    #[test]
    fn both_ends_of_long_output_survive() {
        let mut k = Kept::default();
        k.push(b"first ");
        for _ in 0..50 {
            k.push(&[b'x'; 8192]);
        }
        k.push(b" last");
        assert!(k.head.len() <= HEAD && k.tail.len() <= TAIL);
        let t = k.text();
        assert!(t.starts_with("first x") && t.ends_with("x last") && t.contains("bytes omitted"));
        // Nothing is said, and nothing cut, when it all fits.
        let mut k = Kept::default();
        let d = "é".repeat(HEAD * 3 / 4);
        d.as_bytes().chunks(7).for_each(|c| k.push(c));
        assert_eq!(k.text(), d);
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    async fn go(cmd: &str, secs: u64) -> Output {
        command(&std::env::temp_dir(), cmd, Duration::from_secs(secs), &[], &CancellationToken::new()).await.unwrap()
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

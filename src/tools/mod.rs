//! The tools the model can call, and who has to agree before they run.

pub mod native;
pub mod system;

use crate::llm::ToolDef;
use crate::mcp::Hub;
use crate::re::Binary;
use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tokio_util::sync::CancellationToken;

/// The binary under analysis, shared by the agent and the UI.
#[derive(Default)]
pub struct Workspace {
    current: RwLock<Option<Arc<Binary>>>,
    opened: RwLock<Vec<Arc<Binary>>>,
}

impl Workspace {
    pub fn current(&self) -> Option<Arc<Binary>> {
        self.current.read().unwrap().clone()
    }

    pub fn need(&self) -> Result<Arc<Binary>> {
        self.current().ok_or_else(|| anyhow!("no target is open. Call open_target with a path first."))
    }

    /// Analyse a file and make it current. Reopening an unchanged file is free.
    pub fn open(&self, path: &Path) -> Result<Arc<Binary>> {
        let full = std::path::absolute(path)?;
        let len = std::fs::metadata(&full).map(|m| m.len()).ok();
        let old = self.opened.read().unwrap().iter().find(|b| b.img.path == full).cloned();
        if let Some(b) = old.filter(|b| len == Some(b.img.data.len() as u64)) {
            let same = std::fs::read(&full).is_ok_and(|d| d == b.img.data);
            if same {
                *self.current.write().unwrap() = Some(b.clone());
                return Ok(b);
            }
        }
        let b = Arc::new(Binary::open(&full)?);
        let mut o = self.opened.write().unwrap();
        o.retain(|x| x.img.path != full);
        o.push(b.clone());
        // Keep a few for quick switching without holding every file ever seen.
        if o.len() > 4 {
            o.remove(0);
        }
        *self.current.write().unwrap() = Some(b.clone());
        Ok(b)
    }
}

#[derive(Debug, Default)]
pub struct Output {
    pub text: String,
    pub ok: bool,
    /// Address ranges this call looked at.
    pub touched: Vec<(u64, u64)>,
    /// Where the UI should look to follow along.
    pub focus: Option<u64>,
    pub opened: bool,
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
    /// Runs code or changes files.
    Act {
        /// What the user is agreeing to.
        what: String,
        /// What "always" covers: one exact command, or one engine tool.
        scope: String,
    },
}

pub struct Tools {
    pub ws: Arc<Workspace>,
    pub mcp: Arc<Hub>,
    pub cwd: PathBuf,
}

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
        v.extend(system::defs());
        v.extend(self.mcp.defs());
        v
    }

    pub fn risk(&self, name: &str, args: &Value) -> Risk {
        let a = Args(args);
        let act = |what: String| Risk::Act { scope: format!("{name}: {what}"), what };
        match name {
            "run_command" => act(a.opt("command").unwrap_or_default()),
            "write_file" => act(format!("write {}", a.opt("path").unwrap_or_default())),
            "patch_bytes" => act(format!("write patched copy {}", a.opt("output").unwrap_or_default())),
            _ => self.mcp.risk(name, args),
        }
    }

    /// Run one call. Never fails: problems are reported to the model as text.
    pub async fn run(&self, name: &str, args: Value, cancel: &CancellationToken) -> Output {
        let r = if native::has(name) {
            let (ws, cwd, name) = (self.ws.clone(), self.cwd.clone(), name.to_string());
            // A panic on a hostile file must not take the session down.
            tokio::task::spawn_blocking(move || native::run(&ws, &cwd, &name, &args))
                .await
                .unwrap_or_else(|e| Err(anyhow!("internal error: {}", panic_text(e))))
        } else if system::has(name) {
            system::run(&self.cwd, name, &args, cancel).await
        } else if self.mcp.has(name) {
            self.mcp.run(name, args, cancel).await
        } else {
            Err(anyhow!("there is no tool named `{name}`"))
        };
        r.unwrap_or_else(|e| Output::error(format!("error: {e:#}")))
    }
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

    #[test]
    fn clip_respects_utf8() {
        let s = "é漢字\n".repeat(500);
        for m in 50..90 {
            assert!(clip(s.clone(), m).contains("omitted"));
        }
    }
}

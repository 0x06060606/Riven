//! Saved conversations. One file each: a header line, then one message a line.

use crate::llm::{Msg, Usage};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::io::BufRead;
use std::path::PathBuf;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Meta {
    pub id: String,
    pub title: String,
    pub updated: i64,
    pub cwd: String,
    #[serde(default)]
    pub target: Option<PathBuf>,
    /// Folders and single files that made up the workspace.
    #[serde(default)]
    pub open: Vec<PathBuf>,
    /// The part of it the analyst opened, which the agent may read freely.
    #[serde(default)]
    pub trusted: Vec<PathBuf>,
    #[serde(default)]
    pub project: Option<PathBuf>,
    /// Whether `project` was chosen, rather than just where Riven was started.
    #[serde(default)]
    pub project_chosen: bool,
    #[serde(default)]
    pub goal: Option<crate::goal::Goal>,
    #[serde(default)]
    pub budget: Option<crate::budget::Budget>,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub usage: Usage,
}

fn dir() -> PathBuf {
    crate::config::data_dir().join("sessions")
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

impl Meta {
    pub fn new(cwd: String) -> Meta {
        let t = crate::re::image::utc(now());
        let stamp: String = t.chars().filter(char::is_ascii_digit).collect();
        Meta {
            id: format!("{}-{}-{:04x}", &stamp[..8], &stamp[8..14], crate::llm::chat::fresh() & 0xffff),
            cwd,
            ..Default::default()
        }
    }
}

pub fn save(meta: &Meta, msgs: &[Msg]) -> Result<()> {
    let mut b = serde_json::to_vec(meta)?;
    for m in msgs {
        b.push(b'\n');
        serde_json::to_writer(&mut b, m)?;
    }
    crate::config::write_atomic(&dir().join(format!("{}.jsonl", meta.id)), &b)
}

pub fn load(id: &str) -> Result<(Meta, Vec<Msg>)> {
    if id.contains(['/', '\\', '.']) {
        bail!("`{id}` is not a session id");
    }
    let p = dir().join(format!("{id}.jsonl"));
    let s = std::fs::read_to_string(&p).with_context(|| format!("no session `{id}`"))?;
    let mut lines = s.lines();
    let meta = serde_json::from_str(lines.next().unwrap_or_default()).context("damaged session file")?;
    let msgs = lines.map(serde_json::from_str).collect::<Result<_, _>>().context("damaged session file")?;
    Ok((meta, msgs))
}

/// Newest first. Reads only the header of each file.
pub fn list() -> Vec<Meta> {
    let mut v: Vec<Meta> = std::fs::read_dir(dir())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "jsonl"))
        .filter_map(|e| {
            let mut l = String::new();
            std::io::BufReader::new(std::fs::File::open(e.path()).ok()?).read_line(&mut l).ok()?;
            serde_json::from_str(&l).ok()
        })
        .collect();
    v.sort_by_key(|m| std::cmp::Reverse(m.updated));
    v
}

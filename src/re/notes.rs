//! What you and the agent have learned about a binary. Kept per file hash, so
//! names and findings survive renames, moves and new sessions.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub title: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub addr: Option<u64>,
    /// `info`, `low`, `medium`, `high` or `critical`.
    #[serde(default)]
    pub severity: String,
    /// `confirmed` when read from the bytes, `inferred` otherwise.
    #[serde(default)]
    pub confidence: String,
}

/// Where a function has been rewritten in another language.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Port {
    pub path: String,
    /// `partial`, `written` or `verified`.
    pub status: String,
    /// Cases on which it was compared with the original.
    #[serde(default)]
    pub checked: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Notes {
    #[serde(default)]
    pub names: BTreeMap<u64, String>,
    #[serde(default)]
    pub comments: BTreeMap<u64, String>,
    #[serde(default)]
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub ports: BTreeMap<u64, Port>,
    /// Name of the file, to recognise a later version of it.
    #[serde(default)]
    pub source: String,
    /// For notes inside functions and on data: the function and the position of
    /// the instruction that is at, or refers to, the address.
    #[serde(default)]
    pub spots: BTreeMap<u64, (u64, u32)>,
    #[serde(default)]
    pub structs: super::types::Structs,
    /// Where registers point at structs.
    #[serde(default)]
    pub typed: Vec<super::types::Typed>,
    #[serde(skip)]
    file: Option<PathBuf>,
}

impl Notes {
    pub fn load(sha256: &str) -> Notes {
        let file = crate::config::data_dir().join("projects").join(format!("{}.json", &sha256[..32]));
        let mut n = match std::fs::read(&file) {
            Ok(b) => serde_json::from_slice::<Notes>(&b).unwrap_or_else(|_| {
                // Never overwrite notes we could not read.
                let _ = std::fs::rename(&file, file.with_extension("json.unreadable"));
                Notes::default()
            }),
            Err(_) => Notes::default(),
        };
        n.file = Some(file);
        n
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
            && self.comments.is_empty()
            && self.findings.is_empty()
            && self.ports.is_empty()
            && self.structs.is_empty()
    }

    pub fn save(&self) -> Result<()> {
        if let Some(f) = &self.file {
            crate::config::write_atomic(f, &serde_json::to_vec_pretty(self)?)?;
        }
        Ok(())
    }
}

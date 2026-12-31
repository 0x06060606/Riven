//! An objective the agent keeps working toward until it is met.
//!
//! Models like to stop at a milestone, or to call something done that is not.
//! So the loop goes on while a goal is active, and `done` is only accepted once
//! every item on the checklist is ticked and the result has been looked at again.

use crate::llm::ToolDef;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fmt::Write;

pub const TOOL: &str = "update_goal";

/// Replies in a row without any work before the goal is paused.
pub const MAX_IDLE: usize = 3;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    #[default]
    Active,
    /// Stopped by the analyst, an error or a limit.
    Paused,
    /// The agent needs something from the analyst. Their next message resumes it.
    Blocked,
    Done,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub item: String,
    #[serde(default)]
    pub done: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Goal {
    pub text: String,
    #[serde(default)]
    pub status: Status,
    #[serde(default)]
    pub list: Vec<Item>,
    /// The agent's latest remark: progress, what blocks it, or the proof.
    #[serde(default)]
    pub note: String,
    /// Model calls spent on it.
    #[serde(default)]
    pub steps: usize,
    #[serde(default)]
    pub started: i64,
    /// Times `done` was claimed and sent back for checking.
    #[serde(default)]
    claims: u8,
    /// Whether any tool ran since the last claim.
    #[serde(default)]
    checked: bool,
}

pub fn def() -> ToolDef {
    ToolDef {
        name: TOOL.into(),
        description: "Keep the analyst's goal up to date. Call it with a checklist when you start, whenever items change, when you are blocked, and when the goal is met. Work goes on until you report `done` or `blocked`.".into(),
        parameters: json!({"type": "object", "properties": {
            "status": {"type": "string", "enum": ["working", "done", "blocked"], "description": "blocked only when you cannot go on without the analyst"},
            "note": {"type": "string", "description": "working: what changed. blocked: exactly what you need. done: the evidence that the goal is met, and anything left open"},
            "checklist": {"type": "array", "description": "The whole list each time. Concrete results that together mean the goal is met", "items": {
                "type": "object", "properties": {"item": {"type": "string"}, "done": {"type": "boolean"}}, "required": ["item", "done"]}}
        }, "required": ["status", "note"]}),
    }
}

impl Goal {
    pub fn new(text: &str) -> Goal {
        Goal { text: text.trim().into(), started: crate::session::now(), ..Default::default() }
    }

    pub fn active(&self) -> bool {
        self.status == Status::Active
    }

    /// (finished items, all items).
    pub fn progress(&self) -> (usize, usize) {
        (self.list.iter().filter(|i| i.done).count(), self.list.len())
    }

    fn open_items(&self) -> Vec<&str> {
        self.list.iter().filter(|i| !i.done).map(|i| i.item.as_str()).collect()
    }

    /// A tool other than `update_goal` ran.
    pub fn worked(&mut self) {
        self.checked = true;
    }

    /// Apply a call from the model. The text goes back to it.
    pub fn update(&mut self, args: &Value) -> Result<String> {
        let note = args["note"].as_str().unwrap_or_default().trim().to_string();
        if let Some(v) = args["checklist"].as_array().filter(|v| !v.is_empty()) {
            let list: Vec<Item> = v
                .iter()
                .filter_map(|i| match i {
                    Value::String(s) => Some(Item { item: s.clone(), done: false }),
                    _ => Some(Item { item: i["item"].as_str()?.into(), done: i["done"] == true }),
                })
                .filter(|i| !i.item.trim().is_empty())
                .collect();
            if !list.is_empty() {
                self.list = list;
            }
        }
        match args["status"].as_str() {
            Some("working") => {
                (self.status, self.claims) = (Status::Active, 0);
                self.note = note;
                let (d, n) = self.progress();
                Ok(if n == 0 {
                    "noted. Add a checklist of the results that together mean the goal is met.".into()
                } else {
                    format!("noted; {d} of {n} items done")
                })
            }
            Some("blocked") => {
                if note.is_empty() {
                    bail!("say in `note` exactly what you need from the analyst");
                }
                (self.status, self.note) = (Status::Blocked, note);
                Ok("the goal waits for the analyst. Tell them what you need and stop.".into())
            }
            Some("done") => {
                let open = self.open_items();
                if !open.is_empty() {
                    bail!(
                        "{} items are still open: {}. Finish them. If one no longer applies, send a corrected checklist and say why in `note`.",
                        open.len(),
                        open.join("; ")
                    );
                }
                if note.is_empty() {
                    bail!("give the evidence that the goal is met in `note`");
                }
                self.claims = self.claims.saturating_add(1);
                if self.claims == 1 {
                    self.checked = false;
                    return Ok(format!(
                        "not closed yet: check it first. Read the objective again, word for word, and test each part of it against the present state with tools: files that must exist, builds and tests that must pass, addresses that must say what you claim. Memory of having done it is not enough.\nObjective: {}\nIf all of it holds, call {TOOL} with `done` again. If not, call it with `working` and go on.",
                        self.text
                    ));
                }
                if !self.checked && self.claims == 2 {
                    bail!("nothing was checked since the last claim. Look at the result with a tool first.");
                }
                (self.status, self.note) = (Status::Done, note);
                Ok("the goal is met. Give the analyst a short closing report: the result, the evidence, and anything that is unverified.".into())
            }
            _ => bail!("`status` must be working, done or blocked"),
        }
    }

    /// What the model needs to know about the goal, at the start and after the
    /// conversation was compacted.
    pub fn brief(&self) -> String {
        let mut o = format!(
            "The analyst set a goal. Keep working until it is met; do not stop to report progress or to propose next steps.\nGoal: {}\n\
             - Start by calling {TOOL} with a checklist of concrete results that together mean the goal is met, no more and no less than was asked. Update it as you go.\n\
             - If something fails, try another way. If a decision is open, choose the sensible option and mention it.\n\
             - Report `blocked` only for something you cannot get or decide yourself, and `done` only when all of it is met. Never shrink the goal to finish it.",
            self.text
        );
        if !self.list.is_empty() {
            o.push_str("\nChecklist so far:");
            for i in &self.list {
                let _ = write!(o, "\n[{}] {}", if i.done { "x" } else { " " }, i.item);
            }
        }
        if !self.note.is_empty() {
            let _ = write!(o, "\nLast note: {}", self.note);
        }
        o
    }

    /// Sent when the model stops although the goal is still open.
    pub fn nudge(&self) -> String {
        let open = self.open_items();
        let left = match open.len() {
            0 if self.list.is_empty() => format!("There is no checklist yet: start with {TOOL}."),
            0 => format!("Every item is ticked: if the goal is met, report it with {TOOL}."),
            _ => format!("Still open: {}.", open.join("; ")),
        };
        format!(
            "You stopped, but the goal is not closed. {left}\nGoal: {}\nGo on with the next piece of work now. If you truly cannot, report `blocked` with {TOOL} and say what you need.",
            self.text
        )
    }

    /// For people, in Markdown.
    pub fn report(&self) -> String {
        let status = match self.status {
            Status::Active => "active",
            Status::Paused => "paused; /goal resume continues it",
            Status::Blocked => "waiting for you; your next message continues it",
            Status::Done => "met",
        };
        let mut o = format!("**Goal:** {}\n\n{status} · {} steps", self.text, self.steps);
        if !self.list.is_empty() {
            o.push_str("\n\n");
            for i in &self.list {
                let _ = writeln!(o, "- [{}] {}", if i.done { "x" } else { " " }, i.item);
            }
        }
        if !self.note.is_empty() {
            let _ = write!(o, "\n\n{}", self.note);
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn done_has_to_be_earned() {
        let mut g = Goal::new(" port it ");
        assert_eq!(g.text, "port it");
        let two = |a: bool, b: bool| json!([{"item": "a", "done": a}, {"item": "b", "done": b}]);
        g.update(&json!({"status": "working", "note": "", "checklist": two(true, false)})).unwrap();
        assert_eq!(g.progress(), (1, 2));
        // Open items.
        let e = g.update(&json!({"status": "done", "note": "all good"})).unwrap_err().to_string();
        assert!(e.contains("still open: b"), "{e}");
        // The first claim asks for a check, and one without any check is refused.
        let done = json!({"status": "done", "note": "all good", "checklist": two(true, true)});
        assert!(g.update(&done).unwrap().contains("not closed yet"));
        assert!(g.active());
        assert!(g.update(&done).is_err());
        // Going back to work starts over.
        g.update(&json!({"status": "working", "note": "found a bug"})).unwrap();
        assert!(g.update(&done).unwrap().contains("not closed yet"));
        g.worked();
        g.update(&done).unwrap();
        assert_eq!(g.status, Status::Done);
    }

    #[test]
    fn sloppy_updates() {
        let mut g = Goal::new("x");
        assert!(g.update(&json!({"status": "finished"})).is_err());
        assert!(g.update(&json!({"status": "blocked", "note": " "})).is_err());
        g.update(&json!({"status": "working", "checklist": ["a", {"item": "b"}, {"nope": 1}, ""]})).unwrap();
        assert_eq!(g.progress(), (0, 2));
        // An empty list does not wipe the old one.
        g.update(&json!({"status": "working", "note": "n", "checklist": []})).unwrap();
        assert_eq!(g.progress(), (0, 2));
        assert!(g.brief().contains("[ ] a") && g.nudge().contains("a; b"));
    }
}

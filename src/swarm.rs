//! Several agents on one job.
//!
//! The lead agent hands out tasks, or lets Riven divide the functions of a
//! binary. Each worker is an ordinary agent with a conversation of its own.
//! All of them share the workspace, so a name one of them gives shows up in the
//! disassembly the others read next.

use crate::agent::Event;
use crate::llm::ToolDef;
use crate::re::Binary;
use crate::re::analysis::Function;
use crate::tools::{Args, clip, native};
use crate::workspace::Workspace;
use anyhow::{Result, anyhow, bail};
use regex::RegexBuilder;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const TOOL: &str = "swarm";

/// Most tasks in one call. More would flood the lead with reports.
pub const MAX_TASKS: usize = 32;

/// Code in one batch: about what a worker can read closely before its context
/// fills up with disassembly.
const BATCH_BYTES: u64 = 12 << 10;
const BATCH_FUNCTIONS: usize = 40;

/// Added to the system prompt of every worker.
pub const WORKER: &str = "\
# You are a worker in a swarm
- A lead agent gave you one task. Other workers handle the other parts at the same time. Do your task completely and nothing beyond it.
- Nobody reads along and nobody can answer questions. Decide sensible things yourself, and say so in the report.
- Names and comments from `annotate` are shared at once. If a function already has a good name, keep it. If a name is taken, choose a more specific one.
- `open_target` is not available. Tools read the swarm's target unless you pass `file`.
- Each project file belongs to the first worker that writes it. Put your code in files of your own. If a shared file such as lib.rs, a header or a build file needs a change, leave it and give the exact lines in your report.
- A build can fail because of another worker's unfinished file. Fix only errors in your own files.
- Your last message is the report, and the only thing the lead sees. Keep it under 400 words: results with their addresses, files written, what is uncertain, and what is left. Do not repeat disassembly or say how you worked.";

pub fn def(workers: usize) -> ToolDef {
    ToolDef {
        name: TOOL.into(),
        description: format!(
            "Give work to several agents that run at the same time ({workers} at once, the rest queue) and get their reports back. \
             Each starts with an empty conversation and shares the workspace, names, findings and project files. \
             Use it when the analyst asks for a swarm, or for a large job that divides into independent parts, such as naming or rewriting hundreds of functions. \
             It costs far more tokens than doing the work yourself, so do not use it for a question a few calls can answer. \
             Either pass `functions` to have Riven divide a binary's functions into batches that keep callers and callees together, or pass `tasks` that you divided yourself. \
             Before a rewrite, first write the shared types, module list and build files yourself, and say in `brief` which file each worker writes. \
             Afterwards check the reports, connect the parts and build."
        ),
        parameters: json!({"type": "object", "properties": {
            "brief": {"type": "string", "description": "What every worker has to know or do: the goal, conventions, facts established so far with addresses. They see nothing of this conversation. To show them an image from it, copy its [image …] marker"},
            "functions": {"type": "object", "description": "Divide functions into one task per batch; `brief` says what to do with them", "properties": {
                "todo": {"type": "string", "enum": ["name", "rewrite", "all"], "description": "name: only functions without a name. rewrite: only those not marked as rewritten. all: every one. Default name"},
                "filter": {"type": "string", "description": "Case-insensitive regex on the name"}}},
            "tasks": {"type": "array", "description": format!("At most {MAX_TASKS}, each complete on its own"), "items": {"type": "object", "properties": {
                "name": {"type": "string", "description": "One or two words, such as `network`"},
                "task": {"type": "string"}}, "required": ["name", "task"]}},
            "file": {"type": "string", "description": "Binary in the workspace the swarm works on. Default: the current target"}
        }, "required": ["brief"]}),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Waiting,
    Working,
    Done,
    /// It ended before the task did.
    Stopped,
}

/// One worker, as shown to the analyst.
#[derive(Clone, Debug)]
pub struct Worker {
    pub name: String,
    pub status: Status,
    /// What it is doing, or how it ended.
    pub doing: String,
    /// Tools it has called.
    pub calls: usize,
}

#[derive(Debug, PartialEq)]
pub struct Job {
    pub name: String,
    pub task: String,
}

pub struct Plan {
    pub jobs: Vec<Job>,
    pub target: Option<Arc<Binary>>,
    /// Functions that did not fit into this call.
    pub left: usize,
}

/// Work out who does what.
pub fn plan(ws: &Workspace, args: &Value, workers: usize) -> Result<Plan> {
    let a = Args(args);
    a.str("brief")?;
    let target = match a.opt("file") {
        Some(f) => Some(ws.pick(Some(&f))?),
        None => ws.current(),
    };
    let tasks = args["tasks"].as_array().filter(|t| !t.is_empty());
    let functions = Some(&args["functions"]).filter(|f| f.is_object() || **f == Value::Bool(true));
    match (tasks, functions) {
        (Some(_), Some(_)) => bail!("give either `tasks` or `functions`, not both"),
        (None, None) => bail!("give `tasks`, or `functions` to have them divided"),
        (Some(t), None) => {
            if t.len() > MAX_TASKS {
                bail!("{} tasks are too many for one call; at most {MAX_TASKS}", t.len());
            }
            let mut names = HashSet::new();
            let mut jobs = vec![];
            for (i, t) in t.iter().enumerate() {
                let task = t["task"].as_str().or(t.as_str()).filter(|s| !s.trim().is_empty());
                let task = task.ok_or_else(|| anyhow!("task {} has no `task` text", i + 1))?.to_string();
                let name = t["name"].as_str().unwrap_or_default().split_whitespace().collect::<Vec<_>>().join(" ");
                let mut name: String = name.chars().filter(|c| !c.is_control()).take(24).collect();
                // Files are claimed by name, so no two may share one.
                if name.is_empty() || !names.insert(name.clone()) {
                    name = format!("{name}#{}", i + 1);
                    names.insert(name.clone());
                }
                jobs.push(Job { name, task });
            }
            Ok(Plan { jobs, target, left: 0 })
        }
        (None, Some(f)) => {
            let b = target.ok_or_else(|| anyhow!("no target is open. Call open_target first, or pass `file`."))?;
            let (batches, left) = divide(&b, f, workers)?;
            let jobs = batches
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    let mut task = String::from("Do what the brief says for exactly these functions (address, size, name):");
                    for f in v {
                        let _ = write!(task, "\n{:#x}  {}  {}", f.addr, f.end - f.addr, b.label(f.addr).unwrap_or_default());
                    }
                    Job { name: format!("batch {}", i + 1), task }
                })
                .collect();
            Ok(Plan { jobs, target: Some(b), left })
        }
    }
}

/// Functions in batches of similar size, and how many did not fit.
fn divide(b: &Binary, how: &Value, workers: usize) -> Result<(Vec<Vec<Function>>, usize)> {
    if !b.supports_disasm() {
        bail!("the built-in engine finds no functions in {} ({}); divide the work with `tasks`", b.img.file_name(), b.img.kind);
    }
    let a = Args(how);
    let todo = a.opt("todo").unwrap_or_else(|| "name".into());
    if !["name", "rewrite", "all"].contains(&todo.as_str()) {
        bail!("`todo` must be name, rewrite or all");
    }
    let re = a.opt("filter").map(|f| RegexBuilder::new(&f).case_insensitive(true).build()).transpose();
    let re = re.map_err(|e| anyhow!("bad filter: {e}"))?;
    let done: HashSet<u64> = b.notes.read().unwrap().ports.keys().copied().collect();
    let want: Vec<Function> = by_calls(b)
        .into_iter()
        .filter(|f| match todo.as_str() {
            "name" => !b.is_named(f.addr),
            "rewrite" => !done.contains(&f.addr),
            _ => true,
        })
        .filter(|f| re.as_ref().is_none_or(|r| b.label(f.addr).is_some_and(|n| r.is_match(&n))))
        .collect();
    if want.is_empty() {
        bail!("no functions are left that match; nothing was started");
    }
    let total: u64 = want.iter().map(|f| f.end - f.addr).sum();
    // A small job is still worth spreading over all workers.
    let size = total.div_ceil(workers.max(1) as u64).clamp(1, BATCH_BYTES);
    let mut out: Vec<Vec<Function>> = vec![];
    let mut used = 0;
    for (i, f) in want.iter().enumerate() {
        let n = f.end - f.addr;
        if out.last().is_none_or(|v| used + n > size || v.len() >= BATCH_FUNCTIONS) {
            if out.len() == MAX_TASKS {
                return Ok((out, want.len() - i));
            }
            out.push(vec![]);
            used = 0;
        }
        out.last_mut().unwrap().push(*f);
        used += n;
    }
    Ok((out, 0))
}

/// Every function that is not just a jump to an import, callees before their
/// callers. Neighbours in this order tend to belong together.
fn by_calls(b: &Binary) -> Vec<Function> {
    let mut seen = HashSet::new();
    let mut out = vec![];
    for root in &b.an.functions {
        let mut stack = vec![(*root, false)];
        while let Some((f, children_done)) = stack.pop() {
            if children_done {
                out.push(f);
            } else if seen.insert(f.addr) {
                stack.push((f, true));
                let next = b.callees(f).into_iter().rev().filter_map(|c| b.function(c));
                stack.extend(next.filter(|c| !seen.contains(&c.addr)).map(|c| (c, false)));
            }
        }
    }
    out.retain(|f| !b.an.thunks.contains_key(&f.addr));
    out
}

/// The message a worker starts with.
pub fn opening(p: &Plan, i: usize, brief: &str) -> String {
    let job = &p.jobs[i];
    let mut o = format!("You are worker `{}`, one of {}.", job.name, p.jobs.len());
    if let Some(b) = &p.target {
        let _ = write!(o, "\n\n# Target\n{}", clip(native::overview(b), 5000));
    }
    let _ = write!(o, "\n\n# Brief for all workers\n{}\n\n# Your task\n{}", brief.trim(), job.task.trim());
    o
}

/// Which worker writes which file.
#[derive(Clone, Default)]
pub struct Claims(Arc<Mutex<HashMap<PathBuf, String>>>);

impl Claims {
    /// Take a file for one worker, or say who has it.
    pub fn take(&self, path: &Path, who: &str) -> Result<()> {
        // Windows does not tell A.rs from a.rs.
        let key = if cfg!(windows) { path.to_string_lossy().to_lowercase().into() } else { path.to_path_buf() };
        let mut m = self.0.lock().unwrap();
        let owner = m.entry(key).or_insert_with(|| who.into());
        if owner != who {
            bail!(
                "{} belongs to worker `{owner}`. Write to a file of your own, and put the lines this one needs in your report.",
                path.display()
            );
        }
        Ok(())
    }
}

/// What makes an agent a worker.
pub struct Seat {
    pub name: String,
    pub claims: Claims,
    /// What tools read when no file is named. The analyst can look at another
    /// binary meanwhile without sending the swarm there.
    pub target: Option<PathBuf>,
}

pub struct Report {
    pub text: String,
    pub done: bool,
    pub usage: crate::llm::Usage,
}

/// The state of all workers. Every change is sent to the UI.
pub struct Board<'a> {
    pub id: &'a str,
    pub workers: Mutex<Vec<Worker>>,
    /// Names of the tools that are running, by worker and call.
    pub running: Mutex<HashMap<(usize, String), String>>,
    pub emit: &'a (dyn Fn(Event) + Sync),
}

impl Board<'_> {
    pub fn set(&self, i: usize, status: Status, doing: impl Into<String>) {
        let mut v = self.workers.lock().unwrap();
        (v[i].status, v[i].doing) = (status, doing.into());
        (self.emit)(Event::Swarm { id: self.id.into(), workers: v.clone() });
    }

    /// Pass on what the analyst should see of a worker's event.
    pub fn on(&self, i: usize, e: Event) {
        match e {
            Event::ToolStart { id, name, args } => {
                self.workers.lock().unwrap()[i].calls += 1;
                let (_, short) = crate::tui::transcript::title(&name, &args);
                self.set(i, Status::Working, format!("{short} {}", crate::tui::transcript::gist(&name, &args)));
                self.running.lock().unwrap().insert((i, id), name);
            }
            Event::ToolEnd { id, out, .. } => {
                let name = self.running.lock().unwrap().remove(&(i, id)).unwrap_or_default();
                (self.emit)(Event::Worked { name, out });
            }
            // That concerns everyone.
            Event::Notice(n) if n.starts_with("budget: ") => (self.emit)(Event::Notice(n)),
            Event::Notice(n) => self.set(i, Status::Working, n),
            Event::Approve { name, what, scope, reply, .. } => {
                let who = Some(self.workers.lock().unwrap()[i].name.clone());
                (self.emit)(Event::Approve { who, name, what, scope, reply });
            }
            _ => {}
        }
    }
}

/// All reports in one text for the lead.
pub fn summary(p: &Plan, reports: &[Report], max: usize) -> String {
    let done = reports.iter().filter(|r| r.done).count();
    let mut o = format!("{done} of {} workers finished", reports.len());
    if p.left > 0 {
        let _ = write!(o, "; {} functions did not fit, so call again with the same `functions` for the next ones", p.left);
    }
    // One long report must not push out the others.
    let each = (max / reports.len().max(1)).clamp(800, 4000);
    for (j, r) in p.jobs.iter().zip(reports) {
        let how = if r.done { "" } else { " (NOT FINISHED)" };
        let _ = write!(o, "\n\n## {}{how}\n{}", j.name, clip(r.text.trim().into(), each));
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Workspace {
        let ws = Workspace::new(std::env::temp_dir());
        ws.open(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples/elf-x64-stripped.so")).unwrap();
        ws
    }

    #[test]
    fn functions_are_divided_without_loss_or_overlap() {
        let ws = sample();
        let b = ws.current().unwrap();
        let own: HashSet<u64> = b.an.functions.iter().map(|f| f.addr).filter(|a| !b.an.thunks.contains_key(a)).collect();
        for workers in [1, 3, 100] {
            let (v, left) = divide(&b, &json!({"todo": "all"}), workers).unwrap();
            let all: Vec<u64> = v.iter().flatten().map(|f| f.addr).collect();
            assert!(v.len() <= MAX_TASKS && v.iter().all(|x| !x.is_empty()));
            assert_eq!(all.len() + left, own.len());
            assert_eq!(all.iter().copied().collect::<HashSet<_>>().len(), all.len());
        }
        let (named, _) = divide(&b, &json!({}), 2).unwrap();
        assert!(named.iter().flatten().all(|f| !b.is_named(f.addr)));
        assert!(divide(&b, &json!({"filter": "no such name"}), 2).is_err());
        assert!(divide(&b, &json!({"todo": "x"}), 2).is_err());
    }

    #[test]
    fn callees_come_first() {
        let ws = sample();
        let b = ws.current().unwrap();
        let v = by_calls(&b);
        let at: HashMap<u64, usize> = v.iter().enumerate().map(|(i, f)| (f.addr, i)).collect();
        let leaf_first = |f: &Function| {
            // Recursion has no right order, so only look at calls to leaves.
            b.callees(*f)
                .iter()
                .filter(|c| b.function(**c).is_some_and(|c| b.callees(c).is_empty()))
                .all(|c| at.get(c).is_none_or(|i| *i < at[&f.addr]))
        };
        assert!(v.iter().all(leaf_first));
    }

    #[test]
    fn tasks_are_checked() {
        let ws = Workspace::new(std::env::temp_dir());
        let go = |v: Value| plan(&ws, &v, 4);
        let p = go(json!({"brief": "b", "tasks": [{"name": "a", "task": "x"}, {"name": "a", "task": "y"}, "z"]})).unwrap();
        let names: Vec<&str> = p.jobs.iter().map(|j| j.name.as_str()).collect();
        assert_eq!(names, ["a", "a#2", "#3"]);
        assert!(opening(&p, 1, "the brief").contains("the brief"));
        for bad in [
            json!({"tasks": ["x"]}),
            json!({"brief": "b"}),
            json!({"brief": "b", "tasks": [{"name": "a"}]}),
            json!({"brief": "b", "tasks": ["x"], "functions": {}}),
            json!({"brief": "b", "functions": {}}),
            json!({"brief": "b", "tasks": vec!["x"; MAX_TASKS + 1]}),
        ] {
            assert!(go(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_file_has_one_writer() {
        let c = Claims::default();
        c.take(Path::new("/p/a.rs"), "one").unwrap();
        c.take(Path::new("/p/a.rs"), "one").unwrap();
        c.take(Path::new("/p/b.rs"), "two").unwrap();
        assert!(c.take(Path::new("/p/a.rs"), "two").unwrap_err().to_string().contains("`one`"));
    }
}

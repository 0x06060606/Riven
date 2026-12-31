//! A Model Context Protocol client, so engines such as zword and REA can be
//! used as tools.
//!
//! Servers with many tools are not listed to the model one by one: their
//! schemas alone can fill a context window. Those are reached through
//! `mcp_search` and `mcp_call`.

use crate::config::{Expose, McpServer};
use crate::llm::ToolDef;
use crate::tools::{Args, Output, Risk};
use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;

/// Above this many tools, `expose = "auto"` switches to search.
const DIRECT_LIMIT: usize = 32;
const PROTOCOL: &str = "2025-06-18";

#[derive(Clone, Debug)]
pub struct Tool {
    pub server: String,
    /// The name the server knows.
    pub raw: String,
    /// The name the model sees.
    pub name: String,
    pub description: String,
    pub schema: Value,
    /// May run without asking, going by what the server declares.
    pub safe: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Status {
    Disabled,
    Starting,
    Ready { tools: usize, searched: bool },
    Failed(String),
}

struct Server {
    name: String,
    cfg: McpServer,
    status: RwLock<Status>,
    tools: RwLock<Arc<Vec<Tool>>>,
    conn: RwLock<Option<Arc<Conn>>>,
    /// Held while the server is being started again.
    starting: tokio::sync::Mutex<()>,
    places: Places,
    changed: watch::Sender<u64>,
}

pub struct Hub {
    servers: Vec<Arc<Server>>,
    changed: watch::Sender<u64>,
}

/// The first `npx` run downloads.
const START: Duration = Duration::from_secs(90);

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value>>>>>;

enum Conn {
    Stdio {
        stdin: Arc<tokio::sync::Mutex<Option<tokio::process::ChildStdin>>>,
        pending: Pending,
        next: AtomicU64,
        /// Cleared when the process closes its output.
        alive: Arc<AtomicBool>,
    },
    Http {
        http: reqwest::Client,
        url: String,
        headers: BTreeMap<String, String>,
        session: Mutex<Option<String>>,
        next: AtomicU64,
        /// Cleared when the server no longer knows the session.
        alive: AtomicBool,
    },
}

/// Values for `{target_dir}`-style placeholders in server configuration.
#[derive(Clone, Debug, Default)]
pub struct Places {
    pub cwd: PathBuf,
    pub target: Option<PathBuf>,
}

impl Places {
    fn fill(&self, s: &str) -> String {
        let target = self.target.clone().unwrap_or_else(|| self.cwd.clone());
        let dir = match &self.target {
            Some(t) if t.is_dir() => t,
            Some(t) => t.parent().unwrap_or(&self.cwd),
            None => &self.cwd,
        };
        let mut s = s
            .replace("{cwd}", &self.cwd.to_string_lossy())
            .replace("{target_dir}", &dir.to_string_lossy())
            .replace("{target}", &target.to_string_lossy())
            .replace("{data_dir}", &crate::config::data_dir().to_string_lossy());
        // `${VAR}` keeps secrets out of the configuration file.
        while let Some(i) = s.find("${")
            && let Some(j) = s[i..].find('}')
        {
            let v = std::env::var(&s[i + 2..i + j]).unwrap_or_default().replace("${", "$ {");
            s.replace_range(i..=i + j, &v);
        }
        s
    }
}

impl Hub {
    /// Start every enabled server in the background.
    pub fn start(cfg: &BTreeMap<String, McpServer>, places: Places) -> Arc<Hub> {
        let changed = watch::Sender::new(0);
        let servers: Vec<_> = cfg
            .iter()
            .map(|(name, c)| {
                Arc::new(Server {
                    name: name.clone(),
                    cfg: c.clone(),
                    status: RwLock::new(if c.disabled { Status::Disabled } else { Status::Starting }),
                    tools: RwLock::default(),
                    conn: RwLock::default(),
                    starting: Default::default(),
                    places: places.clone(),
                    changed: changed.clone(),
                })
            })
            .collect();
        let hub = Arc::new(Hub { servers, changed });
        for s in hub.servers.iter().filter(|s| !s.cfg.disabled) {
            let s = s.clone();
            tokio::spawn(async move { s.start().await });
        }
        hub
    }

    /// Start every engine that is not running again. Returns their names.
    pub fn restart(&self) -> Vec<String> {
        let down = self.servers.iter().filter(|s| matches!(*s.status.read().unwrap(), Status::Failed(_)));
        down.cloned()
            .map(|s| {
                let name = s.name.clone();
                tokio::spawn(async move { s.revive().await.map(drop) });
                name
            })
            .collect()
    }

    pub fn status(&self) -> Vec<(String, Status)> {
        self.servers.iter().map(|s| (s.name.clone(), s.status.read().unwrap().clone())).collect()
    }

    /// Changes whenever a server's status does.
    pub fn watch(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// Wait until no server is still starting, or `limit` passes.
    pub async fn settle(&self, limit: Duration) {
        let mut w = self.watch();
        let busy = || self.servers.iter().any(|s| *s.status.read().unwrap() == Status::Starting);
        let _ = tokio::time::timeout(limit, async { while busy() && w.changed().await.is_ok() {} }).await;
    }

    /// Close stdin so servers can exit on their own.
    pub async fn stop(&self) {
        for s in &self.servers {
            let conn = s.conn.read().unwrap().clone();
            if let Some(Conn::Stdio { stdin, .. }) = conn.as_deref() {
                stdin.lock().await.take();
            }
        }
    }

    pub fn all(&self) -> Vec<Tool> {
        self.servers.iter().flat_map(|s| s.tools.read().unwrap().to_vec()).collect()
    }

    fn split(&self) -> (Vec<Tool>, Vec<Tool>) {
        let (mut direct, mut searched) = (vec![], vec![]);
        for s in &self.servers {
            // Also while it is down: a call starts it again.
            if s.searched(s.tools.read().unwrap().len()) { &mut searched } else { &mut direct }
                .extend(s.tools.read().unwrap().iter().cloned());
        }
        (direct, searched)
    }

    pub fn defs(&self) -> Vec<ToolDef> {
        let (direct, searched) = self.split();
        let mut v: Vec<ToolDef> =
            direct.into_iter().map(|t| ToolDef { name: t.name, description: t.description, parameters: t.schema }).collect();
        if !searched.is_empty() {
            let mut by: BTreeMap<&str, usize> = BTreeMap::new();
            for t in &searched {
                *by.entry(&t.server).or_default() += 1;
            }
            let by: Vec<String> = by.iter().map(|(s, n)| format!("{s} ({n} tools)")).collect();
            v.push(ToolDef {
                name: "mcp_search".into(),
                description: format!("Find tools on connected engines: {}. Returns names, descriptions and argument schemas to use with mcp_call.", by.join(", ")),
                parameters: json!({"type": "object", "properties": {"query": {"type": "string", "description": "What you want to do, in a few keywords"}}, "required": ["query"]}),
            });
            v.push(ToolDef {
                name: "mcp_call".into(),
                description: "Call a tool found with mcp_search.".into(),
                parameters: json!({"type": "object", "properties": {"name": {"type": "string"}, "arguments": {"type": "object"}}, "required": ["name", "arguments"]}),
            });
        }
        v
    }

    fn find(&self, name: &str) -> Option<(Arc<Server>, Tool)> {
        self.servers.iter().find_map(|s| {
            let t = s.tools.read().unwrap().iter().find(|t| t.name == name).cloned()?;
            Some((s.clone(), t))
        })
    }

    pub fn has(&self, name: &str) -> bool {
        matches!(name, "mcp_search" | "mcp_call") || self.find(name).is_some()
    }

    pub fn risk(&self, name: &str, args: &Value) -> Risk {
        let (name, args) = match name {
            "mcp_call" => (args["name"].as_str().unwrap_or_default(), &args["arguments"]),
            _ => (name, args),
        };
        match self.find(name) {
            Some((_, t)) if !t.safe => Risk::Act { what: args.to_string(), scope: name.into(), edit: false },
            _ => Risk::Safe,
        }
    }

    pub async fn run(&self, name: &str, args: Value, cancel: &CancellationToken) -> Result<Output> {
        match name {
            "mcp_search" => Ok(Output::text(self.search(&Args(&args).str("query")?))),
            "mcp_call" => {
                let n = Args(&args).str("name")?;
                let inner = match &args["arguments"] {
                    Value::Null => json!({}),
                    Value::String(s) => crate::tools::parse_args(s)?,
                    v => v.clone(),
                };
                self.call(&n, inner, cancel).await
            }
            _ => self.call(name, args, cancel).await,
        }
    }

    fn search(&self, query: &str) -> String {
        let (_, tools) = self.split();
        let words: Vec<String> =
            query.to_lowercase().split(|c: char| !c.is_alphanumeric()).filter(|w| w.len() > 1).map(String::from).collect();
        let mut hits: Vec<(usize, &Tool)> = tools
            .iter()
            .map(|t| {
                let (n, d) = (t.raw.to_lowercase(), t.description.to_lowercase());
                let score = words.iter().map(|w| 4 * usize::from(n.contains(w)) + usize::from(d.contains(w))).sum();
                (score, t)
            })
            .filter(|h| h.0 > 0)
            .collect();
        hits.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.name.cmp(&b.1.name)));
        if hits.is_empty() {
            let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
            return format!("no tool matches. All of them: {}", names.join(", "));
        }
        let mut o = String::new();
        for (_, t) in hits.iter().take(6) {
            o.push_str(&format!("{}\n  {}\n  arguments: {}\n\n", t.name, t.description, t.schema));
        }
        let rest: Vec<&str> = hits.iter().skip(6).take(20).map(|h| h.1.name.as_str()).collect();
        if !rest.is_empty() {
            o.push_str(&format!("also matching: {}", rest.join(", ")));
        }
        o
    }

    async fn call(&self, name: &str, args: Value, cancel: &CancellationToken) -> Result<Output> {
        let (s, t) = self.find(name).ok_or_else(|| anyhow!("there is no tool named `{name}`; use mcp_search"))?;
        let conn = match s.live() {
            Some(c) => c,
            None => {
                // On its own, so that cancelling the call does not stop it halfway.
                let s = s.clone();
                tokio::select! {
                    c = tokio::spawn(async move { s.revive().await }) => c??,
                    _ = cancel.cancelled() => bail!("cancelled"),
                }
            }
        };
        let limit = Duration::from_secs(s.cfg.timeout.unwrap_or(300));
        let v = conn.request("tools/call", json!({"name": t.raw, "arguments": args}), limit, cancel).await?;
        let mut text = String::new();
        for c in v["content"].as_array().into_iter().flatten() {
            let part = match c["type"].as_str() {
                Some("text") => c["text"].as_str().unwrap_or_default().to_string(),
                Some("resource") if c["resource"]["text"].is_string() => c["resource"]["text"].as_str().unwrap().into(),
                Some(k) => format!("[{k} content, {} characters, not shown]", c["data"].as_str().map_or(0, str::len)),
                None => continue,
            };
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(&part);
        }
        if text.is_empty() && !v["structuredContent"].is_null() {
            text = v["structuredContent"].to_string();
        }
        Ok(Output { ok: v["isError"] != true, ..Output::text(text) })
    }
}

fn public_name(server: &str, tool: &str) -> String {
    let clean = |s: &str| -> String {
        s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' }).collect()
    };
    let mut n = format!("{}__{}", clean(server), clean(tool));
    n.truncate(64); // the limit most providers enforce
    n
}

impl Server {
    fn searched(&self, tools: usize) -> bool {
        match self.cfg.expose {
            Expose::Auto => tools > DIRECT_LIMIT,
            Expose::All => false,
            Expose::Search => true,
        }
    }

    fn live(&self) -> Option<Arc<Conn>> {
        self.conn.read().unwrap().clone().filter(|c| c.alive())
    }

    fn set(&self, st: Status) {
        *self.status.write().unwrap() = st;
        self.changed.send_modify(|n| *n += 1);
    }

    async fn start(self: &Arc<Self>) {
        let _one = self.starting.lock().await;
        self.launch().await;
    }

    /// The connection, after starting a server that has stopped.
    async fn revive(self: &Arc<Self>) -> Result<Arc<Conn>> {
        let _one = self.starting.lock().await;
        // Another call may have done it in the meantime.
        if let Some(c) = self.live() {
            return Ok(c);
        }
        self.set(Status::Starting);
        self.launch().await;
        self.live().ok_or_else(|| match &*self.status.read().unwrap() {
            Status::Failed(e) => anyhow!("{} is not running and could not be started again: {e}", self.name),
            _ => anyhow!("{} is not running", self.name),
        })
    }

    async fn launch(self: &Arc<Self>) {
        let st = match tokio::time::timeout(START, self.connect()).await {
            Ok(Ok(st)) => st,
            Ok(Err(e)) => Status::Failed(format!("{e:#}")),
            Err(_) => Status::Failed(format!("did not start within {} seconds", START.as_secs())),
        };
        let ready = matches!(st, Status::Ready { .. });
        self.set(st);
        // It may have exited before it counted as ready, which `stopped` ignores.
        if ready && self.live().is_none() {
            self.stopped("");
        }
    }

    /// The process ended by itself.
    fn stopped(&self, why: &str) {
        let was = matches!(*self.status.read().unwrap(), Status::Ready { .. });
        if was {
            let why = if why.is_empty() { String::new() } else { format!(" ({why})") };
            self.set(Status::Failed(format!("stopped{why}; the next call starts it again")));
        }
    }

    async fn connect(self: &Arc<Self>) -> Result<Status> {
        let places = &self.places;
        let errors: Arc<Mutex<VecDeque<String>>> = Arc::default();
        let conn = Arc::new(match &self.cfg.url {
            Some(u) => Conn::Http {
                http: reqwest::Client::builder().connect_timeout(Duration::from_secs(15)).build()?,
                url: places.fill(u),
                headers: self.cfg.headers.iter().map(|(k, v)| (k.clone(), places.fill(v))).collect(),
                session: Mutex::new(None),
                next: AtomicU64::new(1),
                alive: AtomicBool::new(true),
            },
            None => self.spawn(places, errors.clone())?,
        });
        let never = CancellationToken::new();
        let init = json!({
            "protocolVersion": PROTOCOL, "capabilities": {},
            "clientInfo": {"name": "riven", "version": env!("CARGO_PKG_VERSION")}
        });
        let limit = Duration::from_secs(90);
        let hello = conn.request("initialize", init, limit, &never).await.map_err(|e| {
            let tail = errors.lock().unwrap().iter().cloned().collect::<Vec<_>>().join(" | ");
            if tail.is_empty() { e } else { anyhow!("{e}: {tail}") }
        })?;
        conn.notify("notifications/initialized", json!({})).await?;
        let mut tools = vec![];
        if !hello["capabilities"]["tools"].is_null() {
            let mut cursor = Value::Null;
            for _ in 0..50 {
                let p = if cursor.is_null() { json!({}) } else { json!({"cursor": cursor}) };
                let v = conn.request("tools/list", p, limit, &never).await?;
                for t in v["tools"].as_array().into_iter().flatten() {
                    let Some(raw) = t["name"].as_str() else { continue };
                    let mut schema = t["inputSchema"].clone();
                    match schema.as_object_mut() {
                        Some(o) => {
                            o.remove("$schema");
                            o.entry("properties").or_insert_with(|| json!({}));
                        }
                        None => schema = json!({"type": "object", "properties": {}}),
                    }
                    tools.push(Tool {
                        server: self.name.clone(),
                        raw: raw.into(),
                        name: public_name(&self.name, raw),
                        description: t["description"].as_str().or(t["title"].as_str()).unwrap_or_default().into(),
                        schema,
                        // Engines that keep an analysis cache are not strictly
                        // read-only, but say that they destroy nothing and stay local.
                        safe: t["annotations"]["readOnlyHint"] == true
                            || (t["annotations"]["destructiveHint"] == false && t["annotations"]["openWorldHint"] == false),
                    });
                }
                cursor = v["nextCursor"].clone();
                if cursor.is_null() {
                    break;
                }
            }
        }
        let st = Status::Ready { tools: tools.len(), searched: self.searched(tools.len()) };
        *self.tools.write().unwrap() = Arc::new(tools);
        *self.conn.write().unwrap() = Some(conn);
        Ok(st)
    }

    fn spawn(self: &Arc<Self>, places: &Places, errors: Arc<Mutex<VecDeque<String>>>) -> Result<Conn> {
        if self.cfg.command.is_empty() {
            bail!("needs a `command` or a `url`");
        }
        let program = find_program(&places.fill(&self.cfg.command))?;
        let mut c = tokio::process::Command::new(&program);
        c.args(self.cfg.args.iter().map(|a| places.fill(a)))
            .envs(self.cfg.env.iter().map(|(k, v)| (k, places.fill(v))))
            .current_dir(&places.cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Ctrl+C in the terminal is for Riven, not for its servers.
        #[cfg(unix)]
        c.process_group(0);
        #[cfg(windows)]
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        let mut child = c.spawn().with_context(|| format!("cannot start {}", program.display()))?;
        let stdin = Arc::new(tokio::sync::Mutex::new(child.stdin.take()));
        let (stdout, stderr) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
        let pending: Pending = Arc::default();
        let alive = Arc::new(AtomicBool::new(true));
        let last_words = errors.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(l)) = lines.next_line().await {
                let mut e = errors.lock().unwrap();
                if e.len() == 6 {
                    e.pop_front();
                }
                e.push_back(l.chars().take(300).collect());
            }
        });
        let (p, w, up, me) = (pending.clone(), stdin.clone(), alive.clone(), Arc::downgrade(self));
        tokio::spawn(async move {
            let mut r = BufReader::new(stdout);
            let mut line = Vec::new();
            loop {
                line.clear();
                match r.read_until(b'\n', &mut line).await {
                    Ok(n) if n > 0 => {}
                    _ => break,
                }
                let Ok(v) = serde_json::from_slice::<Value>(&line) else { continue };
                if v["method"].is_string() {
                    if !v["id"].is_null() {
                        let reply = answer(&v);
                        let _ = write_line(&w, &reply).await;
                    }
                } else if let Some(tx) = v["id"].as_u64().and_then(|id| p.lock().unwrap().remove(&id)) {
                    let _ = tx.send(unwrap_result(v));
                }
            }
            up.store(false, Ordering::SeqCst);
            // Dropping the senders fails every call still waiting.
            p.lock().unwrap().clear();
            w.lock().await.take();
            if let Some(s) = me.upgrade() {
                let why = last_words.lock().unwrap().back().cloned().unwrap_or_default();
                s.stopped(&why);
            }
            let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
        });
        Ok(Conn::Stdio { stdin, pending, next: AtomicU64::new(1), alive })
    }
}

/// Requests a server may send to the client.
fn answer(v: &Value) -> Value {
    match v["method"].as_str() {
        Some("ping") => json!({"jsonrpc": "2.0", "id": v["id"], "result": {}}),
        _ => json!({"jsonrpc": "2.0", "id": v["id"], "error": {"code": -32601, "message": "not supported by this client"}}),
    }
}

fn unwrap_result(mut v: Value) -> Result<Value> {
    if !v["error"].is_null() {
        bail!("{}", v["error"]["message"].as_str().unwrap_or("the server reported an error"));
    }
    Ok(v["result"].take())
}

async fn write_line(w: &tokio::sync::Mutex<Option<tokio::process::ChildStdin>>, v: &Value) -> Result<()> {
    let mut g = w.lock().await;
    let s = g.as_mut().ok_or_else(|| anyhow!("the server has exited"))?;
    s.write_all(format!("{v}\n").as_bytes()).await.context("the server has exited")?;
    s.flush().await?;
    Ok(())
}

impl Conn {
    fn alive(&self) -> bool {
        match self {
            Conn::Stdio { alive, .. } => alive.load(Ordering::SeqCst),
            Conn::Http { alive, .. } => alive.load(Ordering::SeqCst),
        }
    }

    async fn notify(&self, method: &str, params: Value) -> Result<()> {
        let m = json!({"jsonrpc": "2.0", "method": method, "params": params});
        match self {
            Conn::Stdio { stdin, .. } => write_line(stdin, &m).await,
            Conn::Http { .. } => self.post(&m, None).await.map(|_| ()),
        }
    }

    async fn request(&self, method: &str, params: Value, limit: Duration, cancel: &CancellationToken) -> Result<Value> {
        let id = match self {
            Conn::Stdio { next, .. } | Conn::Http { next, .. } => next.fetch_add(1, Ordering::Relaxed),
        };
        let m = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let work = async {
            match self {
                Conn::Stdio { stdin, pending, .. } => {
                    let (tx, rx) = oneshot::channel();
                    pending.lock().unwrap().insert(id, tx);
                    write_line(stdin, &m).await?;
                    rx.await.map_err(|_| anyhow!("the server exited"))?
                }
                Conn::Http { .. } => self.post(&m, Some(id)).await,
            }
        };
        let why = tokio::select! {
            r = tokio::time::timeout(limit, work) => match r {
                Ok(r) => return r,
                Err(_) => format!("no answer after {} seconds", limit.as_secs()),
            },
            _ = cancel.cancelled() => "cancelled".into(),
        };
        if let Conn::Stdio { pending, .. } = self {
            pending.lock().unwrap().remove(&id);
        }
        let note = self.notify("notifications/cancelled", json!({"requestId": id, "reason": why}));
        let _ = tokio::time::timeout(Duration::from_secs(2), note).await;
        bail!("{why}")
    }

    async fn post(&self, m: &Value, want: Option<u64>) -> Result<Value> {
        let Conn::Http { http, url, headers, session, alive, .. } = self else { unreachable!() };
        let mut r = http
            .post(url)
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", PROTOCOL)
            .json(m);
        for (k, v) in headers {
            r = r.header(k, v);
        }
        if let Some(s) = session.lock().unwrap().clone() {
            r = r.header("mcp-session-id", s);
        }
        let resp = r.send().await.with_context(|| format!("cannot reach {url}"))?;
        if let Some(s) = resp.headers().get("mcp-session-id").and_then(|v| v.to_str().ok()) {
            *session.lock().unwrap() = Some(s.into());
        }
        if !resp.status().is_success() {
            let (st, body) = (resp.status(), resp.text().await.unwrap_or_default());
            if st.as_u16() == 404 && session.lock().unwrap().is_some() {
                alive.store(false, Ordering::SeqCst);
                bail!("the server ended the session; call again to start a new one");
            }
            bail!("HTTP {st}: {}", body.chars().take(300).collect::<String>());
        }
        let Some(id) = want else { return Ok(Value::Null) };
        let sse = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).is_some_and(|c| c.contains("event-stream"));
        if !sse {
            return unwrap_result(resp.json().await?);
        }
        let mut p = crate::llm::sse::Parser::default();
        let mut body = resp.bytes_stream();
        while let Some(c) = body.next().await {
            for d in p.push(&c?) {
                let Ok(v) = serde_json::from_str::<Value>(&d) else { continue };
                if v["id"].as_u64() == Some(id) && v["method"].is_null() {
                    return unwrap_result(v);
                }
            }
        }
        bail!("the stream ended without a result")
    }
}

/// Find an executable the way a shell would. On Windows that includes `.cmd`
/// shims such as `npx`, which process creation alone does not find.
fn find_program(cmd: &str) -> Result<PathBuf> {
    let p = Path::new(cmd);
    let exts: Vec<String> = if cfg!(windows) && p.extension().is_none() {
        std::env::var("PATHEXT").unwrap_or_else(|_| ".EXE;.CMD;.BAT".into()).split(';').map(|e| e.to_lowercase()).collect()
    } else {
        vec![String::new()]
    };
    let dirs: Vec<PathBuf> = if p.components().count() > 1 {
        vec![PathBuf::new()]
    } else {
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect()
    };
    for d in &dirs {
        for e in &exts {
            let f = d.join(format!("{cmd}{e}"));
            if f.is_file() {
                return Ok(f);
            }
        }
    }
    bail!("`{cmd}` was not found")
}

/// Servers already configured in other clients: (file, name, server).
pub fn importable() -> Vec<(PathBuf, String, McpServer)> {
    let Some(home) = directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf()) else { return vec![] };
    let mut out: Vec<(PathBuf, String, McpServer)> = vec![];
    for f in [".claude.json", ".cursor/mcp.json"] {
        let f = home.join(f);
        let Some(v) = std::fs::read(&f).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { continue };
        for (name, s) in v["mcpServers"].as_object().into_iter().flatten() {
            let strings = |v: &Value| -> BTreeMap<String, String> { serde_json::from_value(v.clone()).unwrap_or_default() };
            let srv = McpServer {
                command: s["command"].as_str().unwrap_or_default().into(),
                args: serde_json::from_value(s["args"].clone()).unwrap_or_default(),
                env: strings(&s["env"]),
                url: s["url"].as_str().map(String::from),
                headers: strings(&s["headers"]),
                ..Default::default()
            };
            if (!srv.command.is_empty() || srv.url.is_some()) && !out.iter().any(|o| o.1 == *name) {
                out.push((f.clone(), name.clone(), srv));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders() {
        let p = Places { cwd: "/w".into(), target: Some("/t/a.exe".into()) };
        assert_eq!(p.fill("{target_dir}|{cwd}"), "/t|/w");
        let none = Places { cwd: "/w".into(), target: None };
        assert_eq!(none.fill("{target_dir}"), "/w");
        assert_eq!(none.fill("x${RIVEN_SURELY_UNSET}y"), "xy");
    }

    #[test]
    fn names_fit_provider_limits() {
        let n = public_name("my server", &"x.y".repeat(40));
        assert!(n.len() <= 64 && n.starts_with("my_server__x_y"));
    }
}

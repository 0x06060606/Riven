//! UI state and behaviour. Nothing here touches the terminal, so the whole
//! interface can be driven and drawn in tests.

use super::art::{self, Strip};
use super::editor::Editor;
use super::inspector::{self, Inspector, Tab};
use super::overlay::{Act, Approval, Ask, Item, Picker, Prompt};
use super::text::{clean, count, duration, fit, width};
use super::theme::{THEMES, Theme, by_name, c, mix};
use super::transcript::{Block, Tool, Transcript, shimmer, title};
use crate::agent::{Cmd, Event, Shared, visible};
use crate::config::{self, Config, PRESETS, State};
use crate::llm::{Client, ModelInfo, Msg, Usage};
use crate::mcp::Status;
use crate::re::Binary;
use crate::session;
use crate::tools::{Tools, native};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::{Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

/// Everything that reaches the UI from other tasks.
pub enum Ui {
    Agent(Event),
    Opened(PathBuf, Result<Arc<Binary>, String>),
    Models(String, Result<Vec<ModelInfo>, String>),
    Window(Arc<Client>, usize),
    /// Local model servers that answered.
    Local(Vec<String>),
    Engines,
}

pub const COMMANDS: &[(&str, &str, &str)] = &[
    ("open", "<path>", "Analyse a binary and make it the target"),
    ("model", "[id]", "Choose a model"),
    ("provider", "[id]", "Choose a provider"),
    ("key", "", "Set the API key for the current provider"),
    ("new", "", "Start a new conversation"),
    ("sessions", "", "Resume an earlier conversation"),
    ("compact", "", "Summarise the conversation to free up context"),
    ("approval", "[ask|auto|readonly]", "Choose what may run without asking"),
    ("goto", "<address or name>", "Show a place in the inspector"),
    ("engines", "", "Show connected engines"),
    ("theme", "[name]", "Change colours"),
    ("export", "[path]", "Save the conversation and findings as Markdown"),
    ("panel", "", "Show or hide the inspector"),
    ("help", "", "Show keys and commands"),
    ("quit", "", "Leave Riven"),
];

const KEYS: &str = "\
**Message box**

| Key | Action |
|---|---|
| Enter | Send. While Riven is working, the message is delivered at the next step |
| Ctrl+J, Alt+Enter | New line |
| / | Commands |
| @ | Mention a function |
| Tab | Move to the inspector, or complete |
| Shift+Tab | Switch approval mode |
| Esc | Interrupt |
| Ctrl+P | Command palette |
| Ctrl+O | Expand or collapse tool output |
| Ctrl+T | Show or hide the inspector |
| PgUp, PgDn | Scroll |
| Ctrl+C twice | Quit |

**Inspector**

| Key | Action |
|---|---|
| 1 to 6, ←, → | Switch view |
| Enter | Follow the selected address |
| b | Go back |
| / | Filter functions or strings |
| x | References to the selection |
| n | Rename |
| a | Ask about the selection |
| d | Show as hex |
| y | Copy the address |
| f | Follow the agent on or off |

Click any address in the conversation to open it. Drag to select and copy.";

#[derive(Default)]
struct Areas {
    chat: Rect,
    side: Rect,
    input: Rect,
    popup: Rect,
}

struct Work {
    since: Instant,
    cancel: CancellationToken,
    what: String,
    /// Characters streamed in the current message, and when it began.
    streamed: usize,
    first: Option<Instant>,
}

pub struct App {
    pub cfg: Config,
    pub state: State,
    pub tools: Arc<Tools>,
    shared: Shared,
    cmd: UnboundedSender<Cmd>,
    pub tx: UnboundedSender<Ui>,
    pub theme: &'static Theme,
    pub talk: Transcript,
    pub input: Editor,
    pub insp: Inspector,
    pub panel: bool,
    pub side_focus: bool,
    picker: Option<Picker>,
    prompt: Option<Prompt>,
    approvals: std::collections::VecDeque<Approval>,
    strip: Option<Strip>,
    provider: Option<String>,
    client: Option<Arc<Client>>,
    window: usize,
    usage: Usage,
    context: usize,
    work: Option<Work>,
    opening: Option<PathBuf>,
    local: Vec<String>,
    born: Instant,
    pub motion: bool,
    toast: Option<(String, Instant)>,
    armed: Option<Instant>,
    /// Highlighted row in the completion popup.
    comp: usize,
    comp_off: bool,
    areas: Areas,
    drag: Option<(Position, Position, Rect)>,
    pub clipboard: Option<String>,
    /// Set when the terminal should ring, because the user is elsewhere.
    pub bell: bool,
    pub focused: bool,
    pub quit: bool,
    pub models: Vec<ModelInfo>,
    /// Conversation lines on screen, for finding what was clicked.
    shown: Vec<Line<'static>>,
    last_key: Instant,
}

impl App {
    pub fn new(
        cfg: Config,
        state: State,
        tools: Arc<Tools>,
        shared: Shared,
        cmd: UnboundedSender<Cmd>,
        tx: UnboundedSender<Ui>,
    ) -> App {
        let theme = state.theme.as_deref().or(cfg.theme.as_deref()).and_then(by_name).unwrap_or(&THEMES[0]);
        let mut input = Editor::default();
        input.history = state.history.clone();
        App {
            motion: cfg.motion,
            theme,
            input,
            cfg,
            state,
            tools,
            shared,
            cmd,
            tx,
            talk: Transcript::default(),
            insp: Inspector::default(),
            panel: true,
            side_focus: false,
            picker: None,
            prompt: None,
            approvals: Default::default(),
            strip: None,
            provider: None,
            client: None,
            window: crate::agent::DEFAULT_CONTEXT,
            usage: Usage::default(),
            context: 0,
            work: None,
            opening: None,
            local: vec![],
            born: Instant::now(),
            toast: None,
            armed: None,
            comp: 0,
            comp_off: false,
            areas: Areas::default(),
            drag: None,
            clipboard: None,
            bell: false,
            focused: true,
            quit: false,
            models: vec![],
            shown: vec![],
            last_key: Instant::now(),
        }
    }

    /// Whether typed characters are text right now, rather than shortcuts.
    pub fn takes_text(&self) -> bool {
        self.prompt.is_some() || self.picker.is_some() || (self.approvals.is_empty() && (!self.side_focus || self.insp.filtering))
    }

    fn secs(&self) -> f32 {
        if self.motion { self.born.elapsed().as_secs_f32() } else { 0.0 }
    }

    /// Whether the screen changes on its own right now.
    pub fn animating(&self) -> bool {
        let busy = self.work.is_some() || self.opening.is_some();
        let art = self.motion
            && (self.talk.items.is_empty() || self.strip.as_ref().is_some_and(Strip::glowing) || !self.approvals.is_empty());
        busy || art || self.toast.is_some()
    }

    pub fn toast(&mut self, s: impl Into<String>) {
        self.toast = Some((s.into(), Instant::now()));
    }

    fn say(&mut self, s: impl Into<String>) {
        self.talk.push(Block::Notice(s.into()));
    }

    fn fail(&mut self, s: impl Into<String>) {
        self.talk.push(Block::Error(s.into()));
    }

    pub fn session_id(&self) -> Option<String> {
        Some(self.shared.session.lock().unwrap().clone()).filter(|s| !s.is_empty())
    }

    // ---- target ------------------------------------------------------------

    pub fn open(&mut self, path: &str) {
        let p = self.tools.cwd.join(path.trim().trim_matches(['"', '\'']));
        self.opening = Some(p.clone());
        let (ws, tx) = (self.tools.ws.clone(), self.tx.clone());
        tokio::task::spawn_blocking(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ws.open(&p)));
            let r = r.unwrap_or_else(|_| Err(anyhow::anyhow!("the analysis crashed on this file")));
            let _ = tx.send(Ui::Opened(p, r.map_err(|e| format!("{e:#}"))));
        });
    }

    fn adopt(&mut self, b: &Arc<Binary>) {
        self.strip = Some(Strip::new(b));
        let follow = self.insp.follow;
        self.insp = Inspector::default();
        self.insp.follow = follow;
    }

    // ---- provider and model ------------------------------------------------

    /// Connect with what the command line, state and configuration say.
    pub fn connect(&mut self, provider: Option<&str>, model: Option<&str>) {
        let Some(id) = self.cfg.pick_provider(provider, &self.state) else {
            self.probe();
            return;
        };
        self.use_provider(&id, model, false);
    }

    fn probe(&self) {
        let (cfg, tx) = (self.cfg.clone(), self.tx.clone());
        tokio::spawn(async move {
            let jobs = PRESETS.iter().filter(|p| p.env.is_empty()).map(|p| {
                let c = cfg.provider(p.id).ok().and_then(|x| Client::new(p.id, x, String::new()).ok());
                async move {
                    let r = tokio::time::timeout(Duration::from_secs(3), c?.models()).await;
                    r.is_ok_and(|r| r.is_ok_and(|m| !m.is_empty())).then(|| p.id.to_string())
                }
            });
            let found = futures_util::future::join_all(jobs).await.into_iter().flatten().collect();
            let _ = tx.send(Ui::Local(found));
        });
    }

    fn use_provider(&mut self, id: &str, model: Option<&str>, choose: bool) {
        let p = match self.cfg.provider(id) {
            Ok(p) => p,
            Err(e) => return self.fail(e.to_string()),
        };
        self.provider = Some(id.into());
        self.models.clear();
        if p.api_key.is_none() && !config::is_local(&p.base_url) && !self.cfg.providers.contains_key(id) {
            return self.ask_key(id);
        }
        let model = crate::pick_model(&self.cfg, &self.state, id, &p, model);
        let probe = Client::new(id, p.clone(), String::new());
        match model {
            Some(m) if !choose => self.use_model(&m),
            _ => {
                self.client = None;
                self.pick_model();
            }
        }
        let (tx, id) = (self.tx.clone(), id.to_string());
        tokio::spawn(async move {
            let r = match probe {
                Ok(c) => c.models().await.map_err(|e| format!("{e:#}")),
                Err(e) => Err(e.to_string()),
            };
            let _ = tx.send(Ui::Models(id, r));
        });
    }

    fn use_model(&mut self, model: &str) {
        let Some(id) = self.provider.clone() else { return self.pick_provider() };
        let made = self.cfg.provider(&id).and_then(|p| Client::new(&id, p, model.into()));
        let cl = match made {
            Ok(c) => Arc::new(c),
            Err(e) => return self.fail(e.to_string()),
        };
        let known = cl.provider.context.or_else(|| self.models.iter().find(|m| m.id == model).and_then(|m| m.context));
        self.window = known.unwrap_or(crate::agent::DEFAULT_CONTEXT);
        let _ = self.cmd.send(Cmd::Client(cl.clone(), self.window));
        self.client = Some(cl.clone());
        self.state.provider = Some(id);
        self.state.model = Some(model.into());
        self.remember();
        if known.is_none() {
            let tx = self.tx.clone();
            tokio::spawn(async move {
                let n = crate::window(&cl).await;
                let _ = tx.send(Ui::Window(cl, n));
            });
        }
    }

    pub fn remember(&mut self) {
        self.state.history = self.input.history.iter().rev().take(100).rev().cloned().collect();
        if let Err(e) = self.state.save() {
            self.toast(format!("settings not saved: {e:#}"));
        }
    }

    fn ask_key(&mut self, id: &str) {
        let env = PRESETS.iter().find(|p| p.id == id).and_then(|p| p.env.first()).copied();
        let hint = env.map(|e| format!(" Setting {e} in your environment also works.")).unwrap_or_default();
        self.prompt = Some(Prompt {
            title: format!("API key for {id}"),
            note: format!("Stored as plain text in {}.{hint}", config::config_dir().join("credentials.json").display()),
            ask: Ask::Key(id.into()),
            input: Editor::default(),
        });
    }

    fn pick_provider(&mut self) {
        let mut items: Vec<Item> = self
            .cfg
            .provider_ids()
            .into_iter()
            .map(|id| {
                let p = PRESETS.iter().find(|p| p.id == id);
                let ready = if self.local.contains(&id) {
                    "running"
                } else if self.cfg.provider(&id).is_ok_and(|p| p.api_key.is_some()) {
                    "key set"
                } else if p.is_some_and(|p| p.env.is_empty()) {
                    "local"
                } else {
                    ""
                };
                let url = self.cfg.provider(&id).map(|p| p.base_url).unwrap_or_default();
                Item {
                    label: p.map_or(id.clone(), |p| p.label.into()),
                    detail: format!("{ready:<9} {url}"),
                    act: Act::Provider(id),
                }
            })
            .collect();
        items.sort_by_key(|i| match i.detail.split(' ').next() {
            Some("running" | "key") => 0,
            _ => 1,
        });
        self.picker = Some(Picker::new("Provider", items));
    }

    fn pick_model(&mut self) {
        let items = self.model_items();
        let mut p = Picker::new(format!("Model · {}", self.provider.as_deref().unwrap_or("no provider")), items);
        p.free = Some(Act::Model);
        p.note = if self.models.is_empty() { "loading models… or type a model id".into() } else { String::new() };
        self.picker = Some(p);
    }

    fn model_items(&self) -> Vec<Item> {
        self.models
            .iter()
            .map(|m| Item {
                label: m.id.clone(),
                detail: m.context.map(|n| format!("{} context", count(n as u64))).unwrap_or_default(),
                act: Act::Model(m.id.clone()),
            })
            .collect()
    }

    // ---- conversation ------------------------------------------------------

    pub fn resume(&mut self, meta: session::Meta, msgs: Vec<Msg>) {
        self.talk.clear();
        for m in &msgs {
            match m {
                Msg::User { text } => {
                    let v = visible(text);
                    if v.is_empty() {
                        self.say("earlier messages were summarised");
                    } else {
                        self.talk.push(Block::User(v.into()));
                    }
                }
                Msg::Assistant(a) => {
                    if !a.reasoning.trim().is_empty() {
                        self.talk.push(Block::Thought {
                            text: a.reasoning.clone(),
                            live: false,
                            started: Instant::now(),
                            took: Duration::ZERO,
                        });
                    }
                    if !a.text.trim().is_empty() {
                        self.talk.push(Block::Text { text: a.text.clone(), live: false });
                    }
                    for x in &a.calls {
                        self.talk.push(Block::Tool(Tool {
                            id: x.id.clone(),
                            name: x.name.clone(),
                            args: crate::tools::parse_args(&x.args).unwrap_or_default(),
                            out: None,
                            took: Duration::ZERO,
                            started: Instant::now(),
                        }));
                    }
                }
                Msg::Tool { id, content, ok, .. } => self.talk.finish_tool(id, content.clone(), *ok, Duration::ZERO),
            }
        }
        // A crash can leave calls without results.
        for i in &mut self.talk.items {
            if let Block::Tool(t) = &mut i.block
                && t.out.is_none()
            {
                t.out = Some(("interrupted".into(), false));
            }
        }
        if let Some(t) = &meta.target
            && self.tools.ws.current().is_none_or(|b| b.img.path != *t)
        {
            if t.exists() {
                self.open(&t.to_string_lossy());
            } else {
                self.say(format!("the target {} is no longer there", t.display()));
            }
        }
        self.toast(format!("resumed: {}", fit(&meta.title, 50)));
        let _ = self.cmd.send(Cmd::Load(Box::new(meta), msgs));
    }

    fn start(&mut self, make: impl FnOnce(CancellationToken) -> Cmd) {
        let cancel = CancellationToken::new();
        self.work =
            Some(Work { since: Instant::now(), cancel: cancel.clone(), what: "starting".into(), streamed: 0, first: None });
        let _ = self.cmd.send(make(cancel));
    }

    pub fn submit(&mut self) {
        let raw = self.input.text.trim().to_string();
        if raw.is_empty() {
            return;
        }
        if let Some(rest) = raw.strip_prefix('/')
            && let Some(name) = rest.split_whitespace().next()
            && COMMANDS.iter().any(|x| x.0 == name)
        {
            self.input.take();
            let args = rest[name.len()..].trim().to_string();
            return self.command(name, &args);
        }
        // Dropping a file on a terminal types its path.
        let path = raw.trim_matches(['"', '\'']);
        if !raw.contains('\n')
            && path.len() > 2
            && std::path::Path::new(path).is_absolute()
            && std::path::Path::new(path).is_file()
        {
            self.input.take();
            return self.open(path);
        }
        if self.client.is_none() {
            // Keep the text so nothing typed is lost.
            self.toast("choose a model first");
            return if self.provider.is_some() { self.pick_model() } else { self.pick_provider() };
        }
        self.input.take();
        self.talk.up = 0;
        if self.work.is_some() {
            self.shared.inbox.lock().unwrap().push(raw);
            return;
        }
        self.talk.push(Block::User(raw.clone()));
        self.start(|t| Cmd::Submit(raw, t));
        self.remember();
    }

    pub fn command(&mut self, name: &str, args: &str) {
        match name {
            "open" if args.is_empty() => self.input.set("/open "),
            "open" => self.open(args),
            "model" if self.provider.is_none() => self.pick_provider(),
            "model" if args.is_empty() => self.pick_model(),
            "model" => self.use_model(args),
            "provider" if args.is_empty() => {
                self.probe();
                self.pick_provider()
            }
            "provider" => self.use_provider(args, None, true),
            "key" => match self.provider.clone() {
                Some(p) => self.ask_key(&p),
                None => self.pick_provider(),
            },
            "new" | "sessions" | "compact" if self.work.is_some() => {
                self.toast("wait for the current turn, or press Esc to stop it")
            }
            "new" => {
                self.talk.clear();
                let _ = self.cmd.send(Cmd::Clear);
            }
            "sessions" => {
                let items: Vec<Item> = session::list()
                    .into_iter()
                    .map(|m| {
                        let target = m.target.as_ref().and_then(|t| t.file_name()).map(|t| t.to_string_lossy().into_owned());
                        Item {
                            detail: format!(
                                "{} · {}",
                                ago(session::now() - m.updated),
                                target.unwrap_or_else(|| "no target".into())
                            ),
                            label: if m.title.is_empty() { m.id.clone() } else { m.title.clone() },
                            act: Act::Session(m.id),
                        }
                    })
                    .collect();
                let mut p = Picker::new("Sessions", items);
                p.note = "no saved sessions yet".into();
                self.picker = Some(p);
            }
            "compact" => self.start(Cmd::Compact),
            "approval" => {
                use config::Approval as A;
                let to = match args {
                    "ask" => A::Ask,
                    "auto" => A::Auto,
                    "readonly" | "read-only" => A::Readonly,
                    _ => return self.cycle_approval(),
                };
                self.set_approval(to);
            }
            "goto" => match self.tools.ws.current() {
                Some(b) => match b.resolve(args) {
                    Ok(a) => self.goto(a),
                    Err(e) => self.toast(e.to_string()),
                },
                None => self.toast("no target is open"),
            },
            "engines" => {
                let mut s = String::from("built-in: PE, ELF and Mach-O on x86, x64 and arm64");
                for (n, st) in self.tools.mcp.status() {
                    s.push_str(&match st {
                        Status::Ready { tools, searched } => {
                            format!("\n{n}: {tools} tools{}", if searched { ", found by search" } else { "" })
                        }
                        Status::Starting => format!("\n{n}: starting"),
                        Status::Disabled => format!("\n{n}: disabled"),
                        Status::Failed(e) => format!("\n{n}: failed: {e}"),
                    });
                }
                if self.tools.mcp.status().is_empty() {
                    s.push_str("\nno MCP engines; add zword or REA with `riven mcp`");
                }
                self.say(s);
            }
            "theme" => match by_name(args) {
                Some(t) => self.set_theme(t.name),
                None => {
                    let items =
                        THEMES.iter().map(|t| Item { label: t.name.into(), detail: t.about.into(), act: Act::Theme(t.name) });
                    self.picker = Some(Picker::new("Theme", items.collect()));
                }
            },
            "export" => self.export(args),
            "panel" => self.panel = !self.panel,
            "help" => {
                let mut s = String::from(KEYS);
                s.push_str("\n\n**Commands**\n\n| Command | Action |\n|---|---|\n");
                for (n, a, d) in COMMANDS {
                    s.push_str(&format!("| /{n} {} | {d} |\n", a.replace('|', "\\|")));
                }
                self.talk.push(Block::Text { text: s, live: false });
            }
            "quit" => self.quit = true,
            _ => {}
        }
    }

    fn set_theme(&mut self, n: &'static str) {
        self.theme = by_name(n).unwrap_or(&THEMES[0]);
        self.state.theme = Some(n.into());
        self.remember();
    }

    pub fn set_approval(&mut self, a: config::Approval) {
        *self.shared.approval.write().unwrap() = a;
        self.toast(match a {
            config::Approval::Ask => "asks before running commands or changing files",
            config::Approval::Readonly => "read-only: commands and file changes are refused",
            config::Approval::Auto => "auto: commands and file changes run WITHOUT asking",
        });
    }

    fn cycle_approval(&mut self) {
        use config::Approval as A;
        let next = match *self.shared.approval.read().unwrap() {
            A::Ask => A::Auto,
            A::Auto => A::Readonly,
            A::Readonly => A::Ask,
        };
        self.set_approval(next);
    }

    fn export(&mut self, args: &str) {
        let b = self.tools.ws.current();
        let name = b.as_ref().map_or("session".into(), |b| b.img.file_name().replace(['.', ' '], "-"));
        let path = self.tools.cwd.join(if args.is_empty() { format!("riven-{name}-{}.md", session::now()) } else { args.into() });
        let mut s = format!("# Riven: {name}\n\n");
        if let Some(b) = &b {
            s.push_str(&format!("- file: `{}`\n- kind: {}\n- sha256: `{}`\n\n", b.img.path.display(), b.img.kind, b.img.sha256));
            let n = b.notes.read().unwrap();
            if !n.findings.is_empty() {
                s.push_str("## Findings\n\n");
                for f in &n.findings {
                    let at = f.addr.map(|a| format!(" at `{a:#x}`")).unwrap_or_default();
                    s.push_str(&format!("### {}\n\n{} · {}{at}\n\n{}\n\n", f.title, f.severity, f.confidence, f.detail));
                }
            }
            if !n.names.is_empty() {
                s.push_str("## Names\n\n| Address | Name |\n|---|---|\n");
                n.names.iter().for_each(|(a, n)| s.push_str(&format!("| `{a:#x}` | `{n}` |\n")));
                s.push('\n');
            }
        }
        s.push_str("## Conversation\n\n");
        for i in &self.talk.items {
            match &i.block {
                Block::User(t) => s.push_str(&format!("**You:** {t}\n\n")),
                Block::Text { text, .. } => s.push_str(&format!("{text}\n\n")),
                Block::Tool(t) => {
                    let (e, n) = title(&t.name, &t.args);
                    s.push_str(&format!(
                        "- `{}{n}` {}\n\n",
                        e.map(|e| e + " ").unwrap_or_default(),
                        super::transcript::gist(&t.name, &t.args)
                    ));
                }
                _ => {}
            }
        }
        let made = std::fs::OpenOptions::new().write(true).create_new(true).open(&path);
        match made.and_then(|mut f| std::io::Write::write_all(&mut f, s.as_bytes())) {
            Ok(()) => self.say(format!("saved {}", path.display())),
            Err(e) => self.fail(format!("cannot write {}: {e}", path.display())),
        }
    }

    fn goto(&mut self, va: u64) {
        if let Some(b) = self.tools.ws.current() {
            if self.insp.goto(&b, va) {
                self.panel = true;
            } else {
                self.toast(format!("{va:#x} is not mapped"));
            }
        }
    }

    fn act(&mut self, a: Act) {
        match a {
            Act::Command(s) => {
                let (n, a) = s.split_once(' ').unwrap_or((&s, ""));
                self.command(n, a)
            }
            Act::Fill(s) => self.input.set(s),
            Act::Provider(p) => self.use_provider(&p, None, true),
            Act::Model(m) => self.use_model(&m),
            Act::Theme(t) => self.set_theme(t),
            Act::Goto(a) => self.goto(a),
            Act::Session(id) => match session::load(&id) {
                Ok((m, v)) => self.resume(m, v),
                Err(e) => self.fail(format!("{e:#}")),
            },
        }
    }

    fn palette(&mut self) {
        let mut v: Vec<Item> = COMMANDS
            .iter()
            .map(|(n, a, d)| Item {
                label: format!("/{n}"),
                detail: d.to_string(),
                act: if a.starts_with('<') { Act::Fill(format!("/{n} ")) } else { Act::Command(n.to_string()) },
            })
            .collect();
        if let Some(b) = self.tools.ws.current() {
            let ask = |l: &str, q: &str| Item { label: l.into(), detail: "ask Riven".into(), act: Act::Fill(q.into()) };
            v.push(ask(
                "Explain what this binary does",
                "What does this binary do? Cover its purpose, main components and anything unusual.",
            ));
            v.push(ask(
                "Find the interesting functions",
                "Which functions matter most here, and why? Rename the ones you understand.",
            ));
            v.push(ask(
                "Look for vulnerabilities",
                "Audit this binary for memory-safety and logic bugs. Separate confirmed issues from suspicions.",
            ));
            v.push(ask(
                "Find crypto and keys",
                "Find the cryptography in this binary: algorithms, where keys come from, and any hardcoded secrets.",
            ));
            // Named functions are worth finding from here too.
            v.extend(
                b.an.functions.iter().filter(|f| b.is_named(f.addr)).take(5000).filter_map(|f| {
                    Some(Item { label: b.name(f.addr)?, detail: format!("{:#x}", f.addr), act: Act::Goto(f.addr) })
                }),
            );
        }
        self.picker = Some(Picker::new("Commands", v));
    }

    // ---- events from other tasks -------------------------------------------

    pub fn on(&mut self, m: Ui) {
        match m {
            Ui::Agent(e) => self.agent(e),
            Ui::Opened(p, r) => {
                if self.opening.as_ref() == Some(&p) {
                    self.opening = None;
                }
                match r {
                    Ok(b) => {
                        self.adopt(&b);
                        self.toast(format!("{} functions in {}", b.an.functions.len(), duration(b.took)));
                    }
                    Err(e) => self.fail(e),
                }
            }
            Ui::Models(id, r) if self.provider.as_deref() == Some(&id) => {
                let picking = self.picker.as_ref().is_some_and(|p| p.title.starts_with("Model"));
                match r {
                    Ok(m) => {
                        self.models = m;
                        let items = self.model_items();
                        if let Some(p) = self.picker.as_mut().filter(|_| picking) {
                            p.items = items;
                            p.note = "this provider lists no models; type a model id".into();
                            p.search();
                        }
                    }
                    Err(e) if picking => {
                        if let Some(p) = &mut self.picker {
                            p.note = format!("{e}\n\nYou can still type a model id.");
                        }
                    }
                    Err(e) => self.toast(e),
                }
            }
            Ui::Models(..) => {}
            Ui::Window(cl, n) => {
                if self.client.as_ref().is_some_and(|x| Arc::ptr_eq(x, &cl)) && n != self.window {
                    self.window = n;
                    let _ = self.cmd.send(Cmd::Client(cl, n));
                }
            }
            Ui::Local(v) => {
                self.local = v;
                if self.picker.as_ref().is_some_and(|p| p.title == "Provider" && p.query.is_empty()) {
                    self.pick_provider();
                }
            }
            Ui::Engines => {
                let failed: Vec<String> = self
                    .tools
                    .mcp
                    .status()
                    .into_iter()
                    .filter_map(|(n, s)| if let Status::Failed(_) = s { Some(n) } else { None })
                    .collect();
                if !failed.is_empty() {
                    self.toast(format!("{} did not start; see /engines", failed.join(", ")));
                }
            }
        }
    }

    fn doing(&mut self, s: impl Into<String>) {
        if let Some(w) = &mut self.work {
            w.what = s.into();
        }
    }

    fn agent(&mut self, e: Event) {
        match e {
            Event::TurnStart => self.doing("waiting for the model"),
            Event::Steered(s) => self.talk.push(Block::User(s)),
            Event::Text(s) => {
                if let Some(w) = &mut self.work {
                    w.first.get_or_insert_with(Instant::now);
                    w.streamed += s.len();
                }
                self.doing("answering");
                self.talk.text(&s);
            }
            Event::Reasoning(s) => {
                if let Some(w) = &mut self.work {
                    w.first.get_or_insert_with(Instant::now);
                    w.streamed += s.len();
                }
                self.doing("thinking");
                self.talk.thought(&s);
            }
            Event::CallProgress { name, bytes } => {
                self.talk.settle();
                self.doing(if bytes > 400 {
                    format!("writing {name} ({})", super::text::bytes(bytes as u64))
                } else {
                    format!("calling {name}")
                });
            }
            Event::MessageEnd => {
                self.talk.settle();
                if let Some(w) = &mut self.work {
                    (w.streamed, w.first) = (0, None);
                }
            }
            Event::ToolStart { id, name, args } => {
                let (_, n) = title(&name, &args);
                self.doing(format!("running {n}"));
                self.talk.push(Block::Tool(Tool { id, name, args, out: None, took: Duration::ZERO, started: Instant::now() }));
            }
            Event::ToolEnd { id, out, took } => {
                self.doing("waiting for the model");
                if let Some(b) = self.tools.ws.current() {
                    if out.opened {
                        self.adopt(&b);
                    }
                    if let Some(s) = &mut self.strip {
                        s.touch(&b, &out.touched);
                    }
                    let renamed = self
                        .talk
                        .items
                        .iter()
                        .rev()
                        .any(|i| matches!(&i.block, Block::Tool(t) if t.id == id && t.out.is_none() && t.name == "annotate"));
                    if renamed {
                        self.insp.refresh(&b);
                    }
                    if let Some(a) = out.focus.filter(|_| self.insp.follow && !self.side_focus) {
                        self.insp.goto(&b, a);
                    }
                }
                self.talk.finish_tool(&id, out.text, out.ok, took);
            }
            Event::Approve { name, what, scope, reply } => {
                self.approvals.push_back(Approval::new(name, what, scope, reply));
                self.bell |= !self.focused;
            }
            Event::Usage { total, context } => (self.usage, self.context) = (total, context),
            Event::Notice(s) => {
                self.talk.settle();
                self.say(s);
            }
            Event::TurnEnd { error, cancelled } => {
                self.talk.settle();
                self.approvals.clear();
                let long = self.work.take().is_some_and(|w| w.since.elapsed().as_secs() > 5);
                self.bell |= long && !self.focused;
                if let Some(e) = error {
                    self.fail(e);
                }
                if cancelled {
                    self.say("interrupted");
                }
                // Messages that arrived too late for that turn.
                let left = std::mem::take(&mut *self.shared.inbox.lock().unwrap()).join("\n\n");
                if !left.is_empty() {
                    if cancelled {
                        let typed = std::mem::take(&mut self.input.text);
                        self.input.set(if typed.is_empty() { left } else { format!("{left}\n\n{typed}") });
                    } else {
                        self.talk.push(Block::User(left.clone()));
                        self.start(|t| Cmd::Submit(left, t));
                    }
                }
            }
        }
    }

    // ---- input -------------------------------------------------------------

    pub fn paste(&mut self, s: &str) {
        let s = s.replace("\r\n", "\n").replace('\r', "\n");
        if let Some(p) = &mut self.prompt {
            p.input.insert(s.trim());
        } else if let Some(p) = &mut self.picker {
            p.paste(&s);
        } else if self.approvals.is_empty() {
            self.side_focus = false;
            self.input.insert(&s);
        }
    }

    /// Fast keystrokes that are probably a paste. A single-line field ignores
    /// the line breaks.
    pub fn paste_raw(&mut self, s: &str) {
        self.last_key = Instant::now();
        if self.insp.filtering && self.side_focus {
            if let Some(b) = self.tools.ws.current() {
                for ch in s.chars().filter(|c| *c != '\n') {
                    self.insp.key(&b, KeyEvent::from(KeyCode::Char(ch)));
                }
            }
        } else if self.prompt.is_some() || self.picker.is_some() {
            self.paste(&s.replace('\n', ""));
        } else {
            self.input.insert(s);
        }
    }

    /// Completions for the word being typed: (text to insert, detail).
    fn completions(&self) -> Vec<(String, String)> {
        let head = &self.input.text[..self.input.at];
        if self.comp_off || self.side_focus {
            return vec![];
        }
        if let Some(q) = head.strip_prefix('/')
            && !q.contains(char::is_whitespace)
        {
            let mut v: Vec<(i32, (String, String))> = COMMANDS
                .iter()
                .filter_map(|(n, a, d)| {
                    let s = if q.is_empty() {
                        0
                    } else if n.starts_with(q) {
                        1000
                    } else {
                        super::text::fuzzy(q, n)?
                    };
                    Some((s, (format!("/{n}{}", if a.is_empty() { "" } else { " " }), d.to_string())))
                })
                .collect();
            v.sort_by_key(|x| std::cmp::Reverse(x.0));
            return v.into_iter().map(|x| x.1).collect();
        }
        if let Some(p) = head.strip_prefix("/open ") {
            let p = p.trim_start_matches('"');
            let cut = p.rfind(['/', '\\']).map_or(0, |i| i + 1);
            let (dir, part) = (&p[..cut], p[cut..].to_lowercase());
            let mut v: Vec<(String, String)> = std::fs::read_dir(self.tools.cwd.join(dir))
                .into_iter()
                .flatten()
                .flatten()
                .take(5000)
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    let hidden = n.starts_with('.') && !part.starts_with('.');
                    if hidden || !n.to_lowercase().starts_with(&part) {
                        return None;
                    }
                    let m = e.metadata().ok()?;
                    let (tail, d) = if m.is_dir() { ("/", String::new()) } else { ("", super::text::bytes(m.len())) };
                    Some((format!("/open {dir}{n}{tail}"), d))
                })
                .collect();
            v.sort();
            v.truncate(200);
            return v;
        }
        let start = head.rfind(char::is_whitespace).map_or(0, |i| i + head[i..].chars().next().unwrap().len_utf8());
        if let Some(q) = head[start..].strip_prefix('@')
            && let Some(b) = self.tools.ws.current()
        {
            let mut v: Vec<(i32, (String, String))> =
                b.an.functions
                    .iter()
                    .filter_map(|f| {
                        let n = b.label(f.addr)?;
                        // Unnamed functions only once something is typed.
                        let s = if q.is_empty() { b.is_named(f.addr).then_some(0)? } else { super::text::fuzzy(q, &n)? };
                        Some((s, (format!("{}{n} ", &head[..start]), format!("{:#x}", f.addr))))
                    })
                    .collect();
            v.sort_by_key(|x| std::cmp::Reverse(x.0));
            v.truncate(50);
            return v.into_iter().map(|x| x.1).collect();
        }
        vec![]
    }

    fn complete(&mut self, s: &str) {
        let rest = self.input.text.split_off(self.input.at);
        self.input.set(s);
        self.input.text.push_str(&rest);
        self.comp = 0;
    }

    fn interrupt(&mut self) -> bool {
        match &self.work {
            Some(w) => {
                w.cancel.cancel();
                true
            }
            None => false,
        }
    }

    pub fn key(&mut self, k: KeyEvent) {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL) && !k.modifiers.contains(KeyModifiers::ALT);
        self.drag = None;
        // Someone typing a sentence when an approval appears must not answer it.
        let deliberate = self.last_key.elapsed() > Duration::from_millis(600);
        self.last_key = Instant::now();
        if let Some(p) = &mut self.prompt {
            match k.code {
                KeyCode::Esc => self.prompt = None,
                KeyCode::Char('c') if ctrl => self.prompt = None,
                KeyCode::Enter => {
                    let p = self.prompt.take().unwrap();
                    self.answer(p);
                }
                _ => drop(p.input.key(k, 60)),
            }
            return;
        }
        if let Some(p) = &mut self.picker {
            if let Some(done) = p.key(k) {
                self.picker = None;
                if let Some(a) = done {
                    self.act(a);
                }
            }
            return;
        }
        // Global keys come before the approval card, so Ctrl+C always works.
        if ctrl {
            match k.code {
                KeyCode::Char('c') => {
                    if self.armed.is_some_and(|t| t.elapsed().as_secs_f32() < 1.5) {
                        self.quit = true;
                    } else if self.interrupt() {
                    } else if !self.input.text.is_empty() {
                        self.input.take();
                    } else {
                        self.toast("press Ctrl+C again to quit");
                    }
                    self.armed = Some(Instant::now());
                    return;
                }
                KeyCode::Char('d') if self.input.text.is_empty() => return self.quit = true,
                KeyCode::Char('p') => return self.palette(),
                KeyCode::Char('o') => return self.talk.toggle_all(),
                KeyCode::Char('t') => {
                    self.panel = !self.panel;
                    self.side_focus &= self.panel;
                    return;
                }
                KeyCode::Char('l') => return self.talk.up = 0,
                _ => {}
            }
        }
        self.armed = None;
        if let Some(a) = self.approvals.front_mut() {
            if let Some(d) = a.key(k) {
                if !deliberate && k.code != KeyCode::Esc {
                    return self.toast("pause for a moment, then press the key again");
                }
                let _ = a.reply.take().unwrap().send(d);
                self.approvals.pop_front();
            }
            return;
        }
        match k.code {
            KeyCode::F(1) => return self.command("help", ""),
            KeyCode::BackTab => return self.cycle_approval(),
            KeyCode::PageUp if !self.side_focus => return self.talk.scroll(self.talk.height as isize - 2),
            KeyCode::PageDown if !self.side_focus => return self.talk.scroll(2 - self.talk.height as isize),
            KeyCode::Up if k.modifiers.contains(KeyModifiers::SHIFT) => return self.talk.scroll(1),
            KeyCode::Down if k.modifiers.contains(KeyModifiers::SHIFT) => return self.talk.scroll(-1),
            _ => {}
        }
        if self.side_focus {
            return self.side_key(k);
        }
        let comps = self.completions();
        if !comps.is_empty() {
            let at = self.comp.min(comps.len() - 1);
            match k.code {
                KeyCode::Up => return self.comp = if at == 0 { comps.len() - 1 } else { at - 1 },
                KeyCode::Down => return self.comp = (at + 1) % comps.len(),
                KeyCode::Tab => return self.complete(&comps[at].0),
                KeyCode::Esc => return self.comp_off = true,
                KeyCode::Enter if k.modifiers.is_empty() => {
                    let s = comps[at].0.clone();
                    // Enter on a finished command runs it; otherwise it completes.
                    let done = self.input.text.trim_end() == s.trim_end();
                    if !done {
                        self.complete(&s);
                    }
                    let runs = s.starts_with('/') && !s.ends_with([' ', '/']);
                    if done || runs {
                        self.submit();
                    }
                    return;
                }
                _ => {}
            }
        }
        match k.code {
            KeyCode::Enter if !k.modifiers.intersects(KeyModifiers::ALT | KeyModifiers::SHIFT | KeyModifiers::CONTROL) => {
                self.submit()
            }
            KeyCode::Esc => {
                if !self.interrupt() {
                    self.talk.up = 0;
                }
            }
            KeyCode::Tab => {
                if self.panel && self.areas.side.width > 0 {
                    self.side_focus = true;
                } else {
                    self.toast("the inspector is hidden: Ctrl+T, or widen the window");
                }
            }
            _ => {
                let w = self.areas.input.width.saturating_sub(4) as usize;
                if self.input.key(k, w) {
                    self.comp = 0;
                    self.comp_off = false;
                }
            }
        }
    }

    fn side_key(&mut self, k: KeyEvent) {
        if k.code == KeyCode::Tab && !self.insp.filtering {
            self.side_focus = false;
            return;
        }
        let Some(b) = self.tools.ws.current() else {
            self.side_focus = false;
            return;
        };
        match self.insp.key(&b, k) {
            inspector::Ask::Nothing => {}
            inspector::Ask::Leave => self.side_focus = false,
            inspector::Ask::Copy(s) => {
                self.toast(format!("copied {s}"));
                self.clipboard = Some(s);
            }
            inspector::Ask::Mention(a) => {
                self.side_focus = false;
                self.input.insert(&format!("{} ", if b.function(a).is_some() { b.place(a) } else { format!("{a:#x}") }));
            }
            inspector::Ask::Rename(a) => {
                let mut input = Editor::default();
                input.insert(&b.name(a).unwrap_or_default());
                self.prompt = Some(Prompt {
                    title: format!("Name for {a:#x}"),
                    note: "Used in every disassembly of this file from now on.".into(),
                    ask: Ask::Rename(a),
                    input,
                });
            }
            inspector::Ask::Xrefs(a) => {
                let items: Vec<Item> = b
                    .refs(a)
                    .iter()
                    .map(|x| {
                        let text = if b.img.is_exec(x.from) { b.disasm(x.from, 16, 1).pop().map(|i| i.text) } else { None };
                        Item {
                            label: b.place(x.from),
                            detail: format!("{:<5} {:#x}  {}", x.kind.name(), x.from, text.unwrap_or_default()),
                            act: Act::Goto(x.from),
                        }
                    })
                    .collect();
                let mut p = Picker::new(format!("References to {}", b.place(a)), items);
                p.note = "no references found".into();
                self.picker = Some(p);
            }
        }
    }

    fn answer(&mut self, p: Prompt) {
        let s = p.input.text.trim().to_string();
        if s.is_empty() {
            return;
        }
        match p.ask {
            Ask::Key(id) => match config::save_key(&id, &s) {
                Ok(_) => self.use_provider(&id, None, true),
                Err(e) => self.fail(format!("{e:#}")),
            },
            Ask::Rename(a) => {
                let args = serde_json::json!({"target": format!("{a:#x}"), "name": s});
                match native::run(&self.tools.ws, &self.tools.cwd, "annotate", &args) {
                    Ok(_) => {
                        if let Some(b) = self.tools.ws.current() {
                            self.insp.refresh(&b);
                        }
                    }
                    Err(e) => self.toast(e.to_string()),
                }
            }
        }
    }

    pub fn mouse(&mut self, m: MouseEvent) {
        let at = Position::new(m.column, m.row);
        let wheel = match m.kind {
            MouseEventKind::ScrollUp => 3,
            MouseEventKind::ScrollDown => -3,
            _ => 0,
        };
        if let Some(p) = &mut self.picker {
            if wheel != 0 {
                p.wheel(-wheel / 3);
            } else if m.kind == MouseEventKind::Down(MouseButton::Left)
                && let Some(done) = p.click(m.column, m.row)
            {
                self.picker = None;
                if let Some(a) = done {
                    self.act(a);
                }
            }
            return;
        }
        if self.prompt.is_some() {
            return;
        }
        let side = self.areas.side.contains(at);
        if wheel != 0 {
            self.drag = None;
            match self.tools.ws.current() {
                Some(b) if side => self.insp.move_by(&b, -wheel),
                _ => self.talk.scroll(wheel),
            }
            return;
        }
        match m.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                let pane = if side {
                    self.areas.side
                } else if self.areas.chat.contains(at) {
                    self.areas.chat
                } else {
                    self.areas.input
                };
                self.drag = Some((at, at, pane));
            }
            MouseEventKind::Drag(MouseButton::Left) => {
                if let Some(d) = &mut self.drag {
                    let r = d.2;
                    d.1 = Position::new(
                        m.column.clamp(r.x, r.right().saturating_sub(1)),
                        m.row.clamp(r.y, r.bottom().saturating_sub(1)),
                    );
                }
            }
            MouseEventKind::Up(MouseButton::Left) => match self.drag {
                Some((a, b, _)) if a == b => {
                    self.drag = None;
                    self.click(at);
                }
                // The text is read off the screen when the next frame is drawn.
                Some(_) => self.clipboard = Some(String::new()),
                None => {}
            },
            _ => {}
        }
    }

    fn click(&mut self, at: Position) {
        if self.areas.popup.contains(at) {
            let i = (at.y - self.areas.popup.y) as usize;
            let v = self.completions();
            let top = self.comp_top(v.len());
            if let Some(x) = v.get(top + i) {
                let s = x.0.clone();
                self.complete(&s);
            }
        } else if self.areas.side.contains(at) {
            self.side_focus = true;
            if let Some(b) = self.tools.ws.current() {
                self.insp.click(&b, at.x, at.y);
            }
        } else if self.areas.chat.contains(at) {
            self.side_focus = false;
            let row = (at.y - self.areas.chat.y) as usize;
            let Some((item, line)) = self.talk.rows.get(row).copied().flatten() else { return };
            if let Some(b) = self.tools.ws.current()
                && let Some(w) = self.shown.get(row).and_then(|l| word_at(l, (at.x - self.areas.chat.x) as usize))
                && (w.starts_with("0x") || w.starts_with("sub_") || b.has_name(&w))
                && let Some(a) = native::address_word(&b, &w)
            {
                return self.goto(a);
            }
            if line == 0 {
                self.talk.toggle(item);
            }
        } else {
            self.side_focus = false;
        }
    }

    // ---- drawing -----------------------------------------------------------

    fn comp_top(&self, n: usize) -> usize {
        let at = self.comp.min(n.saturating_sub(1));
        (at + 1).saturating_sub(8)
    }

    pub fn draw(&mut self, f: &mut Frame) {
        let t = self.theme;
        let secs = self.secs();
        let area = f.area();
        let buf = f.buffer_mut();
        buf.set_style(area, t.base());
        if area.width < 30 || area.height < 10 {
            buf.set_stringn(area.x, area.y, "Riven needs a larger window", area.width as usize, t.d());
            return;
        }
        if self.toast.as_ref().is_some_and(|x| x.1.elapsed().as_secs_f32() > 3.5) {
            self.toast = None;
        }
        let row = |y: u16| Rect { x: area.x, y, width: area.width, height: 1 };
        self.header(buf, row(area.y), t);
        let sweep = self.work.as_ref().filter(|_| self.motion).map(|_| (secs * 0.35).fract() * 1.2 - 0.1);
        match &self.strip {
            Some(s) => s.draw(buf, row(area.y + 1), t, sweep),
            None => art::idle_strip(buf, row(area.y + 1), t, secs),
        }

        let inner_w = area.width.saturating_sub(4) as usize;
        let (rows, cur) = self.input.rows(inner_w);
        let text_h = (rows.len() as u16).clamp(1, (area.height / 3).max(1));
        let input = Rect { x: area.x, y: area.bottom() - text_h - 3, width: area.width, height: text_h + 2 };
        let body = Rect { x: area.x, y: area.y + 2, width: area.width, height: input.y - area.y - 2 };
        let wide = area.width >= 100 && self.panel;
        let side_w = if wide { (area.width * 45 / 100).min(110) } else { 0 };
        self.side_focus &= wide;
        let chat_w = body.width - side_w;
        let side = Rect { x: body.x + chat_w, width: side_w, ..body };
        let mut chat = Rect { x: body.x, width: chat_w, ..body };

        // One line for activity and queued messages.
        let queued = self.shared.inbox.lock().unwrap().clone();
        let status_h = u16::from(self.work.is_some() || self.opening.is_some()) + queued.len().min(3) as u16;
        chat.height = chat.height.saturating_sub(status_h + 1);
        let mut y = chat.bottom();
        let cw = chat_w.saturating_sub(3);
        self.activity(buf, chat.x, &mut y, cw, t, secs);
        for q in queued.iter().take(3) {
            let s = fit(&clean(&q.replace('\n', " ")), cw.saturating_sub(12) as usize);
            buf.set_line(chat.x, y, &Line::from(vec![Span::styled("  ↳ queued  ", t.f()), Span::styled(s, t.d())]), cw);
            y += 1;
        }

        if let Some(a) = self.approvals.front_mut() {
            let h = a.height(chat.width, chat.height * 2 / 3, t).min(chat.height);
            let r = Rect { x: chat.x + 1, y: chat.bottom() - h, width: chat.width.saturating_sub(3), height: h };
            chat.height -= h;
            a.draw(buf, r, t, secs);
        }
        self.areas = Areas { chat, side, input, popup: Rect::default() };
        if self.talk.items.is_empty() {
            self.splash(buf, chat, t, secs);
        } else {
            let lines = self.talk.view(chat.width.saturating_sub(3) as usize, chat.height as usize, t, secs);
            for (i, l) in lines.iter().enumerate() {
                buf.set_line(chat.x, chat.y + i as u16, l, chat.width - 1);
            }
            self.shown = lines;
            if let Some((top, len)) = self.talk.thumb() {
                let h = chat.height as f32;
                let (a, n) = ((top * h) as u16, ((len * h).ceil() as u16).max(1));
                for i in 0..chat.height {
                    let on = i >= a && i < a + n;
                    let col = if on { t.faint } else { t.raised };
                    buf.set_string(chat.right() - 1, chat.y + i, "▕", t.fg(col));
                }
            }
            if self.talk.up > 0 {
                let s = format!(" ↓ {} lines below ", self.talk.up);
                let x = chat.x + (chat.width.saturating_sub(s.len() as u16)) / 2;
                buf.set_string(x, chat.bottom().saturating_sub(1), &s, t.d().bg(c(t.raised)));
            }
        }
        if wide {
            let b = self.tools.ws.current();
            self.insp.draw(buf, side, t, b.as_ref(), self.side_focus);
        }
        self.input_box(buf, input, &rows, cur, t);
        self.footer(buf, row(area.bottom() - 1), t);
        self.popup(buf, input, t);
        self.selection(buf, t);
        if let Some(p) = &mut self.picker {
            p.draw(buf, area, t);
        }
        if let Some(p) = &self.prompt {
            p.draw(buf, area, t);
        }
    }

    fn header(&self, buf: &mut Buffer, r: Rect, t: &Theme) {
        buf.set_style(r, Style::new().bg(c(t.panel)));
        let mut l = vec![Span::raw(" ")];
        for (i, ch) in "RIVEN".chars().enumerate() {
            l.push(Span::styled(ch.to_string(), t.fg(t.ramp_at(i as f32 / 4.0)).add_modifier(Modifier::BOLD)));
        }
        let right = match (&self.client, &self.provider) {
            (Some(m), Some(p)) => vec![Span::styled(clean(&m.model), t.t()), Span::styled(format!("  {p} "), t.f())],
            (None, Some(p)) => vec![Span::styled(format!("no model  {p} "), t.fg(t.warn))],
            _ => vec![Span::styled("no provider ", t.fg(t.warn))],
        };
        let rw: usize = right.iter().map(|s| width(&s.content)).sum();
        if let Some(b) = self.tools.ws.current() {
            let room = (r.width as usize).saturating_sub(rw + 12);
            let name = fit(&clean(&b.img.file_name()), room);
            let left = room.saturating_sub(width(&name) + 2);
            l.push(Span::styled("  ╱  ", t.fg(t.line)));
            l.push(Span::styled(name, t.bold()));
            let rest = format!("  {} · {} functions", b.img.kind, b.an.functions.len());
            if left > 12 {
                l.push(Span::styled(fit(&rest, left), t.f()));
            }
        }
        buf.set_line(r.x, r.y, &Line::from(l), r.width);
        if rw + 8 < r.width as usize {
            buf.set_line(r.right() - rw as u16, r.y, &Line::from(right), rw as u16);
        }
    }

    fn activity(&self, buf: &mut Buffer, x: u16, y: &mut u16, w: u16, t: &Theme, secs: f32) {
        let mut l = vec![Span::styled(
            format!("  {} ", super::transcript::spinner(secs)),
            t.fg(t.ramp_at(0.5 + 0.5 * (secs * 2.0).sin())),
        )];
        if let Some(p) = &self.opening {
            l.extend(shimmer(&format!("analysing {}", p.file_name().unwrap_or_default().to_string_lossy()), t, secs));
        } else if let Some(k) = &self.work {
            let what = if !self.approvals.is_empty() { "waiting for your approval" } else { &k.what };
            l.extend(shimmer(what, t, secs));
            let mut s = format!("  {}", duration(Duration::from_secs(k.since.elapsed().as_secs())));
            // About four characters to a token; only for a sense of speed.
            if let Some(f) = k.first.filter(|f| f.elapsed().as_millis() > 700) {
                s.push_str(&format!(" · ~{:.0} tok/s", k.streamed as f32 / 4.0 / f.elapsed().as_secs_f32()));
            }
            s.push_str(if k.cancel.is_cancelled() { " · stopping" } else { " · esc to interrupt" });
            l.push(Span::styled(s, t.f()));
        } else {
            return;
        }
        buf.set_line(x, *y, &Line::from(l), w);
        *y += 1;
    }

    fn input_box(&self, buf: &mut Buffer, r: Rect, rows: &[(usize, usize)], cur: (usize, usize), t: &Theme) {
        let on = !self.side_focus && self.picker.is_none() && self.prompt.is_none() && self.approvals.is_empty();
        for x in 0..r.width {
            let col = if on { mix(t.line, t.ramp_at(x as f32 / r.width as f32), 0.75) } else { t.line };
            buf.set_string(r.x + x, r.y, "─", t.fg(col));
        }
        let h = r.height as usize - 2;
        let top = (cur.0 + 1).saturating_sub(h);
        buf.set_string(r.x + 1, r.y + 1, "❯", if on { t.a() } else { t.f() });
        if self.input.text.is_empty() {
            let hint = if self.work.is_some() {
                "Add something for the next step"
            } else if self.tools.ws.current().is_some() {
                "Ask about this binary, @function, or / for commands"
            } else {
                "Drop a file here, or / for commands"
            };
            buf.set_stringn(r.x + 3, r.y + 1, hint, r.width as usize - 4, t.f());
        }
        for (i, (a, b)) in rows.iter().enumerate().skip(top).take(h) {
            let s = &self.input.text[*a..*b];
            let cmd =
                self.input.text.starts_with('/') && COMMANDS.iter().any(|x| self.input.text[1..].split(' ').next() == Some(x.0));
            buf.set_stringn(
                r.x + 3,
                r.y + 1 + (i - top) as u16,
                clean(s),
                r.width as usize - 3,
                if cmd { t.fg(t.addr) } else { t.t() },
            );
        }
        if on {
            let at = (r.x + 3 + cur.1 as u16, r.y + 1 + (cur.0 - top) as u16);
            if let Some(cell) = buf.cell_mut(at) {
                cell.set_style(Style::new().fg(c(t.bg)).bg(c(t.accent)));
            }
        }
        for x in 0..r.width {
            buf.set_string(r.x + x, r.bottom() - 1, "─", t.fg(t.raised));
        }
    }

    fn footer(&self, buf: &mut Buffer, r: Rect, t: &Theme) {
        use config::Approval as A;
        let mode = *self.shared.approval.read().unwrap();
        let col = match mode {
            A::Ask => t.ok,
            A::Readonly => t.addr,
            A::Auto => t.err,
        };
        let mut l = vec![Span::styled(format!(" ● {} ", mode.name()), t.fg(col))];
        if self.context > 0 {
            let p = (self.context as f32 / self.window.max(1) as f32).min(1.0);
            l.push(Span::styled(" ", t.f()));
            for i in 0..8 {
                let on = p * 8.0 > i as f32 + 0.05;
                let k = if p > 0.8 { t.err } else { t.ramp_at(i as f32 / 7.0) };
                l.push(Span::styled(if on { "━" } else { "─" }, t.fg(if on { k } else { t.line })));
            }
            l.push(Span::styled(format!(" {:.0}% of {}", p * 100.0, count(self.window as u64)), t.f()));
        }
        if self.usage.input > 0 {
            l.push(Span::styled(format!("   ↑{} ↓{}", count(self.usage.input), count(self.usage.output)), t.f()));
            if self.usage.cost > 0.0 {
                l.push(Span::styled(format!("   ${:.3}", self.usage.cost), t.f()));
            }
        }
        for (n, s) in self.tools.mcp.status() {
            let (m, k) = match s {
                Status::Ready { .. } => ("◈", t.ok),
                Status::Starting => ("◌", t.warn),
                Status::Failed(_) => ("✗", t.err),
                Status::Disabled => continue,
            };
            l.push(Span::styled(format!("   {m} "), t.fg(k)));
            l.push(Span::styled(n, t.f()));
        }
        buf.set_line(r.x, r.y, &Line::from(l.clone()), r.width);
        let used: usize = l.iter().map(|s| width(&s.content)).sum();
        let (s, st) = match &self.toast {
            Some((s, _)) => (clean(s), t.fg(t.warn)),
            None if self.side_focus => (
                match self.insp.tab {
                    Tab::Functions | Tab::Strings => "enter open · x xrefs · n name · a ask · / filter · esc back",
                    Tab::Code => "enter follow · b back · x xrefs · n name · a ask · f follow agent · esc back",
                    Tab::Hex => "enter follow pointer · b back · x xrefs · a ask · esc back",
                    _ => "1-6 views · ↑↓ move · esc back",
                }
                .into(),
                t.f(),
            ),
            None => ("tab inspector · ctrl+p commands · f1 help".into(), t.f()),
        };
        let room = (r.width as usize).saturating_sub(used + 3);
        if room > 12 {
            let s = fit(&s, room);
            buf.set_string(r.right() - width(&s) as u16 - 1, r.y, &s, st);
        }
    }

    fn popup(&mut self, buf: &mut Buffer, input: Rect, t: &Theme) {
        if self.picker.is_some() || self.prompt.is_some() || !self.approvals.is_empty() {
            return;
        }
        let v = self.completions();
        let h = v.len().min(8) as u16;
        if h == 0 || input.y < h + 3 {
            return;
        }
        let w = 76.min(input.width - 4);
        let r = Rect { x: input.x + 2, y: input.y - h, width: w, height: h };
        self.areas.popup = r;
        let top = self.comp_top(v.len());
        let at = self.comp.min(v.len() - 1);
        for (i, (s, d)) in v.iter().enumerate().skip(top).take(h as usize) {
            let y = r.y + (i - top) as u16;
            let line = Rect { y, height: 1, ..r };
            for x in line.x..line.right() {
                buf[(x, y)].reset();
            }
            buf.set_style(line, Style::new().bg(c(if i == at { t.line } else { t.raised })).fg(c(t.text)));
            // Show only the part being completed.
            let shown = s.trim_end().rsplit_once(char::is_whitespace).map_or(s.trim_end(), |x| x.1);
            let shown = fit(&clean(shown), w as usize * 6 / 10);
            buf.set_string(r.x + 1, y, &shown, if i == at { t.bold() } else { t.t() });
            let x = (width(&shown) + 3).max(18);
            if x + 4 < w as usize {
                buf.set_string(r.x + x as u16, y, fit(d, w as usize - x - 1), t.f());
            }
        }
    }

    fn splash(&self, buf: &mut Buffer, r: Rect, t: &Theme, secs: f32) {
        let tips: Vec<(String, String)> = if self.client.is_none() {
            let mut v = vec![("/provider".to_string(), "connect a model to begin".to_string())];
            if !self.local.is_empty() {
                v.push((self.local.join(", "), "is running on this computer".into()));
            }
            v.push(("/open <path>".into(), "browse a binary without a model".into()));
            v
        } else if self.tools.ws.current().is_none() {
            vec![("/open <path>".into(), "or drop a file here".into()), ("/sessions".into(), "pick up earlier work".into())]
        } else {
            vec![
                ("ask".into(), "“what does this do?”".into()),
                ("tab".into(), "browse functions, strings and code".into()),
                ("ctrl+p".into(), "commands and ready-made questions".into()),
            ]
        };
        let big = r.width >= art::LOGO_W + 4 && r.height >= art::LOGO_H + tips.len() as u16 + 5;
        let h = if big { art::LOGO_H + 3 } else { 2 } + tips.len() as u16;
        let mut y = r.y + r.height.saturating_sub(h) * 2 / 5;
        if big {
            let x = r.x + (r.width - art::LOGO_W) / 2;
            art::logo(buf, Rect { x, y, width: art::LOGO_W, height: art::LOGO_H }, t, secs);
            y += art::LOGO_H + 1;
        }
        let tag = "split binaries open";
        buf.set_string(r.x + r.width.saturating_sub(tag.len() as u16) / 2, y, tag, t.d());
        y += 2;
        let kw = tips.iter().map(|x| width(&x.0)).max().unwrap_or(0);
        let total = tips.iter().map(|x| kw + 2 + width(&x.1)).max().unwrap_or(0) as u16;
        let x = r.x + r.width.saturating_sub(total) / 2;
        for (k, v) in &tips {
            if y >= r.bottom() {
                break;
            }
            let l = Line::from(vec![Span::styled(format!("{k:>kw$}  "), t.a()), Span::styled(v.clone(), t.f())]);
            buf.set_line(x, y, &l, r.right() - x);
            y += 1;
        }
    }

    /// Paint the mouse selection, and pick up its text once the drag ends.
    fn selection(&mut self, buf: &mut Buffer, t: &Theme) {
        let Some((a, b, r)) = self.drag else { return };
        if a == b {
            return;
        }
        let (a, b) = if (a.y, a.x) <= (b.y, b.x) { (a, b) } else { (b, a) };
        let mut text = String::new();
        for y in a.y..=b.y.min(buf.area.bottom() - 1) {
            let lo = if y == a.y { a.x } else { r.x };
            let hi = if y == b.y { b.x } else { r.right() - 1 };
            let mut line = String::new();
            let mut skip = 0;
            for x in lo..=hi {
                let Some(cell) = buf.cell_mut((x, y)) else { continue };
                if skip > 0 {
                    skip -= 1;
                } else {
                    line.push_str(cell.symbol());
                    skip = width(cell.symbol()).saturating_sub(1);
                }
                cell.set_bg(c(mix(t.bg, t.accent, 0.4)));
            }
            let line = line.trim_end_matches([' ', '▕']);
            text.push_str(line);
            text.push('\n');
        }
        if self.clipboard.as_deref() == Some("") {
            // Drop the margin the layout adds.
            let lines: Vec<&str> = text.trim_end().lines().collect();
            let cut = lines
                .iter()
                .skip(1)
                .filter(|l| !l.trim().is_empty())
                .map(|l| l.len() - l.trim_start_matches(' ').len())
                .min()
                .unwrap_or(0);
            let out: Vec<&str> =
                lines.iter().enumerate().map(|(i, l)| if i == 0 { l.trim_start() } else { l.get(cut..).unwrap_or("") }).collect();
            let out = out.join("\n");
            self.toast(format!("copied {} characters", out.chars().count()));
            self.clipboard = Some(out);
        }
    }

    pub fn title(&self) -> String {
        match self.tools.ws.current() {
            Some(b) => format!("riven · {}", clean(&b.img.file_name())),
            None => "riven".into(),
        }
    }
}

/// The word under a column of a rendered line.
fn word_at(l: &Line, col: usize) -> Option<String> {
    let s: String = l.spans.iter().map(|x| x.content.as_ref()).collect();
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | ':' | '~' | '@');
    let (mut at, mut word, mut hit) = (0, String::new(), false);
    for ch in s.chars() {
        let w = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0);
        if part(ch) {
            word.push(ch);
            hit |= col >= at && col < at + w;
        } else if hit {
            break;
        } else {
            word.clear();
        }
        at += w;
    }
    hit.then(|| word.trim_matches(':').to_string())
}

fn ago(s: i64) -> String {
    match s {
        ..60 => "just now".into(),
        60..3600 => format!("{} min ago", s / 60),
        3600..86400 => format!("{} h ago", s / 3600),
        _ => format!("{} d ago", s / 86400),
    }
}

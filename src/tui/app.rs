//! UI state and behaviour. Nothing here touches the terminal, so the whole
//! interface can be driven and drawn in tests.

use super::art::{self, Strip};
use super::editor::Editor;
use super::files::{self, Files};
use super::inspector::{self, Inspector, Tab};
use super::overlay::{Act, Approval, Ask, Confirm, Item, Picker, Prompt};
use super::text::{clean, count, duration, fit, width};
use super::theme::{THEMES, Theme, by_name, c, mix};
use super::transcript::{Block, Tool, Transcript, shimmer, title};
use crate::agent::{Cmd, Event, Shared, visible};
use crate::config::{self, Config, PRESETS, State};
use crate::goal::{Goal, Status as GoalStatus};
use crate::llm::{Client, ModelInfo, Msg, Usage};
use crate::mcp::Status;
use crate::picture::{self, Pasted};
use crate::re::Binary;
use crate::session;
use crate::swarm;
use crate::tools::{Tools, native};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::Frame;
use ratatui::buffer::Buffer;
use ratatui::layout::{Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

/// Everything that reaches the UI from other tasks.
pub enum Ui {
    Agent(Event),
    /// Files and folders were found; analysis of folders goes on.
    Opened(Result<(), String>),
    /// One more binary is ready.
    Progress,
    Analysed,
    /// The project's text files.
    Listing(Vec<(PathBuf, u64)>),
    Models(String, Result<Vec<ModelInfo>, String>),
    /// Local model servers that answered.
    Local(Vec<String>),
    Engines,
    /// What was on the clipboard, or images read from files.
    Pasted(Result<Vec<Pasted>, String>),
}

pub const COMMANDS: &[(&str, &str, &str)] = &[
    ("goal", "[objective | pause | resume | clear]", "Set an objective and work until it is met"),
    ("budget", "[2M | $5 | off]", "Limit what this conversation may use, swarms included"),
    ("swarm", "<task>", "Divide a large job between several agents that work at the same time"),
    ("debug", "<task | stop>", "Run a program under the debugger to find something out, or let go of it"),
    ("computer", "<task>", "Let Riven see the screen and use mouse and keyboard for a task"),
    ("image", "[path]", "Add an image from the clipboard or a file to your message"),
    ("open", "<path>", "Open a binary, or a folder of them"),
    ("files", "", "Show the workspace: binaries and code"),
    ("project", "[folder]", "Choose the folder code is written to"),
    ("undo", "", "Take back the file changes of the last turn"),
    ("model", "[id]", "Choose a model"),
    ("provider", "[id]", "Choose a provider"),
    ("context", "[tokens | auto]", "Show or set how much the model can hold, such as 200k or 1M"),
    ("key", "", "Set the API key for the current provider"),
    ("new", "", "Start a new conversation"),
    ("sessions", "", "Resume an earlier conversation"),
    ("compact", "", "Summarise the conversation to free up context"),
    ("approval", "[ask|edits|readonly|unrestricted]", "Choose what may run without asking"),
    ("goto", "<address or name>", "Show a place in the inspector"),
    ("engines", "[restart]", "Show connected engines, or start the failed ones again"),
    ("theme", "[name]", "Change colours"),
    ("export", "[ida | ghidra | path]", "Save names and structs for another tool, or the conversation as Markdown"),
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
| Ctrl+V, Alt+V | Paste, also an image. Some terminals keep Ctrl+V for themselves; Alt+V then works |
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
| 1 to 7, ←, → | Switch view |
| Enter | Open the file, or follow the address, also into other files |
| b | Go back |
| / | Filter functions or strings |
| x | References to the selection |
| n | Rename |
| a | Ask about the selection |
| d | Show as hex |
| y | Copy the address |
| Del | Remove a binary from the workspace |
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
    /// The binary on show. The agent's current target can be another one.
    view: Option<Arc<Binary>>,
    /// Inspector state of the other binaries.
    desk: HashMap<PathBuf, (Strip, Inspector)>,
    /// Binaries left by following a link into another one.
    trail: Vec<PathBuf>,
    files: Files,
    confirm: Option<Confirm>,
    /// Where Riven was started; /open is relative to it.
    cwd: PathBuf,
    provider: Option<String>,
    client: Option<Arc<Client>>,
    window: usize,
    /// The model whose size the analyst was told is a guess.
    guessed: Option<String>,
    usage: Usage,
    context: usize,
    work: Option<Work>,
    opening: Option<String>,
    /// Images still being read.
    reading: usize,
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
        let cwd = std::env::current_dir().unwrap_or_else(|_| tools.ws.project());
        let mut app = App {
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
            view: None,
            desk: HashMap::new(),
            trail: vec![],
            files: Files::default(),
            confirm: None,
            cwd,
            provider: None,
            client: None,
            window: crate::agent::DEFAULT_CONTEXT,
            guessed: None,
            usage: Usage::default(),
            context: 0,
            work: None,
            opening: None,
            reading: 0,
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
        };
        if *app.shared.approval.read().unwrap() == config::Approval::Unrestricted {
            app.fail(config::UNRESTRICTED_WARNING);
        }
        app.list_files();
        app
    }

    /// The binary on show.
    fn bin(&self) -> Option<Arc<Binary>> {
        self.view.clone()
    }

    /// Whether typed characters are text right now, rather than shortcuts.
    pub fn takes_text(&self) -> bool {
        self.prompt.is_some()
            || self.picker.is_some()
            || (self.confirm.is_none()
                && self.approvals.is_empty()
                && (!self.side_focus || self.insp.filtering || self.files.filtering))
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

    /// Open what the analyst named, which also lets the agent read around it.
    pub fn open(&mut self, paths: Vec<PathBuf>) {
        paths.iter().for_each(|p| self.tools.ws.trust(&self.cwd.join(p)));
        self.load(paths, None);
    }

    /// Open files and folders. `target` becomes the current one afterwards.
    fn load(&mut self, paths: Vec<PathBuf>, target: Option<PathBuf>) {
        let paths: Vec<PathBuf> = paths.iter().map(|p| self.cwd.join(p)).collect();
        let name = |p: &PathBuf| p.file_name().map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned());
        self.opening = paths.first().map(name);
        if paths.iter().any(|p| p.is_dir()) {
            self.insp.tab = Tab::Files;
        }
        let (ws, tx) = (self.tools.ws.clone(), self.tx.clone());
        tokio::task::spawn_blocking(move || {
            for p in &paths {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if p.is_dir() {
                        // Only a folder the analyst opened becomes the project.
                        return match ws.add_folder(p, ws.is_trusted(p))? {
                            0 => anyhow::bail!("no binaries found in {}; it is the project folder now", p.display()),
                            _ => Ok(()),
                        };
                    }
                    ws.open(p).map(|_| ())
                }));
                let r = r.unwrap_or_else(|_| Err(anyhow::anyhow!("the analysis crashed on {}", p.display())));
                let _ = tx.send(Ui::Opened(r.map_err(|e| format!("{e:#}"))));
            }
            if let Some(t) = target {
                let _ = ws.open(&t);
                let _ = tx.send(Ui::Progress);
            }
            ws.analyse(|| drop(tx.send(Ui::Progress)));
            let _ = tx.send(Ui::Analysed);
        });
    }

    /// Paths given to /open, or typed by dropping files on the terminal.
    fn paths(&self, s: &str) -> Vec<PathBuf> {
        let whole = s.trim().trim_matches(['"', '\'']);
        if self.cwd.join(whole).exists() {
            return vec![whole.into()];
        }
        let mut v = vec![];
        let (mut cur, mut quote) = (String::new(), None);
        for ch in s.chars() {
            match (ch, quote) {
                (c, Some(q)) if c == q => quote = None,
                ('"' | '\'', None) => quote = Some(ch),
                (c, None) if c.is_whitespace() => v.push(std::mem::take(&mut cur)),
                (c, _) => cur.push(c),
            }
        }
        v.push(cur);
        v.into_iter().filter(|p| !p.is_empty()).map(PathBuf::from).collect()
    }

    /// Put a binary on show, keeping the place in the one shown before.
    fn show(&mut self, b: &Arc<Binary>) {
        if self.view.as_ref().is_some_and(|v| Arc::ptr_eq(v, b)) {
            return;
        }
        let (tab, follow) = (self.insp.tab, self.insp.follow);
        if let (Some(old), Some(strip)) = (self.view.take(), self.strip.take())
            && old.img.path != b.img.path
        {
            self.desk.insert(old.img.path.clone(), (strip, std::mem::take(&mut self.insp)));
        }
        // State kept for an older version of the file does not fit the new one.
        let known = self.desk.remove(&b.img.path).filter(|d| d.0.fits(b));
        let (strip, insp) = known.unwrap_or_else(|| (Strip::new(b), Inspector::default()));
        (self.strip, self.insp) = (Some(strip), insp);
        self.insp.follow = follow;
        if tab == Tab::Files || self.insp.tab == Tab::Files {
            self.insp.tab = tab;
        }
        self.view = Some(b.clone());
    }

    /// Show the agent's target if nothing else is on show.
    fn sync(&mut self) {
        if self.view.is_none()
            && let Some(b) = self.tools.ws.current()
        {
            self.show(&b);
        }
    }

    fn list_files(&self) {
        let (ws, tx) = (self.tools.ws.clone(), self.tx.clone());
        if !ws.has_project() {
            return;
        }
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn_blocking(move || drop(tx.send(Ui::Listing(ws.project_files(3000)))));
        }
    }

    /// Go to a place in another binary.
    fn goto_in(&mut self, path: &std::path::Path, va: u64) {
        let Some(b) = self.tools.ws.ready().into_iter().find(|b| b.img.path == path) else { return };
        if let Some(v) = self.view.as_ref().filter(|v| v.img.path != b.img.path) {
            self.trail.push(v.img.path.clone());
        }
        self.show(&b);
        self.goto(va);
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
        self.client = Some(cl);
        self.switch();
        // Otherwise the provider's list is still on its way.
        if !self.models.is_empty() {
            self.admit_guess();
        }
        self.state.provider = Some(id);
        self.state.model = Some(model.into());
        self.remember();
    }

    /// The context window of the chosen model, and how that is known.
    fn find_window(&self, c: &Client) -> (usize, &'static str) {
        self.known_size(c).unwrap_or((crate::agent::DEFAULT_CONTEXT, "a guess; the provider reports none"))
    }

    fn known_size(&self, c: &Client) -> Option<(usize, &'static str)> {
        let listed = || self.models.iter().find(|m| m.id == c.model).and_then(|m| m.context);
        if let Some(n) = self.state.context(&c.provider_id, &c.model) {
            Some((n, "set with /context"))
        } else if let Some(n) = c.provider.context {
            Some((n, "from config.toml"))
        } else if let Some(n) = listed() {
            Some((n, "reported by the provider"))
        } else {
            crate::known_window(&c.model).map(|n| (n, "the usual size of this model; the provider reports none"))
        }
    }

    /// A guess that is too small makes Riven compact far too early, so say that
    /// it is one. Sizes set for another model do not carry over.
    fn admit_guess(&mut self) {
        let Some(c) = self.client.clone() else { return };
        if self.known_size(&c).is_some() || self.guessed.as_ref() == Some(&c.model) {
            return;
        }
        self.guessed = Some(c.model.clone());
        self.say(format!(
            "nobody says how much {} can hold, so Riven assumes {} tokens and compacts before that. If it holds more, set it, such as /context 1M",
            c.model,
            count(crate::agent::DEFAULT_CONTEXT as u64)
        ));
    }

    /// Hand the chosen client to the agent, also in the middle of a turn.
    fn switch(&mut self) {
        let Some(c) = self.client.clone() else { return };
        self.window = self.find_window(&c).0;
        *self.shared.choice.lock().unwrap() = Some((c.clone(), self.window));
        let _ = self.cmd.send(Cmd::Client(c, self.window));
    }

    fn set_context(&mut self, args: &str) {
        let Some(c) = self.client.clone() else { return self.toast("choose a model first") };
        let key = format!("{} {}", c.provider_id, c.model);
        match args {
            "" => {}
            "auto" => drop(self.state.contexts.remove(&key)),
            s => match tokens(s) {
                Some(n) => drop(self.state.contexts.insert(key, n)),
                None => return self.toast("give a number of tokens, such as 200k or 1M, or auto"),
            },
        }
        if !args.is_empty() {
            self.remember();
            self.switch();
        }
        let (n, why) = self.find_window(&c);
        self.say(format!("{} holds {} tokens: {why}", c.model, count(n as u64)));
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
                detail: m
                    .context
                    .or_else(|| crate::known_window(&m.id))
                    .map(|n| format!("{} context", count(n as u64)))
                    .unwrap_or_default(),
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
                        // The rest are reminders Riven sent on its own.
                        if crate::agent::is_summary(text) {
                            self.say("earlier messages were summarised");
                        }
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
                        self.talk.push(Block::Tool(Box::new(Tool {
                            id: x.id.clone(),
                            name: x.name.clone(),
                            args: crate::tools::parse_args(&x.args).unwrap_or_default(),
                            out: None,
                            took: Duration::ZERO,
                            started: Instant::now(),
                            file: None,
                            workers: vec![],
                            diff: past_diff(&x.name, &crate::tools::parse_args(&x.args).unwrap_or_default()),
                        })));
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
        if let Some(p) = &meta.project
            && p.is_dir()
            // Sessions saved by older versions lack the flag.
            && (meta.project_chosen || p != std::path::Path::new(&meta.cwd))
        {
            let _ = self.tools.ws.set_project(p);
        }
        let mut paths = meta.open.clone();
        if paths.is_empty() {
            paths.extend(meta.target.clone());
        }
        let (here, gone): (Vec<PathBuf>, Vec<PathBuf>) = paths.into_iter().partition(|p| p.exists());
        for p in gone {
            self.say(format!("{} is no longer there", p.display()));
        }
        if !here.is_empty() {
            meta.trusted.iter().for_each(|p| self.tools.ws.trust(p));
            self.load(here, meta.target.clone().filter(|t| t.exists()));
        }
        self.list_files();
        if let Some(g) = meta.goal.as_ref().filter(|g| g.status != GoalStatus::Done) {
            let how = if g.status == GoalStatus::Blocked { "answer it" } else { "/goal resume" };
            self.say(format!("this session has an unfinished goal: {}. To go on: {how}", g.text));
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
        // Dropping files on a terminal types their paths.
        if !raw.contains('\n') {
            let v = self.paths(&raw);
            if v.iter().all(|p| p.is_absolute() && p.exists()) {
                if picture::all_pictures(&v) {
                    // Not sent yet: an image usually comes with a question.
                    self.input.set("");
                    return self.attach(v);
                }
                self.input.take();
                return self.open(v);
            }
        }
        if self.reading > 0 {
            return self.toast("one moment, the image is still being read");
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

    /// Send a message of Riven's own making, now or at the next step.
    fn send(&mut self, text: String) {
        self.talk.up = 0;
        if self.work.is_some() {
            self.shared.inbox.lock().unwrap().push(text);
        } else {
            self.talk.push(Block::User(text.clone()));
            self.start(|t| Cmd::Submit(text, t));
        }
    }

    pub fn set_goal(&mut self, g: Option<Goal>) {
        *self.shared.goal.lock().unwrap() = g;
    }

    fn goal(&mut self, args: &str) {
        let now = self.shared.goal.lock().unwrap().clone();
        let set = |app: &App, s: GoalStatus| {
            if let Some(g) = app.shared.goal.lock().unwrap().as_mut() {
                g.status = s;
            }
        };
        match (args, now) {
            ("", None) => self.input.set("/goal "),
            ("", Some(g)) => self.talk.push(Block::Text { text: g.report(), live: false }),
            ("pause" | "resume" | "clear", None) => self.toast("no goal is set"),
            ("pause", Some(g)) if matches!(g.status, GoalStatus::Active | GoalStatus::Blocked) => {
                set(self, GoalStatus::Paused);
                self.tools.ws.tell("The analyst paused the goal. Do not pursue it until they resume it.".into());
                self.say(if self.work.is_some() {
                    "goal paused; the current turn ends when the model next stops"
                } else {
                    "goal paused"
                });
            }
            ("pause", _) => self.toast("the goal is not running"),
            ("clear", _) => {
                *self.shared.goal.lock().unwrap() = None;
                self.tools.ws.tell("The analyst cleared the goal. It no longer applies.".into());
                self.say("goal cleared");
            }
            ("resume", Some(g)) if g.status == GoalStatus::Done => self.toast("that goal is met; set a new one with /goal"),
            ("resume", Some(g)) if g.active() && self.work.is_some() => self.toast("already working on it"),
            (_, _) if self.client.is_none() => {
                // Keep what was typed until there is a model to send it to.
                self.input.set(format!("/goal {args}"));
                self.toast("choose a model first");
                if self.provider.is_some() { self.pick_model() } else { self.pick_provider() }
            }
            ("resume", Some(_)) => {
                set(self, GoalStatus::Active);
                self.send("Go on with the goal.".into());
            }
            (text, _) => {
                *self.shared.goal.lock().unwrap() = Some(Goal::new(text));
                self.send(format!("Goal: {text}"));
                use config::Approval as A;
                let mode = *self.shared.approval.read().unwrap();
                match mode {
                    A::Ask => self.toast("Riven still asks before writing or running anything; Shift+Tab changes that"),
                    A::Readonly => self.toast("read-only mode is on, so nothing can be written or run"),
                    A::Edits | A::Unrestricted => {}
                }
                self.remember();
            }
        }
    }

    pub fn command(&mut self, name: &str, args: &str) {
        match name {
            "open" if args.is_empty() => self.input.set("/open "),
            "open" => self.open(self.paths(args)),
            "files" => {
                self.panel = true;
                self.insp.tab = Tab::Files;
                self.files.viewer = None;
                self.side_focus = true;
            }
            "project" if args.is_empty() => self.say(format!("code goes to {}", self.tools.ws.project().display())),
            "project" => {
                let p = self.cwd.join(args.trim_matches('"'));
                match self.tools.ws.set_project(&p) {
                    Ok(p) => {
                        self.say(format!("code goes to {}", p.display()));
                        self.list_files();
                    }
                    Err(e) => self.fail(format!("{e:#}")),
                }
            }
            "goal" => self.goal(args),
            "debug" if args == "stop" => match crate::debug::held() {
                Some(p) => {
                    crate::debug::finish();
                    self.say(format!("the debugger let go of {p}"));
                }
                None => self.toast("nothing is being debugged"),
            },
            "debug" if !crate::debug::supported() => self.toast("the debugger works only on 64-bit Windows so far"),
            "debug" if !self.cfg.debugger => self.toast("this is off: debugger is false in config.toml"),
            "debug" if args.is_empty() => self.input.set("/debug "),
            "debug" if self.client.is_none() => {
                self.input.set(format!("/debug {args}"));
                self.toast("choose a model first");
                if self.provider.is_some() { self.pick_model() } else { self.pick_provider() }
            }
            "debug" => {
                self.send(format!("Use the debugger for this; you may run the program: {args}"));
                self.remember();
            }
            "computer" if !crate::computer::supported() => self.toast("using the computer works only on Windows so far"),
            "computer" if !self.cfg.computer => self.toast("this is off: computer is false in config.toml"),
            "computer" if args.is_empty() => self.input.set("/computer "),
            "computer" if self.client.is_none() => {
                self.input.set(format!("/computer {args}"));
                self.toast("choose a model first");
                if self.provider.is_some() { self.pick_model() } else { self.pick_provider() }
            }
            "computer" => {
                self.send(format!("Use the computer for this: {args}"));
                self.remember();
            }
            "image" if args.is_empty() => self.paste_clipboard(),
            "image" => {
                let v = self.paths(args).into_iter().map(|p| self.cwd.join(p)).collect();
                self.attach(v);
            }
            "budget" => match args {
                "" => {
                    let b = self.shared.budget.lock().unwrap().as_ref().map(|b| b.show());
                    self.say(
                        b.unwrap_or_else(|| "no budget is set; /budget 2M allows two million new tokens from now on".into()),
                    );
                }
                "off" | "none" => {
                    *self.shared.budget.lock().unwrap() = None;
                    self.say("no budget any more");
                }
                s => match crate::budget::Budget::parse(s) {
                    Ok(b) => {
                        self.say(format!("budget: {}. Input that the provider had cached does not count", b.show()));
                        *self.shared.budget.lock().unwrap() = Some(b);
                    }
                    Err(e) => self.toast(e.to_string()),
                },
            },
            "swarm" if self.cfg.swarm_workers == 0 => self.toast("swarms are off: swarm_workers is 0 in config.toml"),
            "swarm" if args.is_empty() => self.input.set("/swarm "),
            "swarm" if self.client.is_none() => {
                self.input.set(format!("/swarm {args}"));
                self.toast("choose a model first");
                if self.provider.is_some() { self.pick_model() } else { self.pick_provider() }
            }
            "swarm" => {
                self.send(format!("Use a swarm for this: {args}"));
                self.remember();
            }
            "context" => self.set_context(args),
            "undo" if self.work.is_some() => self.toast("wait for the current turn, or press Esc to stop it"),
            "undo" => {
                match self.tools.ws.undo() {
                    Ok(v) => self.say(format!("{}\nEffects of commands are not undone.", v.join("\n"))),
                    Err(e) => self.toast(e.to_string()),
                }
                self.files.viewer = None;
                self.list_files();
            }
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
                    "edits" => A::Edits,
                    "unrestricted" | "auto" => A::Unrestricted,
                    "readonly" | "read-only" => A::Readonly,
                    _ => return self.cycle_approval(),
                };
                self.set_approval(to);
            }
            "goto" => match self.bin() {
                Some(b) => match b.resolve(args) {
                    Ok(a) => self.goto(a),
                    Err(e) => self.toast(e.to_string()),
                },
                None => self.toast("no target is open"),
            },
            "engines" if args == "restart" => {
                let v = self.tools.mcp.restart();
                self.say(if v.is_empty() { "every engine is running".into() } else { format!("starting {}", v.join(", ")) });
            }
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
            "export" if crate::re::export::Tool::parse(args).is_some() => {
                let (Some(to), Some(b)) = (crate::re::export::Tool::parse(args), self.bin()) else {
                    return self.toast("no target is open");
                };
                match crate::re::export::save(&b, to, &self.cwd) {
                    Ok(p) => self.say(format!("saved {}\n{}", p.display(), to.how())),
                    Err(e) => self.toast(format!("{e:#}")),
                }
            }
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
        use config::Approval as A;
        if a == A::Unrestricted {
            self.confirm = Some(Confirm {
                title: "Turn off all approvals?".into(),
                text: config::UNRESTRICTED_WARNING.replacen("is on", "removes every safeguard", 1),
            });
            return;
        }
        *self.shared.approval.write().unwrap() = a;
        self.toast(match a {
            A::Ask => "asks before running commands or changing files",
            A::Edits => "writes project code without asking; asks before commands",
            A::Readonly => "read-only: commands and file changes are refused",
            A::Unrestricted => "",
        });
    }

    fn cycle_approval(&mut self) {
        use config::Approval as A;
        let next = match *self.shared.approval.read().unwrap() {
            A::Ask => A::Edits,
            A::Edits => A::Readonly,
            A::Readonly => A::Unrestricted,
            A::Unrestricted => A::Ask,
        };
        self.set_approval(next);
    }

    fn export(&mut self, args: &str) {
        let b = self.bin();
        let name = b.as_ref().map_or("session".into(), |b| b.img.file_name().replace(['.', ' '], "-"));
        let path = self.cwd.join(if args.is_empty() { format!("riven-{name}-{}.md", session::now()) } else { args.into() });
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
                Block::User(t) => s.push_str(&format!("**You:** {}\n\n", picture::tidy(t))),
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
        if let Some(b) = self.bin() {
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
            Act::GotoIn(p, a) => self.goto_in(&p, a),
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
        if let Some(b) = self.bin() {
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
            Ui::Opened(r) => {
                match r {
                    // A file opened by hand is what the analyst wants to see.
                    Ok(()) => {
                        if let Some(b) = self.tools.ws.current() {
                            self.show(&b);
                        }
                    }
                    Err(e) => self.fail(e),
                }
                self.list_files();
            }
            Ui::Progress => self.sync(),
            Ui::Analysed => {
                self.opening = None;
                self.sync();
                let (_, all) = self.tools.ws.progress();
                if let Some(b) = self.bin() {
                    self.toast(match all {
                        0 | 1 => format!("{} functions in {}", b.an.functions.len(), duration(b.took)),
                        n => format!("{n} binaries ready"),
                    });
                }
            }
            Ui::Listing(v) => self.files.code = v,
            Ui::Pasted(r) => {
                self.reading = self.reading.saturating_sub(1);
                match r {
                    Ok(v) => v.into_iter().for_each(|p| self.insert(p)),
                    Err(e) => self.toast(e),
                }
            }
            Ui::Models(id, r) if self.provider.as_deref() == Some(&id) => {
                let picking = self.picker.as_ref().is_some_and(|p| p.title.starts_with("Model"));
                match r {
                    Ok(m) => {
                        self.models = m;
                        // The list can arrive after the model was chosen.
                        if self.client.as_ref().is_some_and(|c| self.find_window(c).0 != self.window) {
                            self.switch();
                        }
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
                self.admit_guess();
            }
            Ui::Models(..) => {}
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
                    self.toast(format!("{} is not running; see /engines", failed.join(", ")));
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
            Event::Discard => {
                self.talk.discard();
                self.doing("waiting to ask again");
                if let Some(w) = &mut self.work {
                    (w.streamed, w.first) = (0, None);
                }
            }
            Event::MessageEnd => {
                self.talk.keep();
                if let Some(w) = &mut self.work {
                    (w.streamed, w.first) = (0, None);
                }
            }
            Event::ToolStart { id, name, args } => {
                let (_, n) = title(&name, &args);
                self.doing(format!("running {n}"));
                self.talk.push(Block::Tool(Box::new(Tool {
                    id,
                    name,
                    args,
                    out: None,
                    took: Duration::ZERO,
                    started: Instant::now(),
                    file: None,
                    diff: None,
                    workers: vec![],
                })));
            }
            Event::ToolEnd { id, out, took } => {
                self.doing("waiting for the model");
                let free = self.insp.follow && !self.side_focus;
                if out.opened {
                    // Files added on the side do not take over the view.
                    if out.file.is_some()
                        && let Some(b) = self.tools.ws.current()
                    {
                        self.show(&b);
                    }
                    self.sync();
                    self.list_files();
                } else if let Some(p) = out.file.as_ref().filter(|_| free && out.focus.is_some())
                    && let Some(b) = self.tools.ws.ready().into_iter().find(|b| b.img.path == *p)
                {
                    self.show(&b);
                }
                let shown = self.bin().filter(|b| out.file.as_ref().is_none_or(|p| *p == b.img.path));
                let kind = self.talk.items.iter().rev().find_map(|i| match &i.block {
                    Block::Tool(t) if t.id == id && t.out.is_none() => Some(t.name.clone()),
                    _ => None,
                });
                let kind = kind.unwrap_or_default();
                if let Some(b) = shown {
                    if let Some(s) = &mut self.strip {
                        s.touch(&b, &out.touched);
                    }
                    if matches!(kind.as_str(), "annotate" | "mark_rewritten") {
                        self.insp.refresh(&b);
                    }
                    if let Some(a) = out.focus.filter(|_| free && kind != "mark_rewritten") {
                        self.insp.goto(&b, a);
                    }
                }
                if let Some((p, line)) = &out.changed {
                    self.list_files();
                    if free && self.files.view(p, *line).is_ok() {
                        self.insp.tab = Tab::Files;
                    }
                }
                if kind == "run_command" {
                    self.list_files();
                }
                self.talk.enrich(&id, out.file, out.diff);
                self.talk.finish_tool(&id, out.text, out.ok, took);
            }
            Event::Approve { who, name, what, scope, reply } => {
                self.approvals.push_back(Approval::new(who, name, what, scope, reply));
                self.bell |= !self.focused;
            }
            Event::Usage { total, context, window } => {
                (self.usage, self.context) = (total, context);
                // The agent can learn a lower limit, but a switch it has not
                // taken up yet is newer than what it says.
                if self.shared.choice.lock().unwrap().is_none() {
                    self.window = window;
                }
            }
            Event::Notice(s) => {
                self.talk.settle();
                self.say(s);
            }
            Event::Swarm { id, workers } => {
                let busy = workers.iter().filter(|w| w.status == swarm::Status::Working).count();
                let done = workers.iter().filter(|w| matches!(w.status, swarm::Status::Done | swarm::Status::Stopped)).count();
                self.doing(format!("swarm: {busy} working, {done} of {} finished", workers.len()));
                self.talk.swarm(&id, workers);
            }
            Event::Worked { name, out } => {
                // Several workers at once would tear the view back and forth,
                // so it only shows what changed and stays where it is.
                if out.opened {
                    self.sync();
                }
                if out.opened || out.changed.is_some() {
                    self.list_files();
                }
                if let Some(b) = self.bin().filter(|b| out.file.as_ref() == Some(&b.img.path)) {
                    if let Some(s) = &mut self.strip {
                        s.touch(&b, &out.touched);
                    }
                    if matches!(name.as_str(), "annotate" | "mark_rewritten") {
                        self.insp.refresh(&b);
                    }
                }
            }
            Event::Goal(g) => match g.status {
                GoalStatus::Done => {
                    self.talk.settle();
                    let took = duration(Duration::from_secs((session::now() - g.started).max(0) as u64));
                    self.talk.push(Block::Met(format!("Goal met after {} steps, {took} since it was set", g.steps)));
                }
                GoalStatus::Blocked => {
                    self.say(format!("the goal needs you: {}", g.note));
                    self.bell |= !self.focused;
                }
                GoalStatus::Paused | GoalStatus::Active => {}
            },
            Event::TurnEnd { error, cancelled } => {
                self.talk.keep();
                self.approvals.clear();
                let long = self.work.take().is_some_and(|w| w.since.elapsed().as_secs() > 5);
                self.bell |= long && !self.focused;
                if let Some(e) = error {
                    self.fail(e);
                }
                let held = self.shared.goal.lock().unwrap().as_ref().is_some_and(|g| g.status == GoalStatus::Paused);
                if cancelled {
                    self.say(if held { "interrupted; the goal is paused, /goal resume continues it" } else { "interrupted" });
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

    /// Read the clipboard, for an image or for text. On another thread, because
    /// a large screenshot takes a moment.
    fn paste_clipboard(&mut self) {
        self.read(picture::from_clipboard);
    }

    /// Add image files to the message.
    fn attach(&mut self, v: Vec<PathBuf>) {
        self.read(move || v.iter().map(|p| picture::from_file(p).map(Pasted::Image)).collect());
    }

    fn read(&mut self, f: impl FnOnce() -> anyhow::Result<Vec<Pasted>> + Send + 'static) {
        self.reading += 1;
        let tx = self.tx.clone();
        tokio::task::spawn_blocking(move || {
            // A damaged image must not leave the message box waiting.
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
            let r = r.unwrap_or_else(|_| Err(anyhow::anyhow!("the image could not be read")));
            let _ = tx.send(Ui::Pasted(r.map_err(|e| format!("{e:#}"))));
        });
    }

    fn insert(&mut self, p: Pasted) {
        match p {
            Pasted::Text(t) => self.input.insert(&t.replace("\r\n", "\n").replace('\r', "\n")),
            Pasted::Image(m) => {
                let glued = self.input.text[..self.input.at].chars().next_back().is_some_and(|c| !c.is_whitespace());
                self.input.insert(&format!("{}{m} ", if glued { " " } else { "" }));
            }
        }
    }

    pub fn paste(&mut self, s: &str) {
        let s = s.replace("\r\n", "\n").replace('\r', "\n");
        if self.prompt.is_none() && self.picker.is_none() && self.approvals.is_empty() {
            // Terminals paste nothing when the clipboard holds an image.
            if s.is_empty() {
                self.side_focus = false;
                return self.paste_clipboard();
            }
            let v = if s.trim().contains('\n') { vec![] } else { self.paths(&s) };
            if v.iter().all(|p| p.is_absolute()) && picture::all_pictures(&v) {
                self.side_focus = false;
                return self.attach(v);
            }
        }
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
        if self.side_focus && self.files.filtering && self.insp.tab == Tab::Files {
            for ch in s.chars().filter(|c| *c != '\n') {
                self.files.key(&self.tools.ws, KeyEvent::from(KeyCode::Char(ch)), 1);
            }
        } else if self.insp.filtering && self.side_focus {
            if let Some(b) = self.bin() {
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
            let mut v: Vec<(String, String)> = std::fs::read_dir(self.cwd.join(dir))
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
            && let Some(b) = self.bin()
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
        if self.confirm.is_some() {
            match k.code {
                KeyCode::Char('y' | 'Y') if !deliberate => self.toast("pause for a moment, then press y again"),
                KeyCode::Char('y' | 'Y') => {
                    self.confirm = None;
                    *self.shared.approval.write().unwrap() = config::Approval::Unrestricted;
                    self.fail(config::UNRESTRICTED_WARNING);
                }
                KeyCode::Esc | KeyCode::Char('n' | 'N') | KeyCode::Enter | KeyCode::BackTab => {
                    self.confirm = None;
                    *self.shared.approval.write().unwrap() = config::Approval::Ask;
                    self.toast("asks before running commands or changing files");
                }
                _ => {}
            }
            return;
        }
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
        let modified = k.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
        // Ctrl and Alt together are AltGr, which types a character.
        if k.code == KeyCode::Char('v') && modified && !k.modifiers.contains(KeyModifiers::CONTROL | KeyModifiers::ALT) {
            self.side_focus = false;
            return self.paste_clipboard();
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
        if k.code == KeyCode::Tab && !self.insp.filtering && !self.files.filtering {
            self.side_focus = false;
            return;
        }
        if self.insp.tab == Tab::Files {
            let page = self.insp.body().height.saturating_sub(2).max(1) as isize;
            let ask = self.files.key(&self.tools.ws, k, page);
            if ask != files::Ask::Pass {
                return self.files_ask(ask);
            }
        }
        let Some(b) = self.bin() else {
            // Nothing to act on, but the tabs still work.
            match k.code {
                KeyCode::Char(d @ '1'..='7') => self.insp.tab = inspector::TABS[d as usize - '1' as usize].0,
                KeyCode::Left | KeyCode::Right => {}
                _ => self.side_focus = false,
            }
            return;
        };
        if !self.insp.filtering {
            // A call to an import whose module is open continues in that module.
            if k.code == KeyCode::Enter
                && let Some((o, va)) = self
                    .insp
                    .code_target()
                    .and_then(|t| crate::workspace::Workspace::import_at(&b, t))
                    .and_then(|i| self.tools.ws.implementation(&b, i))
            {
                return self.goto_in(&o.img.path.clone(), va);
            }
            if matches!(k.code, KeyCode::Backspace | KeyCode::Char('b'))
                && !self.insp.can_go_back()
                && let Some(p) = self.trail.pop()
                && let Some(o) = self.tools.ws.ready().into_iter().find(|o| o.img.path == p)
            {
                return self.show(&o);
            }
        }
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
                let mut items: Vec<Item> = b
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
                for (o, refs) in self.tools.ws.importers(&b, a) {
                    items.extend(refs.iter().map(|x| Item {
                        label: format!("{} · {}", o.img.file_name(), o.place(x.from)),
                        detail: format!("{:<5} {:#x}", x.kind.name(), x.from),
                        act: Act::GotoIn(o.img.path.clone(), x.from),
                    }));
                }
                let mut p = Picker::new(format!("References to {}", b.place(a)), items);
                p.note = "no references found".into();
                self.picker = Some(p);
            }
        }
    }

    fn files_ask(&mut self, a: files::Ask) {
        match a {
            files::Ask::Nothing | files::Ask::Pass => {}
            files::Ask::Leave => self.side_focus = false,
            files::Ask::Copy(s) => {
                self.toast(format!("copied {}", fit(&s, 60)));
                self.clipboard = Some(s);
            }
            files::Ask::Mention(s) => {
                self.side_focus = false;
                self.input.insert(&format!("{s} "));
            }
            files::Ask::Target(p) => {
                self.insp.tab = Tab::Files;
                match self.tools.ws.ready().into_iter().find(|b| b.img.path == p) {
                    // Ready already: switch at once, then make it the target.
                    Some(b) => {
                        self.show(&b);
                        self.insp.tab = Tab::Map;
                        self.tools.ws.target(b);
                    }
                    None => self.load(vec![p], None),
                }
            }
            files::Ask::Remove(p) => {
                if let Ok(name) = self.tools.ws.close(&p.to_string_lossy()) {
                    self.toast(format!("removed {name} from the workspace; the file is untouched"));
                }
                self.desk.remove(&p);
                self.trail.retain(|t| *t != p);
                if self.view.as_ref().is_some_and(|v| v.img.path == p) {
                    (self.view, self.strip) = (None, None);
                    self.insp = Inspector::default();
                    self.insp.tab = Tab::Files;
                    self.sync();
                }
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
                let file = self.bin().map(|b| b.img.path.display().to_string());
                let args = serde_json::json!({"target": format!("{a:#x}"), "name": s, "file": file});
                match native::run(&self.tools.ws, "annotate", &args) {
                    Ok(_) => {
                        if let Some(b) = self.bin() {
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
        if self.prompt.is_some() || self.confirm.is_some() {
            return;
        }
        let side = self.areas.side.contains(at);
        if wheel != 0 {
            self.drag = None;
            match self.bin() {
                _ if side && self.insp.tab == Tab::Files => self.files.move_by(-wheel),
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
            let body = self.insp.body();
            if self.insp.tab == Tab::Files && at.y >= body.y {
                let ask = self.files.click(&self.tools.ws, (at.y - body.y) as usize);
                self.files_ask(ask);
            } else {
                self.insp.click(self.bin().as_ref(), at.x, at.y);
            }
        } else if self.areas.chat.contains(at) {
            self.side_focus = false;
            let row = (at.y - self.areas.chat.y) as usize;
            let Some((item, line)) = self.talk.rows.get(row).copied().flatten() else { return };
            // Addresses in a tool's output belong to the binary it read.
            let source = match &self.talk.items[item].block {
                Block::Tool(t) if line > 0 => t.file.clone(),
                _ => None,
            };
            let source = source.and_then(|p| self.tools.ws.ready().into_iter().find(|b| b.img.path == p));
            if let Some(b) = source.or_else(|| self.bin())
                && let Some(w) = self.shown.get(row).and_then(|l| word_at(l, (at.x - self.areas.chat.x) as usize))
                && (w.starts_with("0x") || w.starts_with("sub_") || b.has_name(&w))
                && let Some(a) = native::address_word(&b, &w)
            {
                return self.goto_in(&b.img.path.clone(), a);
            }
            let has_diff = matches!(&self.talk.items[item].block, Block::Tool(t) if t.diff.is_some());
            if line == 0 || has_diff {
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
        let goal = self.shared.goal.lock().unwrap().clone().filter(|g| g.status != GoalStatus::Done);
        let status_h =
            u16::from(self.work.is_some() || self.opening.is_some()) + queued.len().min(3) as u16 + u16::from(goal.is_some());
        chat.height = chat.height.saturating_sub(status_h + 1);
        let mut y = chat.bottom();
        let cw = chat_w.saturating_sub(3);
        self.activity(buf, chat.x, &mut y, cw, t, secs);
        if let Some(g) = &goal {
            self.goal_line(buf, Rect { x: chat.x, y, width: cw, height: 1 }, g, t);
            y += 1;
        }
        for q in queued.iter().take(3) {
            let s = fit(&clean(&picture::tidy(q).replace('\n', " ")), cw.saturating_sub(12) as usize);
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
            let b = self.bin();
            if self.insp.tab == Tab::Files {
                buf.set_style(side, Style::new().bg(c(t.panel)));
                self.insp.tabs(buf, side, t, self.side_focus);
                let r = self.insp.body();
                let viewing = b.as_ref().map(|b| b.img.path.as_path());
                let lines =
                    self.files.draw(&self.tools.ws, viewing, r.width as usize, r.height as usize, t, self.side_focus, secs);
                Inspector::paint(buf, r, &lines);
            } else {
                self.insp.draw(buf, side, t, b.as_ref(), self.side_focus);
            }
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
        if let Some(p) = &self.confirm {
            p.draw(buf, area, t);
        }
    }

    fn header(&self, buf: &mut Buffer, r: Rect, t: &Theme) {
        buf.set_style(r, Style::new().bg(c(t.panel)));
        let mut l = vec![Span::raw(" ")];
        for (i, ch) in "RIVEN".chars().enumerate() {
            l.push(Span::styled(ch.to_string(), t.fg(t.ramp_at(i as f32 / 4.0)).add_modifier(Modifier::BOLD)));
        }
        let mut right = match (&self.client, &self.provider) {
            (Some(m), Some(p)) => vec![Span::styled(clean(&m.model), t.t()), Span::styled(format!("  {p} "), t.f())],
            (None, Some(p)) => vec![Span::styled(format!("no model  {p} "), t.fg(t.warn))],
            _ => vec![Span::styled("no provider ", t.fg(t.warn))],
        };
        if *self.shared.approval.read().unwrap() == config::Approval::Unrestricted {
            let badge = t.fg(t.bg).bg(c(t.err)).add_modifier(Modifier::BOLD);
            right.insert(0, Span::styled(" ! UNRESTRICTED ", badge));
            right.insert(1, Span::raw("  "));
        }
        let rw: usize = right.iter().map(|s| width(&s.content)).sum();
        if let Some(b) = self.bin() {
            let room = (r.width as usize).saturating_sub(rw + 12);
            let name = fit(&clean(&b.img.file_name()), room);
            let left = room.saturating_sub(width(&name) + 2);
            l.push(Span::styled("  ╱  ", t.fg(t.line)));
            l.push(Span::styled(name, t.bold()));
            let mut rest = format!("  {} · {} functions", b.img.kind, b.an.functions.len());
            let n = self.tools.ws.progress().1;
            if n > 1 {
                rest.push_str(&format!(" · {n} files open"));
            }
            if left > 12 {
                l.push(Span::styled(fit(&rest, left), t.f()));
            }
        }
        buf.set_line(r.x, r.y, &Line::from(l), r.width);
        if rw + 8 < r.width as usize {
            buf.set_line(r.right() - rw as u16, r.y, &Line::from(right), rw as u16);
        }
    }

    fn goal_line(&self, buf: &mut Buffer, r: Rect, g: &Goal, t: &Theme) {
        let (done, all) = g.progress();
        let (word, col) = match g.status {
            GoalStatus::Active => ("", t.accent),
            GoalStatus::Blocked => (" · needs you", t.warn),
            _ => (" · paused, /goal resume", t.dim),
        };
        let mut tail = vec![];
        if all > 0 {
            for i in 0..all.min(12) {
                let on = i * all.max(12) / 12 < done;
                let lit = t.ramp_at(i as f32 / all.min(12) as f32);
                tail.push(Span::styled(if on { "━" } else { "─" }, t.fg(if on { lit } else { t.line })));
            }
            tail.push(Span::styled(format!(" {done}/{all}"), t.d()));
        }
        tail.push(Span::styled(format!(" · {} steps", g.steps), t.f()));
        tail.push(Span::styled(word, t.fg(col)));
        let used: usize = tail.iter().map(|s| width(&s.content)).sum();
        let text = fit(&clean(&picture::tidy(&g.text).replace('\n', " ")), (r.width as usize).saturating_sub(used + 7));
        let mut l = vec![Span::styled("  ◎ ", t.fg(col)), Span::styled(format!("{text}  "), t.t())];
        l.extend(tail);
        buf.set_line(r.x, r.y, &Line::from(l), r.width);
    }

    fn activity(&self, buf: &mut Buffer, x: u16, y: &mut u16, w: u16, t: &Theme, secs: f32) {
        let mut l = vec![Span::styled(
            format!("  {} ", super::transcript::spinner(secs)),
            t.fg(t.ramp_at(0.5 + 0.5 * (secs * 2.0).sin())),
        )];
        if let Some(p) = &self.opening {
            let (done, all) = self.tools.ws.progress();
            let s = if all > 1 { format!("analysing {done} of {all} binaries") } else { format!("analysing {p}") };
            l.extend(shimmer(&s, t, secs));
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
            let hot = *self.shared.approval.read().unwrap() == config::Approval::Unrestricted;
            let lit = if hot { t.err } else { t.ramp_at(x as f32 / r.width as f32) };
            let col = if on || hot { mix(t.line, lit, 0.75) } else { t.line };
            buf.set_string(r.x + x, r.y, "─", t.fg(col));
        }
        let h = r.height as usize - 2;
        let top = (cur.0 + 1).saturating_sub(h);
        buf.set_string(r.x + 1, r.y + 1, "❯", if on { t.a() } else { t.f() });
        if self.input.text.is_empty() {
            let hint = if self.work.is_some() {
                "Add something for the next step"
            } else if self.bin().is_some() {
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
            A::Edits => t.warn,
            A::Unrestricted => t.err,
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
                    Tab::Files if self.files.viewer.is_some() => "↑↓ scroll · a mention · b back · esc close",
                    Tab::Files => "enter open · / filter · a mention · del remove · esc back",
                    Tab::Functions | Tab::Strings => "enter open · x xrefs · n name · a ask · / filter · esc back",
                    Tab::Code => "enter follow · b back · x xrefs · n name · a ask · f follow agent · esc back",
                    Tab::Hex => "enter follow pointer · b back · x xrefs · a ask · esc back",
                    _ => "1-7 views · ↑↓ move · esc back",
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
        } else if self.bin().is_none() {
            vec![
                ("/open <path>".into(), "a binary, or a folder of them".into()),
                ("/sessions".into(), "pick up earlier work".into()),
            ]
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
        match self.bin() {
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

/// `200000`, `200k` or `1M`.
fn tokens(s: &str) -> Option<usize> {
    let s = s.trim().to_lowercase().replace([',', '_'], "");
    let (n, unit) = match (s.strip_suffix('k'), s.strip_suffix('m')) {
        (Some(n), _) => (n, 1e3),
        (_, Some(n)) => (n, 1e6),
        _ => (s.as_str(), 1.0),
    };
    let n = n.parse::<f64>().ok()? * unit;
    (4096.0..=1e8).contains(&n).then_some(n as usize)
}

fn ago(s: i64) -> String {
    match s {
        ..60 => "just now".into(),
        60..3600 => format!("{} min ago", s / 60),
        3600..86400 => format!("{} h ago", s / 3600),
        _ => format!("{} d ago", s / 86400),
    }
}

/// The diff of an edit from an earlier session, worked out from its arguments.
fn past_diff(name: &str, args: &serde_json::Value) -> Option<String> {
    let path = args["path"].as_str()?;
    match name {
        "edit_file" => Some(crate::tools::code::diff(path, args["old"].as_str()?, args["new"].as_str()?)),
        "write_file" => Some(crate::tools::code::diff(path, "", args["content"].as_str()?)),
        _ => None,
    }
}

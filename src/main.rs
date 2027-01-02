use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use riven::agent::{Agent, Decision, Event};
use riven::config::{Api, Approval, Config, McpServer, Provider, State};
use riven::goal::{Goal, Status as GoalStatus};
use riven::llm::Client;
use riven::mcp::{Hub, Places, Status};
use riven::re::export::{self, Tool};
use riven::swarm::Status as WorkerStatus;
use riven::tools::{Tools, Workspace, native};
use riven::tui::text::plain;
use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// An AI harness for reverse engineering.
#[derive(Parser)]
#[command(name = "riven", version, args_conflicts_with_subcommands = true)]
struct Cli {
    /// Binaries or folders to open. A folder adds every binary in it
    targets: Vec<PathBuf>,
    /// Folder to write code to. Default: the first folder opened, or this one
    #[arg(long, value_name = "DIR")]
    project: Option<PathBuf>,
    /// Continue the most recent session
    #[arg(short, long = "continue")]
    cont: bool,
    /// Resume a session by id
    #[arg(short, long, value_name = "ID")]
    resume: Option<String>,
    #[command(flatten)]
    model: ModelArgs,
    #[command(subcommand)]
    cmd: Option<Command>,
}

#[derive(clap::Args, Clone, Default)]
struct ModelArgs {
    /// Provider id, such as openai, openrouter or ollama
    #[arg(short, long)]
    provider: Option<String>,
    /// Model id
    #[arg(short, long)]
    model: Option<String>,
    /// DANGEROUS: run commands and change files without ever asking
    #[arg(long, alias = "yolo")]
    unrestricted: bool,
    /// Write code in the project folder without asking
    #[arg(long, conflicts_with = "unrestricted")]
    allow_edits: bool,
}

impl ModelArgs {
    fn approval(&self) -> Option<Approval> {
        match (self.unrestricted, self.allow_edits) {
            (true, _) => Some(Approval::Unrestricted),
            (_, true) => Some(Approval::Edits),
            _ => None,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Ask one question without the UI; the answer goes to standard output
    Run {
        /// The question, or - to read it from standard input
        prompt: String,
        /// Binary or folder to open first; can be repeated
        #[arg(short, long)]
        target: Vec<PathBuf>,
        /// Folder to write code to
        #[arg(long, value_name = "DIR")]
        project: Option<PathBuf>,
        /// Treat the prompt as a goal: keep working until it is met. Exits
        /// with status 2 if it is not
        #[arg(long)]
        goal: bool,
        /// Stop after this much, such as 2M new tokens or $5
        #[arg(long)]
        budget: Option<String>,
        #[command(flatten)]
        model: ModelArgs,
    },
    /// Analyse a binary and print the overview; uses no model
    Analyze { target: PathBuf },
    /// Write names, comments and structs as a script for IDA or Ghidra
    Export {
        target: PathBuf,
        /// ida or ghidra
        #[arg(long)]
        to: String,
        /// Folder for the script. Default: this one
        #[arg(short, long, value_name = "DIR")]
        out: Option<PathBuf>,
    },
    /// Run one tool directly; uses no model
    Tool {
        name: String,
        /// Arguments as a JSON object
        #[arg(default_value = "{}")]
        args: String,
        #[arg(short, long)]
        target: Option<PathBuf>,
    },
    /// List the models a provider offers
    Models {
        #[arg(short, long)]
        provider: Option<String>,
    },
    /// Manage providers
    #[command(subcommand)]
    Provider(ProviderCmd),
    /// Manage MCP engines
    #[command(subcommand)]
    Mcp(McpCmd),
    /// Check configuration, providers and engines
    Doctor,
}

#[derive(Subcommand)]
enum ProviderCmd {
    /// List known providers
    List,
    /// Add any endpoint that speaks the OpenAI API
    Add {
        name: String,
        /// Base URL, usually ending in /v1
        url: String,
        /// Environment variable that holds the key
        #[arg(long)]
        key_env: Option<String>,
        #[arg(long)]
        model: Option<String>,
        /// Use the Responses API instead of Chat Completions
        #[arg(long)]
        responses: bool,
        /// Context window in tokens
        #[arg(long)]
        context: Option<usize>,
    },
    /// Store an API key; reads it from standard input
    Key { name: String },
}

#[derive(Subcommand)]
enum McpCmd {
    /// List configured servers and those that can be imported
    List,
    /// Add a server: riven mcp add zword -- zword-mcp --tools compact
    Add {
        name: String,
        /// Streamable HTTP endpoint instead of a command
        #[arg(long)]
        url: Option<String>,
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Copy servers from the configuration of Claude Code or Cursor
    Import {
        #[arg(required = true)]
        names: Vec<String>,
    },
}

fn main() -> Result<()> {
    // `riven … | head` closes the pipe early; that is not an error worth a panic.
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |p| {
        if p.payload_as_str().is_some_and(|s| s.starts_with("failed printing to stdout")) {
            std::process::exit(0);
        }
        report(p);
    }));
    let cli = Cli::parse();
    // Analysis of hostile files can recurse deeply (demanglers in particular).
    let _ = rayon::ThreadPoolBuilder::new().stack_size(16 << 20).build_global();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().thread_stack_size(8 << 20).build()?;
    let r = rt.block_on(run(cli));
    // Do not wait for blocking work that nobody needs any more.
    rt.shutdown_timeout(std::time::Duration::from_millis(300));
    r
}

async fn run(cli: Cli) -> Result<()> {
    let cfg = Config::load()?;
    match cli.cmd {
        None => {
            if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
                bail!("the UI needs a terminal. Use `riven run \"question\"` in scripts.");
            }
            let resume = match (cli.resume, cli.cont) {
                (Some(id), _) => Some(riven::session::load(&id)?),
                (None, true) => {
                    let m = riven::session::list();
                    Some(riven::session::load(&m.first().context("there is no session to continue")?.id)?)
                }
                _ => None,
            };
            let approval = cli.model.approval();
            let opts = riven::tui::Options {
                targets: cli.targets,
                project: cli.project,
                provider: cli.model.provider,
                model: cli.model.model,
                approval,
                resume,
            };
            riven::tui::run(cfg, opts).await
        }
        Some(Command::Run { prompt, target, project, goal, budget, model }) => {
            let mut cfg = cfg;
            if let Some(b) = budget {
                riven::budget::Budget::parse(&b)?;
                cfg.budget = Some(b);
            }
            if !headless(cfg, prompt, target, project, goal, model).await? {
                std::process::exit(2);
            }
            Ok(())
        }
        Some(Command::Analyze { target }) => {
            let b = riven::re::Binary::open(&target)?;
            print!("{}", plain(&native::overview(&b)));
            Ok(())
        }
        Some(Command::Export { target, to, out }) => {
            let to = Tool::parse(&to).context("--to must be ida or ghidra")?;
            let b = riven::re::Binary::open(&target)?;
            let p = export::save(&b, to, &out.unwrap_or_else(|| ".".into()))?;
            println!("{}", p.display());
            eprintln!("{}", to.how());
            Ok(())
        }
        Some(Command::Tool { name, args, target }) => {
            let cwd = std::env::current_dir()?;
            let wants_mcp = !native::has(&name) && !riven::tools::system::has(&name);
            let servers = if wants_mcp { cfg.mcp.clone() } else { Default::default() };
            let mcp = Hub::start(&servers, Places { cwd: cwd.clone(), target: target.clone().map(|t| cwd.join(t)) });
            mcp.settle(std::time::Duration::from_secs(90)).await;
            let tools = Tools { ws: Arc::new(Workspace::new(cwd)), mcp };
            open_all(&tools.ws, target.as_slice())?;
            let out = tools.run(&name, riven::tools::parse_args(&args)?, &CancellationToken::new()).await;
            tools.mcp.stop().await;
            println!("{}", plain(&out.text));
            if out.ok { Ok(()) } else { std::process::exit(1) }
        }
        Some(Command::Models { provider }) => {
            let id = cfg.pick_provider(provider.as_deref(), &State::load()).context("no provider configured")?;
            let c = Client::new(&id, cfg.provider(&id)?, String::new())?;
            for m in c.models().await? {
                match m.context {
                    Some(n) => println!("{}\t{n}", plain(&m.id)),
                    None => println!("{}", plain(&m.id)),
                }
            }
            Ok(())
        }
        Some(Command::Provider(c)) => provider(cfg, c),
        Some(Command::Mcp(c)) => mcp(cfg, c),
        Some(Command::Doctor) => doctor(cfg).await,
    }
}

/// Open files and folders, and wait until they are analysed.
fn open_all(ws: &Workspace, targets: &[PathBuf]) -> Result<()> {
    let start = std::env::current_dir()?;
    for t in targets {
        let t = start.join(t);
        ws.trust(&t);
        if t.is_dir() {
            ws.add_folder(&t, true)?;
        } else {
            ws.open(&t)?;
        }
    }
    ws.analyse(|| {});
    Ok(())
}

/// False when a goal was set and not met.
async fn headless(
    cfg: Config,
    prompt: String,
    targets: Vec<PathBuf>,
    project: Option<PathBuf>,
    goal: bool,
    m: ModelArgs,
) -> Result<bool> {
    let prompt = if prompt == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        s
    } else {
        prompt
    };
    let state = State::load();
    let id = cfg.pick_provider(m.provider.as_deref(), &state).context("no provider configured; see `riven doctor`")?;
    let p = cfg.provider(&id)?;
    let model = riven::pick_model(&cfg, &state, &id, &p, m.model.as_deref()).context("no model selected; pass --model")?;
    let client = Arc::new(Client::new(&id, p, model)?);
    let window = riven::window(&client, &state).await;
    let cwd = std::env::current_dir()?;
    let mcp = Hub::start(&cfg.mcp, Places { cwd: cwd.clone(), target: targets.first().map(|t| cwd.join(t)) });
    let tools = Arc::new(Tools { ws: Arc::new(Workspace::new(cwd)), mcp: mcp.clone() });
    if let Some(p) = project {
        tools.ws.set_project(&p)?;
    }
    open_all(&tools.ws, &targets)?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (mut agent, shared) = Agent::new(&cfg, tools, tx);
    if let Some(a) = m.approval() {
        *shared.approval.write().unwrap() = a;
    }
    if *shared.approval.read().unwrap() == Approval::Unrestricted {
        eprintln!("WARNING: {}\n", riven::config::UNRESTRICTED_WARNING);
    }
    agent.set_client(client, window);
    if goal {
        *shared.goal.lock().unwrap() = Some(Goal::new(&prompt));
    }
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        c.cancel();
    });
    let job = tokio::spawn(async move { agent.turn(prompt, cancel).await });
    let mut failed = None;
    let mut out = std::io::stdout();
    // A reply that breaks off is asked for again. On a terminal it can be shown
    // as it arrives, but a script must get only what counts.
    let live = out.is_terminal();
    let mut reply = String::new();
    let mut told = std::collections::HashMap::new();
    while let Some(e) = rx.recv().await {
        match e {
            Event::Text(t) => {
                reply.push_str(&plain(&t));
                if live {
                    out.write_all(std::mem::take(&mut reply).as_bytes())?;
                    out.flush()?;
                }
            }
            Event::MessageEnd => {
                writeln!(out, "{}", std::mem::take(&mut reply))?;
                out.flush()?;
            }
            Event::Discard if live => writeln!(out)?,
            Event::Discard => reply.clear(),
            Event::ToolStart { name, args, .. } => eprintln!("→ {}", plain(&format!("{name} {args}"))),
            Event::ToolEnd { out, took, .. } if !out.ok => {
                eprintln!("  failed after {} ms: {}", took.as_millis(), plain(&out.text))
            }
            Event::Approve { who, name, what, scope, reply } => {
                let what = plain(what.lines().next().unwrap_or_default());
                let hint = match name.as_str() {
                    _ if scope.starts_with("read in ") => "open its folder with -t",
                    "write_file" | "edit_file" => "pass --allow-edits",
                    _ => "pass --unrestricted",
                };
                let who = who.map(|w| format!(" for {w}")).unwrap_or_default();
                eprintln!("  refused {}{} ({what}): {hint} to allow it", plain(&name), plain(&who));
                let _ = reply.send(Decision::No);
            }
            Event::Notice(n) => eprintln!("· {}", plain(&n)),
            Event::Swarm { id, workers } => {
                for w in workers.into_iter().filter(|w| w.status != WorkerStatus::Waiting) {
                    let mark = match w.status {
                        WorkerStatus::Done => "✓",
                        WorkerStatus::Stopped => "✗",
                        _ => "→",
                    };
                    let line = format!("{mark} [{}] {}", w.name, w.doing);
                    // Each event has the state of every worker; say only what is new.
                    if told.insert((id.clone(), w.name), line.clone()).as_ref() != Some(&line) {
                        eprintln!("{}", plain(&line));
                    }
                }
            }
            Event::Goal(g) => {
                let (done, all) = g.progress();
                eprintln!("◎ goal {:?}: {done} of {all} items, {} steps. {}", g.status, g.steps, plain(&g.note));
            }
            Event::TurnEnd { error, .. } => {
                // What there is of a reply that never became whole.
                out.write_all(reply.as_bytes())?;
                failed = error;
                break;
            }
            _ => {}
        }
    }
    let _ = job.await;
    riven::debug::finish();
    mcp.stop().await;
    match failed {
        Some(e) => bail!("{}", plain(&e)),
        None => Ok(!goal || shared.goal.lock().unwrap().as_ref().is_some_and(|g| g.status == GoalStatus::Done)),
    }
}

fn provider(cfg: Config, c: ProviderCmd) -> Result<()> {
    match c {
        ProviderCmd::List => {
            for id in cfg.provider_ids() {
                let p = cfg.provider(&id)?;
                let key = if p.api_key.is_some() {
                    "key set"
                } else if riven::config::is_local(&p.base_url) {
                    "local"
                } else {
                    "no key"
                };
                println!("{id:<12} {key:<8} {}", p.base_url);
            }
        }
        ProviderCmd::Add { name, url, key_env, model, responses, context } => {
            if !url.starts_with("http://") && !url.starts_with("https://") {
                bail!("the URL must start with http:// or https://");
            }
            let p = Provider {
                base_url: url,
                api_key_env: key_env,
                model,
                api: if responses { Api::Responses } else { Api::Chat },
                context,
                ..Default::default()
            };
            println!("added to {}", Config::append("providers", &name, &p)?.display());
        }
        ProviderCmd::Key { name } => {
            cfg.provider(&name)?;
            if std::io::stdin().is_terminal() {
                eprintln!("Paste the key for {name} and press Enter (it will be visible):");
            }
            let mut s = String::new();
            std::io::stdin().read_line(&mut s)?;
            if s.trim().is_empty() {
                bail!("no key given");
            }
            println!("saved to {}", riven::config::save_key(&name, &s)?.display());
        }
    }
    Ok(())
}

fn mcp(cfg: Config, c: McpCmd) -> Result<()> {
    match c {
        McpCmd::List => {
            for (n, s) in &cfg.mcp {
                let how = s.url.clone().unwrap_or_else(|| format!("{} {}", s.command, s.args.join(" ")));
                println!("{n:<12} {}{how}", if s.disabled { "(disabled) " } else { "" });
            }
            let more: Vec<_> = riven::mcp::importable().into_iter().filter(|i| !cfg.mcp.contains_key(&i.1)).collect();
            if !more.is_empty() {
                println!("\navailable with `riven mcp import <name>`:");
                for (f, n, s) in more {
                    println!("{n:<12} {} (from {})", s.url.unwrap_or(s.command), f.display());
                }
            }
        }
        McpCmd::Add { name, url, command } => {
            if url.is_none() == command.is_empty() {
                bail!("give either --url or a command after `--`");
            }
            let mut it = command.into_iter();
            let s = McpServer { command: it.next().unwrap_or_default(), args: it.collect(), url, ..Default::default() };
            println!("added to {}", Config::append("mcp", &name, &s)?.display());
        }
        McpCmd::Import { names } => {
            let all = riven::mcp::importable();
            for n in names {
                let (_, _, s) =
                    all.iter().find(|i| i.1 == n).with_context(|| format!("no server `{n}` found; see `riven mcp list`"))?;
                println!("{n}: added to {}", Config::append("mcp", &n, s)?.display());
            }
        }
    }
    Ok(())
}

async fn doctor(cfg: Config) -> Result<()> {
    println!("riven {}", env!("CARGO_PKG_VERSION"));
    println!("config  {}{}", Config::path().display(), if Config::path().exists() { "" } else { " (not created yet)" });
    println!("data    {}", riven::config::data_dir().display());
    let state = State::load();
    println!("\nproviders");
    let chosen = cfg.pick_provider(None, &state);
    let mut jobs = vec![];
    for id in cfg.provider_ids() {
        let p = cfg.provider(&id)?;
        let mine = cfg.providers.contains_key(&id);
        if p.api_key.is_none() && !mine && !riven::config::is_local(&p.base_url) {
            continue;
        }
        let c = Client::new(&id, p, String::new())?;
        jobs.push(async move {
            let r = tokio::time::timeout(std::time::Duration::from_secs(8), c.models()).await;
            (id, mine, r)
        });
    }
    for (id, mine, r) in futures_util::future::join_all(jobs).await {
        let mark = if chosen.as_deref() == Some(&id) { "*" } else { " " };
        match r {
            Ok(Ok(m)) => println!("{mark} {id:<12} ok, {} models", m.len()),
            Ok(Err(e)) if mine || chosen.as_deref() == Some(&id) || !e.to_string().contains("nothing is listening") => {
                println!("{mark} {id:<12} {}", plain(&e.to_string()))
            }
            Err(_) => println!("{mark} {id:<12} no answer in 8 seconds"),
            _ => {} // a local server that simply is not running
        }
    }
    if chosen.is_none() {
        println!("  none selected: set a key such as OPENAI_API_KEY, or pick one in the UI with /provider");
    }
    println!("\nengines");
    println!("  built-in     PE, ELF, Mach-O; x86, x64, arm64");
    let cwd = std::env::current_dir()?;
    let hub = Hub::start(&cfg.mcp, Places { cwd, target: None });
    hub.settle(std::time::Duration::from_secs(90)).await;
    for (n, s) in hub.status() {
        let s = match s {
            Status::Ready { tools, searched } => {
                format!("ok, {tools} tools{}", if searched { " (through mcp_search)" } else { "" })
            }
            Status::Failed(e) => format!("failed: {}", plain(&e)),
            Status::Disabled => "disabled".into(),
            Status::Starting => "still starting".into(),
        };
        println!("  {n:<12} {s}");
    }
    if cfg.mcp.is_empty() {
        println!("  no MCP engines; see `riven mcp list`");
    }
    hub.stop().await;
    Ok(())
}

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use riven::agent::{Agent, Decision, Event};
use riven::config::{Api, Approval, Config, McpServer, Provider, State};
use riven::llm::Client;
use riven::mcp::{Hub, Places, Status};
use riven::tools::{Tools, Workspace, native};
use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// An AI harness for reverse engineering.
#[derive(Parser)]
#[command(name = "riven", version, args_conflicts_with_subcommands = true)]
struct Cli {
    /// Binary to open
    target: Option<PathBuf>,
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
    /// Allow commands and file changes without asking
    #[arg(long)]
    yolo: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Ask one question without the UI; the answer goes to standard output
    Run {
        /// The question, or - to read it from standard input
        prompt: String,
        /// Binary to open first
        #[arg(short, long)]
        target: Option<PathBuf>,
        #[command(flatten)]
        model: ModelArgs,
    },
    /// Analyse a binary and print the overview; uses no model
    Analyze { target: PathBuf },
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
            let opts = riven::tui::Options {
                target: cli.target,
                provider: cli.model.provider,
                model: cli.model.model,
                yolo: cli.model.yolo,
                resume,
            };
            riven::tui::run(cfg, opts).await
        }
        Some(Command::Run { prompt, target, model }) => headless(cfg, prompt, target, model).await,
        Some(Command::Analyze { target }) => {
            let b = riven::re::Binary::open(&target)?;
            print!("{}", native::overview(&b));
            Ok(())
        }
        Some(Command::Tool { name, args, target }) => {
            let cwd = std::env::current_dir()?;
            let wants_mcp = !native::has(&name) && !riven::tools::system::has(&name);
            let servers = if wants_mcp { cfg.mcp.clone() } else { Default::default() };
            let mcp = Hub::start(&servers, Places { cwd: cwd.clone(), target: target.clone().map(|t| cwd.join(t)) });
            mcp.settle(std::time::Duration::from_secs(90)).await;
            let tools = Tools { ws: Arc::new(Workspace::default()), mcp, cwd };
            if let Some(t) = target {
                tools.ws.open(&t)?;
            }
            let out = tools.run(&name, riven::tools::parse_args(&args)?, &CancellationToken::new()).await;
            tools.mcp.stop().await;
            println!("{}", out.text);
            if out.ok { Ok(()) } else { std::process::exit(1) }
        }
        Some(Command::Models { provider }) => {
            let id = cfg.pick_provider(provider.as_deref(), &State::load()).context("no provider configured")?;
            let c = Client::new(&id, cfg.provider(&id)?, String::new())?;
            for m in c.models().await? {
                match m.context {
                    Some(n) => println!("{}\t{n}", m.id),
                    None => println!("{}", m.id),
                }
            }
            Ok(())
        }
        Some(Command::Provider(c)) => provider(cfg, c),
        Some(Command::Mcp(c)) => mcp(cfg, c),
        Some(Command::Doctor) => doctor(cfg).await,
    }
}

async fn headless(cfg: Config, prompt: String, target: Option<PathBuf>, m: ModelArgs) -> Result<()> {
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
    let window = riven::window(&client).await;
    let cwd = std::env::current_dir()?;
    let target = target.map(|t| cwd.join(t));
    let mcp = Hub::start(&cfg.mcp, Places { cwd: cwd.clone(), target: target.clone() });
    let tools = Arc::new(Tools { ws: Arc::new(Workspace::default()), mcp: mcp.clone(), cwd });
    if let Some(t) = &target {
        tools.ws.open(t)?;
    }
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (mut agent, shared) = Agent::new(&cfg, tools, tx);
    if m.yolo {
        *shared.approval.write().unwrap() = Approval::Auto;
    }
    agent.set_client(client, window);
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        c.cancel();
    });
    let job = tokio::spawn(async move { agent.turn(prompt, cancel).await });
    let mut failed = None;
    let mut out = std::io::stdout();
    while let Some(e) = rx.recv().await {
        match e {
            Event::Text(t) => {
                out.write_all(t.as_bytes())?;
                out.flush()?;
            }
            Event::MessageEnd => writeln!(out)?,
            Event::ToolStart { name, args, .. } => eprintln!("→ {name} {args}"),
            Event::ToolEnd { out, took, .. } if !out.ok => eprintln!("  failed in {took:.0?}: {}", out.text),
            Event::Approve { name, what, reply, .. } => {
                eprintln!("  refused {name} ({what}): pass --yolo to allow it");
                let _ = reply.send(Decision::No);
            }
            Event::Notice(n) => eprintln!("· {n}"),
            Event::TurnEnd { error, .. } => {
                failed = error;
                break;
            }
            _ => {}
        }
    }
    let _ = job.await;
    mcp.stop().await;
    match failed {
        Some(e) => bail!("{e}"),
        None => Ok(()),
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
                println!("{mark} {id:<12} {e}")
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
            Status::Failed(e) => format!("failed: {e}"),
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

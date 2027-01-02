//! The terminal interface.

pub mod app;
pub mod art;
pub mod editor;
pub mod files;
pub mod highlight;
pub mod inspector;
pub mod markdown;
pub mod overlay;
pub mod text;
pub mod theme;
pub mod transcript;

use crate::agent::Agent;
use crate::config::{Approval, Config, State};
use crate::llm::Msg;
use crate::mcp::{Hub, Places};
use crate::session::Meta;
use crate::tools::{Tools, Workspace};
use anyhow::Result;
use app::{App, Ui};
use crossterm::event::{self, Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::{execute, terminal};
use futures_util::StreamExt;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use std::io::{Write, stdout};
use std::path::PathBuf;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::unbounded_channel;

pub struct Options {
    pub targets: Vec<PathBuf>,
    pub project: Option<PathBuf>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub approval: Option<Approval>,
    pub resume: Option<(Meta, Vec<Msg>)>,
}

/// Shortest time between frames.
const FRAME: Duration = Duration::from_millis(16);
/// Time between frames when only an animation is running.
const TICK: Duration = Duration::from_millis(40);

pub async fn run(cfg: Config, o: Options) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let targets: Vec<PathBuf> = o.targets.iter().map(|t| cwd.join(t)).collect();
    let from_session = o.resume.as_ref().and_then(|r| r.0.target.clone());
    let hub = Hub::start(&cfg.mcp, Places { cwd: cwd.clone(), target: targets.first().cloned().or(from_session) });
    let tools = Arc::new(Tools { ws: Arc::new(Workspace::new(cwd.clone())), mcp: hub.clone() });
    let (atx, mut arx) = unbounded_channel();
    let (agent, shared) = Agent::new(&cfg, tools.clone(), atx);
    if let Some(p) = &o.project {
        tools.ws.set_project(p)?;
    }
    if let Some(a) = o.approval {
        *shared.approval.write().unwrap() = a;
    }
    let (cmd, crx) = unbounded_channel();
    tokio::spawn(agent.serve(crx));
    let (tx, mut rx) = unbounded_channel();
    let t = tx.clone();
    tokio::spawn(async move {
        while let Some(e) = arx.recv().await {
            if t.send(Ui::Agent(e)).is_err() {
                break;
            }
        }
    });
    let (t, mut w) = (tx.clone(), hub.watch());
    tokio::spawn(async move { while w.changed().await.is_ok() && t.send(Ui::Engines).is_ok() {} });

    let mouse = cfg.mouse;
    let mut app = App::new(cfg, State::load(), tools, shared, cmd, tx);
    app.connect(o.provider.as_deref(), o.model.as_deref());
    if let Some((m, v)) = o.resume {
        app.resume(m, v);
    }
    if !targets.is_empty() {
        app.open(targets);
    }

    let screen = Screen::enter(mouse)?;
    let r = events(&mut app, &mut rx).await;
    drop(screen);
    app.remember();
    crate::debug::finish();
    let _ = tokio::time::timeout(Duration::from_secs(1), hub.stop()).await;
    if let Some(id) = app.session_id() {
        println!("Continue this session with: riven --resume {id}");
    }
    r
}

/// Puts the terminal into full-screen mode, and back when dropped.
struct Screen;

impl Screen {
    fn enter(mouse: bool) -> Result<Screen> {
        terminal::enable_raw_mode()?;
        let s = Screen; // from here on, leaving restores the terminal
        execute!(stdout(), terminal::EnterAlternateScreen, event::EnableBracketedPaste, event::EnableFocusChange)?;
        if mouse {
            execute!(stdout(), event::EnableMouseCapture)?;
        }
        if cfg!(unix) && terminal::supports_keyboard_enhancement().unwrap_or(false) {
            let f = event::KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES;
            execute!(stdout(), event::PushKeyboardEnhancementFlags(f))?;
        }
        let ui = std::thread::current().id();
        let old = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |p| {
            if std::thread::current().id() == ui {
                restore();
                old(p);
            } else {
                // Caught and reported elsewhere; printing would tear the screen.
                let log = crate::config::data_dir().join("panic.log");
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(log) {
                    let _ = writeln!(f, "{p}\n{}", std::backtrace::Backtrace::force_capture());
                }
            }
        }));
        Ok(s)
    }
}

fn restore() {
    if cfg!(unix) {
        let _ = execute!(stdout(), event::PopKeyboardEnhancementFlags);
    }
    let _ = execute!(
        stdout(),
        event::DisableMouseCapture,
        event::DisableFocusChange,
        event::DisableBracketedPaste,
        terminal::LeaveAlternateScreen,
        crossterm::cursor::Show
    );
    let _ = terminal::disable_raw_mode();
}

impl Drop for Screen {
    fn drop(&mut self) {
        restore();
    }
}

async fn events(app: &mut App, rx: &mut tokio::sync::mpsc::UnboundedReceiver<Ui>) -> Result<()> {
    let mut term = Terminal::new(CrosstermBackend::new(std::io::BufWriter::with_capacity(1 << 16, stdout())))?;
    term.clear()?;
    let depth = theme::depth();
    let mut stream = EventStream::new();
    let mut clip = Clip::default();
    let mut last = Instant::now() - FRAME;
    let mut dirty = true;
    let mut title = String::new();
    let mut burst = Burst::default();
    while !app.quit {
        if dirty && last.elapsed() >= FRAME {
            execute!(stdout(), terminal::BeginSynchronizedUpdate)?;
            term.draw(|f| {
                app.draw(f);
                theme::reduce(f.buffer_mut(), depth);
            })?;
            execute!(stdout(), terminal::EndSynchronizedUpdate)?;
            last = Instant::now();
            dirty = false;
            if app.title() != title {
                title = app.title();
                execute!(stdout(), terminal::SetTitle(&title))?;
            }
            if std::mem::take(&mut app.bell) {
                stdout().write_all(b"\x07")?;
                stdout().flush()?;
            }
            // An empty string means a selection is waiting for the next frame.
            if app.clipboard.as_deref().is_some_and(|s| !s.is_empty()) {
                clip.set(app.clipboard.take().unwrap());
                dirty = true;
            }
        }
        let wait = match (dirty, app.animating()) {
            (true, _) => FRAME.saturating_sub(last.elapsed()),
            (_, true) => TICK.saturating_sub(last.elapsed()),
            _ => Duration::from_secs(3600),
        };
        let mut batch = vec![];
        tokio::select! {
            e = stream.next() => match e {
                Some(e) => batch.push(e?),
                None => return Ok(()), // the terminal is gone
            },
            Some(m) = rx.recv() => {
                app.on(m);
                dirty = true;
            }
            _ = tokio::time::sleep(wait) => dirty = true,
        }
        // Take everything that is ready, then draw once.
        while let Some(Some(e)) = ready(&mut stream).await {
            batch.push(e?);
        }
        for _ in 0..4096 {
            let Ok(m) = rx.try_recv() else { break };
            app.on(m);
            dirty = true;
        }
        if app.focused && batch.iter().any(|e| matches!(e, Event::Key(k) if k.kind == KeyEventKind::Press)) {
            crate::computer::mark_own_window();
        }
        dirty |= !batch.is_empty();
        burst.feed(app, batch);
    }
    Ok(())
}

/// The next event if there is one already. This must poll with the task's own
/// waker: the stream keeps the first waker it sees, so polling with a no-op one
/// (`now_or_never`) would leave an idle UI deaf to the next key.
async fn ready(s: &mut EventStream) -> Option<Option<std::io::Result<Event>>> {
    std::future::poll_fn(|cx| {
        Poll::Ready(match s.poll_next_unpin(cx) {
            Poll::Ready(e) => Some(e),
            Poll::Pending => None,
        })
    })
    .await
}

/// Terminals without bracketed paste, including the Windows console, deliver
/// pasted text as very fast key presses. Those must not submit at the first
/// line break.
#[derive(Default)]
struct Burst {
    run: usize,
    last: Option<Instant>,
}

impl Burst {
    fn feed(&mut self, app: &mut App, batch: Vec<Event>) {
        let mut text = String::new();
        let typed = |e: &Event| match e {
            Event::Key(KeyEvent { code: KeyCode::Char(c), modifiers: m, kind, .. })
                if *kind != KeyEventKind::Release
                    // AltGr reports Ctrl+Alt with the character it produces.
                    && m.contains(KeyModifiers::CONTROL) == m.contains(KeyModifiers::ALT) =>
            {
                Some(*c)
            }
            Event::Key(KeyEvent { code: KeyCode::Enter, modifiers: KeyModifiers::NONE, kind, .. })
                if *kind != KeyEventKind::Release =>
            {
                Some('\n')
            }
            _ => None,
        };
        let batch: Vec<Event> =
            batch.into_iter().filter(|e| !matches!(e, Event::Key(k) if k.kind == KeyEventKind::Release)).collect();
        if self.last.is_none_or(|t| t.elapsed() > Duration::from_millis(12)) {
            self.run = 0;
        }
        let mut i = 0;
        while i < batch.len() {
            let n = batch[i..].iter().map_while(typed).count();
            if n > 0 {
                self.last = Some(Instant::now());
            }
            self.run += n;
            if n > 0 && self.run >= 4 && app.takes_text() {
                text.clear();
                text.extend(batch[i..i + n].iter().filter_map(typed));
                app.paste_raw(&text);
                i += n;
                continue;
            }
            for e in &batch[i..i + n.max(1)] {
                match e {
                    Event::Key(k) => app.key(*k),
                    Event::Mouse(m) => app.mouse(*m),
                    Event::Paste(s) => app.paste(s),
                    Event::FocusGained => app.focused = true,
                    Event::FocusLost => app.focused = false,
                    Event::Resize(..) => {}
                }
            }
            i += n.max(1);
        }
    }
}

#[derive(Default)]
struct Clip {
    /// Kept alive because on X11 the owner has to serve the contents.
    board: Option<arboard::Clipboard>,
}

impl Clip {
    fn set(&mut self, s: String) {
        let remote = std::env::var_os("SSH_CONNECTION").is_some() || std::env::var_os("SSH_TTY").is_some();
        if !remote {
            if self.board.is_none() {
                self.board = arboard::Clipboard::new().ok();
            }
            if self.board.as_mut().is_some_and(|b| b.set_text(s.clone()).is_ok()) {
                return;
            }
        }
        // OSC 52 asks the terminal itself, which also works over SSH.
        let _ = write!(stdout(), "\x1b]52;c;{}\x07", base64(s.as_bytes()));
        let _ = stdout().flush();
    }
}

pub(crate) fn base64(d: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in d.chunks(3) {
        let v = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            o.push(if i <= c.len() { A[(v >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    o
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64_padding() {
        assert_eq!(["", "f", "fo", "foo"].map(|s| super::base64(s.as_bytes())), ["", "Zg==", "Zm8=", "Zm9v"]);
    }
}

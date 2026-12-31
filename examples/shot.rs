//! Draws Riven's interface to an SVG file, for the README and for checking
//! layout without a terminal:
//!
//!     cargo run --example shot -- out.svg [--size 150x44] [--theme rift]
//!         [--open file] [--session id] [--keys "tab 4 wait:500"] [--wait ms]

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::style::{Color, Modifier};
use riven::agent::Agent;
use riven::config::{Config, State};
use riven::mcp::{Hub, Places};
use riven::tools::{Tools, Workspace};
use riven::tui::app::App;
use std::fmt::Write;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::unbounded_channel;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    let size = get("--size").unwrap_or("150x44".into());
    let (w, h) = size.split_once('x').expect("--size WxH");
    let cfg = Config { theme: get("--theme"), motion: true, ..Config::load()? };
    let tools = Arc::new(Tools {
        ws: Arc::new(Workspace::new(std::env::current_dir()?)),
        mcp: Hub::start(&Default::default(), Places::default()),
    });
    let (atx, mut arx) = unbounded_channel();
    let (agent, shared) = Agent::new(&cfg, tools.clone(), atx);
    let (cmd, crx) = unbounded_channel();
    tokio::spawn(agent.serve(crx));
    let (tx, mut rx) = unbounded_channel();
    let mut app = App::new(cfg, State::default(), tools, shared, cmd, tx);
    app.connect(get("--provider").as_deref(), get("--model").as_deref());
    if let Some(p) = get("--open") {
        app.open(p.split(';').map(Into::into).collect(), None);
    }
    if let Some(id) = get("--session") {
        let (m, v) = riven::session::load(&id)?;
        app.resume(m, v);
    }
    let mut term = Terminal::new(TestBackend::new(w.parse()?, h.parse()?))?;
    let mut settle = async |app: &mut App, ms: u64| {
        let end = tokio::time::Instant::now() + Duration::from_millis(ms);
        loop {
            tokio::select! {
                Some(m) = rx.recv() => app.on(m),
                Some(e) = arx.recv() => app.on(riven::tui::app::Ui::Agent(e)),
                _ = tokio::time::sleep_until(end) => break,
            }
        }
    };
    settle(&mut app, get("--wait").and_then(|v| v.parse().ok()).unwrap_or(900)).await;
    term.draw(|f| app.draw(f))?;
    for k in get("--keys").unwrap_or_default().split_whitespace() {
        let (m, k) = match k.strip_prefix("ctrl+") {
            Some(r) => (KeyModifiers::CONTROL, r),
            None => (KeyModifiers::NONE, k),
        };
        if let Some(ms) = k.strip_prefix("wait:") {
            settle(&mut app, ms.parse()?).await;
            term.draw(|f| app.draw(f))?;
            continue;
        }
        let code = match k {
            "tab" => KeyCode::Tab,
            "enter" => KeyCode::Enter,
            "esc" => KeyCode::Esc,
            "down" => KeyCode::Down,
            "up" => KeyCode::Up,
            "pgup" => KeyCode::PageUp,
            "pgdn" => KeyCode::PageDown,
            "space" => KeyCode::Char(' '),
            k if k.chars().count() > 1 => {
                k.chars().for_each(|c| app.key(KeyEvent::from(KeyCode::Char(c))));
                term.draw(|f| app.draw(f))?;
                continue;
            }
            k => KeyCode::Char(k.chars().next().unwrap()),
        };
        app.key(KeyEvent::new(code, m));
        settle(&mut app, 30).await;
        term.draw(|f| app.draw(f))?;
    }
    settle(&mut app, 10).await;
    term.draw(|f| app.draw(f))?;
    std::fs::write(&args[0], svg(term.backend().buffer()))?;
    Ok(())
}

const CW: f32 = 8.4;
const CH: f32 = 18.0;

fn svg(b: &Buffer) -> String {
    let hex = |c: Color, d: &str| if let Color::Rgb(r, g, b) = c { format!("#{r:02x}{g:02x}{b:02x}") } else { d.into() };
    let (w, h) = (b.area.width as f32 * CW, b.area.height as f32 * CH);
    let base = hex(b[(0, b.area.height - 1)].bg, "#000");
    let mut o = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {w} {h}\" width=\"{w}\" height=\"{h}\"><style>text{{font:14px 'Cascadia Mono','JetBrains Mono',Consolas,Menlo,'DejaVu Sans Mono',monospace;white-space:pre}}.b{{font-weight:700}}.i{{font-style:italic}}</style><rect width=\"{w}\" height=\"{h}\" fill=\"{base}\"/>\n"
    );
    for y in 0..b.area.height {
        let top = y as f32 * CH;
        let mut x = 0;
        while x < b.area.width {
            let bg = b[(x, y)].bg;
            let n = (x..b.area.width).take_while(|i| b[(*i, y)].bg == bg).count() as u16;
            let col = hex(bg, &base);
            if col != base {
                let _ = write!(
                    o,
                    "<rect x=\"{:.1}\" y=\"{top}\" width=\"{:.1}\" height=\"{CH}\" fill=\"{col}\"/>",
                    x as f32 * CW,
                    n as f32 * CW + 0.3
                );
            }
            x += n;
        }
        for x in 0..b.area.width {
            let c = &b[(x, y)];
            let s = c.symbol();
            if s.trim().is_empty() {
                continue;
            }
            let (px, fg) = (x as f32 * CW, hex(c.fg, "#ddd"));
            // Block elements as shapes, so neighbours join without seams.
            let eighth = |n: f32| (0.0, CH * (1.0 - n / 8.0), CW + 0.3, CH * n / 8.0);
            let shape = match s.chars().next().unwrap() {
                '▀' => Some((0.0, 0.0, CW + 0.3, CH / 2.0)),
                '▔' => Some((0.0, 0.0, CW + 0.3, CH / 8.0)),
                '▌' => Some((0.0, 0.0, CW / 2.0, CH)),
                '▍' => Some((0.0, 0.0, CW * 0.375, CH)),
                '▎' => Some((0.0, 0.0, CW / 4.0, CH)),
                '▕' => Some((CW * 0.875, 0.0, CW / 8.0, CH)),
                ch @ '▁'..='█' => Some(eighth((ch as u32 - 0x2580) as f32)),
                '─' => Some((0.0, CH / 2.0 - 0.5, CW + 0.3, 1.0)),
                '━' => Some((0.0, CH / 2.0 - 1.0, CW + 0.3, 2.0)),
                '│' => Some((CW / 2.0 - 0.5, 0.0, 1.0, CH)),
                _ => None,
            };
            if let Some((dx, dy, sw, sh)) = shape {
                let _ = write!(
                    o,
                    "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{sw:.1}\" height=\"{sh:.1}\" fill=\"{fg}\"/>",
                    px + dx,
                    top + dy
                );
                continue;
            }
            let mut class = String::new();
            if c.modifier.contains(Modifier::BOLD) {
                class.push('b');
            }
            if c.modifier.contains(Modifier::ITALIC) {
                class.push_str(" i");
            }
            let class = if class.is_empty() { class } else { format!(" class=\"{}\"", class.trim()) };
            let s = s.replace('&', "&amp;").replace('<', "&lt;");
            let _ = write!(o, "<text x=\"{px:.1}\" y=\"{:.1}\" fill=\"{fg}\"{class}>{s}</text>", top + 13.5);
        }
        o.push('\n');
    }
    o.push_str("</svg>\n");
    o
}

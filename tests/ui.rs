//! Draws the interface in many states and sizes. The point is that no target,
//! message or window shape can make it panic or draw outside its area.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use riven::agent::{Agent, Event};
use riven::config::{Config, State};
use riven::mcp::{Hub, Places};
use riven::tools::{Output, Tools, Workspace};
use riven::tui::app::{App, Ui};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::unbounded_channel;

const HOSTILE: &str = "\x1b[2J\u{202e}evil\u{200b} 漢字 👩‍👩‍👧 `x` **b\n\n```c\nint a;\n| a | b |\n|--|--|\n| 1 |";

async fn app() -> App {
    static HOME: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    HOME.get_or_init(|| {
        let d = tempfile::tempdir().unwrap();
        unsafe { std::env::set_var("RIVEN_HOME", d.path()) };
        d
    });
    let tools = Arc::new(Tools {
        ws: Arc::new(Workspace::new(std::env::temp_dir())),
        mcp: Hub::start(&Default::default(), Places::default()),
    });
    let (atx, _) = unbounded_channel();
    let (_, shared) = Agent::new(&Config::default(), tools.clone(), atx);
    let (cmd, _) = unbounded_channel();
    let (tx, _) = unbounded_channel();
    App::new(Config::default(), State::default(), tools, shared, cmd, tx)
}

fn frame(a: &mut App, w: u16, h: u16) -> String {
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    t.draw(|f| a.draw(f)).unwrap();
    t.backend().buffer().content.iter().map(|c| c.symbol()).collect()
}

const SIZES: [(u16, u16); 9] = [(1, 1), (30, 10), (31, 11), (60, 12), (99, 24), (100, 14), (121, 33), (200, 60), (320, 90)];

fn key(a: &mut App, c: char) {
    a.key(KeyEvent::from(KeyCode::Char(c)));
}

#[tokio::test]
async fn every_state_at_every_size() {
    let mut a = app().await;
    for (w, h) in SIZES {
        frame(&mut a, w, h);
    }
    let b = a.tools.ws.open(&std::env::current_exe().unwrap()).unwrap();
    a.on(Ui::Opened(Ok(())));
    let f = b.an.functions[b.an.functions.len() / 2].addr;
    a.on(Ui::Agent(Event::Reasoning(HOSTILE.into())));
    a.on(Ui::Agent(Event::Text(HOSTILE.into())));
    a.on(Ui::Agent(Event::MessageEnd));
    for (i, name) in ["function", "zword__decompile", "mcp_call", "run_command"].into_iter().enumerate() {
        let args = json!({"target": HOSTILE, "command": HOSTILE, "name": "big__tool", "arguments": {"x": 1}});
        a.on(Ui::Agent(Event::ToolStart { id: i.to_string(), name: name.into(), args }));
        for (w, h) in SIZES {
            frame(&mut a, w, h);
        }
        let text = if i == 1 {
            json!({"pseudocode": "int f() {\n  return 1;\n}", "rows": [{"a": 1}, [2]]}).to_string()
        } else {
            HOSTILE.into()
        };
        let file = Some(b.img.path.clone());
        let diff = (i == 0).then(|| format!("src/a.rs  +1 -1\n@@ -1 +1 @@\n-{HOSTILE}\n+fn x() {{}}\n"));
        let out = Output { file, diff, text, ok: i != 2, touched: vec![(f, f + 64)], focus: Some(f), ..Default::default() };
        a.on(Ui::Agent(Event::ToolEnd { id: i.to_string(), out, took: Duration::from_millis(5) }));
    }
    a.key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL));
    for (w, h) in SIZES {
        frame(&mut a, w, h);
    }
    frame(&mut a, 160, 40);
    a.key(KeyEvent::from(KeyCode::Tab));
    assert!(a.side_focus);
    for tab in '1'..='7' {
        key(&mut a, tab);
        for k in [KeyCode::Down, KeyCode::PageDown, KeyCode::End, KeyCode::Up, KeyCode::Home] {
            a.key(KeyEvent::from(k));
            for (w, h) in &SIZES[3..] {
                // A narrow window hides the panel, which drops its focus.
                frame(&mut a, *w, *h);
            }
            a.side_focus = true;
        }
    }
    for (x, y) in (0..160).step_by(7).flat_map(|x| (0..40).step_by(3).map(move |y| (x, y))) {
        frame(&mut a, 160, 40);
        for kind in [MouseEventKind::Down(MouseButton::Left), MouseEventKind::Up(MouseButton::Left), MouseEventKind::ScrollDown] {
            a.mouse(MouseEvent { kind, column: x, row: y, modifiers: KeyModifiers::NONE });
        }
    }
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let what = "rm -rf x\n".repeat(80);
    a.on(Ui::Agent(Event::Approve { who: None, name: "run_command".into(), what, scope: "s".into(), reply: tx }));
    for (w, h) in SIZES {
        frame(&mut a, w, h);
    }
    assert!(frame(&mut a, 160, 40).contains("more lines to read first"));
    std::thread::sleep(Duration::from_millis(650));
    key(&mut a, 'y');
    assert!(rx.try_recv().is_err(), "a long command must be read to the end before it can be allowed");
}

#[tokio::test]
async fn approval_cards_say_what_is_being_allowed() {
    for (name, scope, want) in [
        ("rea__uninstall_adb_package", "rea__uninstall_adb_package", "Let rea run uninstall_adb_package?"),
        ("read_file", "read in /home/me/.ssh", "Read outside the workspace?"),
        ("computer", riven::computer::SEE, "Let Riven see your screen?"),
        ("computer", riven::computer::CONTROL, "Let Riven control your mouse and keyboard?"),
    ] {
        let mut a = app().await;
        let (tx, _rx) = tokio::sync::oneshot::channel();
        a.on(Ui::Agent(Event::Approve { who: None, name: name.into(), what: "{}".into(), scope: scope.into(), reply: tx }));
        let s = frame(&mut a, 160, 40);
        assert!(s.contains(want), "{s}");
    }
}

#[tokio::test]
async fn control_characters_never_reach_the_screen() {
    let mut a = app().await;
    a.on(Ui::Agent(Event::Text(HOSTILE.into())));
    a.on(Ui::Agent(Event::Notice(HOSTILE.into())));
    a.paste(HOSTILE);
    let s = frame(&mut a, 120, 40);
    assert!(!s.chars().any(|c| c.is_control() || c == '\u{202e}' || c == '\u{200b}'), "{s}");
}

#[tokio::test]
async fn long_sessions_stay_fast() {
    let mut a = app().await;
    let b = a.tools.ws.open(&std::env::current_exe().unwrap()).unwrap();
    a.on(Ui::Opened(Ok(())));
    drop(b);
    for i in 0..1500 {
        a.on(Ui::Agent(Event::Text(format!(
            "## Part {i}\n\nSome *text* with `code` at 0x140001000.\n\n```asm\n0x1000  mov eax, 1\n```\n"
        ))));
        a.on(Ui::Agent(Event::MessageEnd));
        a.on(Ui::Agent(Event::Notice("note".into())));
    }
    frame(&mut a, 180, 50);
    a.on(Ui::Agent(Event::Text("streaming ".repeat(200))));
    let mut term = Terminal::new(TestBackend::new(180, 50)).unwrap();
    let t = Instant::now();
    for _ in 0..50 {
        a.on(Ui::Agent(Event::Text("more ".into())));
        term.draw(|f| a.draw(f)).unwrap();
    }
    let per = t.elapsed() / 50;
    eprintln!("frame time with 3000 blocks: {per:?}");
    assert!(per < Duration::from_millis(16), "{per:?} per frame");
}

#[tokio::test]
async fn unrestricted_mode_needs_a_deliberate_yes() {
    let mut a = app().await;
    a.set_approval(riven::config::Approval::Unrestricted);
    assert!(frame(&mut a, 120, 40).contains("Turn off all approvals?"));
    key(&mut a, 'y');
    assert!(frame(&mut a, 120, 40).contains("Turn off all approvals?"), "a key pressed at once must not count");
    std::thread::sleep(Duration::from_millis(650));
    key(&mut a, 'y');
    let s = frame(&mut a, 120, 40);
    assert!(s.contains(" ! UNRESTRICTED ") && s.contains("The model can run any command"), "{s}");
    a.command("approval", "ask");
    assert!(!frame(&mut a, 120, 40).contains(" UNRESTRICTED "));
    // Declining leaves the safe mode on.
    a.command("approval", "unrestricted");
    a.key(KeyEvent::from(KeyCode::Esc));
    assert!(!frame(&mut a, 120, 40).contains(" UNRESTRICTED "));
}

#[tokio::test]
async fn the_files_view_switches_between_binaries_and_code() {
    let d = tempfile::tempdir().unwrap();
    let exe = std::env::current_exe().unwrap();
    for f in ["one.exe", "two.exe"] {
        std::fs::copy(&exe, d.path().join(f)).unwrap();
    }
    std::fs::create_dir(d.path().join("src")).unwrap();
    std::fs::write(d.path().join("src/main.rs"), "fn main() {\n    let x = 1;\n}\n").unwrap();
    let mut a = app().await;
    let ws = a.tools.ws.clone();
    ws.add_folder(d.path(), true).unwrap();
    a.on(Ui::Listing(ws.project_files(100)));
    a.command("files", "");
    assert!(frame(&mut a, 160, 40).contains("analysing"));
    ws.analyse(|| {});
    a.on(Ui::Analysed);
    for (w, h) in SIZES {
        frame(&mut a, w, h);
    }
    a.side_focus = true;
    let s = frame(&mut a, 160, 40);
    assert!(s.contains("Binaries  2") && s.contains("main.rs") && s.contains("src/"), "{s}");
    let first = if s.contains("▸ one.exe") { "two.exe" } else { "one.exe" };
    // Choose the other binary: it becomes the target.
    a.key(KeyEvent::from(if first == "two.exe" { KeyCode::Down } else { KeyCode::Up }));
    a.key(KeyEvent::from(KeyCode::Enter));
    assert_eq!(ws.current().unwrap().img.file_name(), first);
    assert!(frame(&mut a, 160, 40).contains(first));
    // Read the code.
    key(&mut a, '1');
    a.key(KeyEvent::from(KeyCode::End));
    a.key(KeyEvent::from(KeyCode::Enter));
    assert!(frame(&mut a, 160, 40).contains("let x = 1;"));
}

#[tokio::test]
async fn a_budget_is_set_and_shown() {
    let mut a = app().await;
    a.command("budget", "");
    a.command("budget", "2M");
    a.command("budget", "plenty");
    a.command("budget", "");
    let s = frame(&mut a, 160, 40);
    assert!(s.contains("no budget is set") && s.contains("0 of 2.0M new tokens used"), "{s}");
    a.command("budget", "off");
    assert!(frame(&mut a, 160, 40).contains("no budget any more"));
}

#[tokio::test]
async fn goals_are_set_shown_and_cleared() {
    let mut a = app().await;
    a.command("goal", "");
    assert_eq!(a.input.text, "/goal ");
    // Without a model the objective is kept in the message box.
    a.command("goal", "find the key");
    assert_eq!(a.input.text, "/goal find the key");
    a.key(KeyEvent::from(KeyCode::Esc));
    let mut g = riven::goal::Goal::new("find the \x1b[31mkey\nin the binary");
    g.update(&json!({"status": "working", "note": "n", "checklist": [{"item": "locate", "done": true}, {"item": "prove"}]}))
        .unwrap();
    a.set_goal(Some(g.clone()));
    let s = frame(&mut a, 140, 40);
    assert!(s.contains("◎ find the") && s.contains("1/2"), "{s}");
    a.command("goal", "");
    assert!(frame(&mut a, 140, 40).contains("prove"));
    let args = json!({"status": "working", "note": HOSTILE, "checklist": [{"item": HOSTILE, "done": true}, "plain", 3]});
    a.on(Ui::Agent(Event::ToolStart { id: "g".into(), name: "update_goal".into(), args }));
    a.on(Ui::Agent(Event::ToolEnd { id: "g".into(), out: Output::text("noted; 1 of 2 items done"), took: Duration::ZERO }));
    for status in ["blocked", "working"] {
        g.update(&json!({"status": status, "note": HOSTILE})).unwrap();
        a.set_goal(Some(g.clone()));
        a.on(Ui::Agent(Event::Goal(g.clone())));
        for (w, h) in SIZES {
            let s = frame(&mut a, w, h);
            assert!(!s.chars().any(|c| c.is_control()));
        }
    }
    a.command("goal", "pause");
    assert!(frame(&mut a, 140, 40).contains("paused, /goal resume"));
    a.command("goal", "clear");
    assert!(!frame(&mut a, 140, 40).contains("◎ find the"));
}

#[tokio::test]
async fn the_context_size_follows_the_model() {
    use riven::config::Provider;
    use riven::llm::ModelInfo;
    let mut a = app().await;
    // Nothing listens there, like a proxy that does not report sizes.
    let p = |context| Provider { base_url: "http://127.0.0.1:9/v1".into(), context, ..Default::default() };
    a.cfg.providers.insert("proxy".into(), p(None));
    a.cfg.providers.insert("fixed".into(), p(Some(64_000)));
    let shown = |a: &mut App, want: &str| {
        let used = Event::Usage { total: Default::default(), context: 1000, window: 5 };
        a.on(Ui::Agent(used)); // from before the switch, so its window is old
        let s = frame(a, 160, 40);
        assert!(s.contains(&format!("% of {want}")), "{want}: {s}");
    };
    a.connect(Some("proxy"), Some("claude-opus-5-6"));
    shown(&mut a, "1.0M");
    a.command("model", "claude-haiku-4-5");
    shown(&mut a, "144k");
    a.command("model", "home-made");
    shown(&mut a, "128k");
    // A guess is admitted, once the provider's list says nothing either.
    let list = |id: &str, context| Ui::Models("proxy".into(), Ok(vec![ModelInfo { id: id.into(), context }]));
    let admits = |a: &mut App| frame(a, 200, 60).matches("nobody says how much home-made can hold").count();
    assert_eq!(admits(&mut a), 0);
    a.on(list("home-made", None));
    a.on(list("home-made", None));
    assert_eq!(admits(&mut a), 1);
    // What the provider says counts more, also when it comes late.
    a.on(Ui::Models("proxy".into(), Ok(vec![ModelInfo { id: "home-made".into(), context: Some(32_000) }])));
    shown(&mut a, "32.0k");
    a.command("context", "50k");
    shown(&mut a, "50.0k");
    a.command("model", "claude-opus-5-6");
    shown(&mut a, "1.0M");
    a.command("model", "home-made");
    shown(&mut a, "50.0k");
    a.command("context", "nonsense");
    a.command("context", "auto");
    shown(&mut a, "32.0k");
    a.connect(Some("fixed"), Some("claude-opus-5-6"));
    shown(&mut a, "64.0k");
}

#[tokio::test]
async fn a_resumed_session_keeps_the_chosen_project_folder() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().to_path_buf();
    for chosen in [false, true] {
        let mut a = app().await;
        // The folder Riven was started in, chosen with /project or not.
        let meta = riven::session::Meta {
            project: Some(dir.clone()),
            project_chosen: chosen,
            ..riven::session::Meta::new(dir.display().to_string())
        };
        a.resume(meta, vec![]);
        assert_eq!(a.tools.ws.has_project(), chosen);
    }
}

#[tokio::test]
async fn a_swarm_shows_what_each_worker_does() {
    use riven::swarm::{Status, Worker};
    let mut a = app().await;
    a.command("swarm", "");
    assert_eq!(a.input.text, "/swarm ");
    a.key(KeyEvent::from(KeyCode::Esc));
    let args = json!({"brief": "name everything", "functions": {}});
    a.on(Ui::Agent(Event::ToolStart { id: "s".into(), name: "swarm".into(), args }));
    let w = |name: &str, status, doing: &str| Worker { name: name.into(), status, doing: doing.into(), calls: 3 };
    let workers = vec![
        w("batch 1", Status::Done, "named 12"),
        w("batch 2", Status::Working, "function 0x1400"),
        w(HOSTILE, Status::Stopped, HOSTILE),
        w("batch 4", Status::Waiting, ""),
    ];
    a.on(Ui::Agent(Event::Swarm { id: "s".into(), workers }));
    let s = frame(&mut a, 160, 40);
    for want in ["name everything", "batch 1", "named 12", "function 0x1400", "1 waiting"] {
        assert!(s.contains(want), "{want}: {s}");
    }
    for (w, h) in SIZES {
        assert!(!frame(&mut a, w, h).chars().any(|c| c.is_control()));
    }
    let (tx, _rx) = tokio::sync::oneshot::channel();
    let who = Some("batch 2".to_string());
    a.on(Ui::Agent(Event::Approve { who, name: "run_command".into(), what: "x".into(), scope: "s".into(), reply: tx }));
    assert!(frame(&mut a, 160, 40).contains("Run this command?  (worker batch 2)"));
    let out = Output::text("2 of 4 workers finished");
    a.on(Ui::Agent(Event::ToolEnd { id: "s".into(), out, took: Duration::from_secs(9) }));
    assert!(frame(&mut a, 160, 40).contains("2 of 4 workers finished"));
}

#[tokio::test]
async fn images_are_added_to_the_message() {
    use riven::picture::{Pasted, from_file, keep};
    let mut a = app().await;
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("my shot.PNG");
    image::RgbImage::from_pixel(30, 20, image::Rgb([1, 2, 3])).save_with_format(&f, image::ImageFormat::Png).unwrap();
    // Dropping the file types its path. It is read, not opened as a binary.
    for drop_it in [true, false] {
        a.input.set("");
        if drop_it {
            a.paste(&format!("\"{}\"", f.display()));
        } else {
            a.paste_raw(&f.display().to_string());
            a.submit();
        }
        assert_eq!(a.input.text, "");
        assert!(a.talk.items.is_empty() && a.tools.ws.entries().is_empty());
        // Nothing can be sent while the image is still on its way.
        a.input.set("what is this?");
        a.submit();
        assert_eq!(a.input.text, "what is this?");
        a.on(Ui::Pasted(from_file(&f).map(|m| vec![Pasted::Image(m)]).map_err(|e| e.to_string())));
    }
    assert!(a.input.text.starts_with("what is this? [image ") && a.input.text.ends_with(" 30x20] "), "{}", a.input.text);
    a.on(Ui::Agent(Event::Steered(a.input.text.clone())));
    assert!(frame(&mut a, 120, 40).contains("what is this? [image 30x20]"));
    a.key(KeyEvent::from(KeyCode::Backspace));
    a.key(KeyEvent::from(KeyCode::Backspace));
    assert_eq!(a.input.text, "what is this? ", "the image goes as a whole");
    a.on(Ui::Pasted(Err("there is no image on the clipboard".into())));
    assert!(frame(&mut a, 160, 40).contains("there is no image"));
    std::fs::write(&f, "not an image").unwrap();
    assert!(from_file(&f).is_err());
    assert!(keep(image::RgbImage::new(0, 0).into()).is_err());
    // An ordinary path in a paste stays text.
    a.input.set("");
    a.paste(&d.path().display().to_string());
    assert_eq!(a.input.text, d.path().display().to_string());
}

#[tokio::test]
async fn using_the_computer_reads_like_a_sentence() {
    let mut a = app().await;
    a.command("computer", "");
    assert_eq!(a.input.text, if cfg!(windows) { "/computer " } else { "" });
    let args = json!({"action": "click", "x": 640, "y": 300});
    a.on(Ui::Agent(Event::ToolStart { id: "c".into(), name: "computer".into(), args }));
    let out = Output::text("in front: \"Untitled - Notepad\"\n[image 0123456789ab 1568x882]");
    a.on(Ui::Agent(Event::ToolEnd { id: "c".into(), out, took: Duration::from_secs(1) }));
    let s = frame(&mut a, 160, 40);
    assert!(s.contains("Clicking at 640, 300") && s.contains("Untitled - Notepad"), "{s}");
    a.key(KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL));
    let s = frame(&mut a, 160, 40);
    assert!(s.contains("[image 1568x882]") && !s.contains("0123456789ab"), "{s}");
}

//! The real program in a real pseudo-terminal, talking to a scripted provider.

use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Serves `/models` and one scripted chat reply after another.
fn provider(replies: Vec<Vec<Value>>) -> (String, Arc<Mutex<Vec<Value>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1", l.local_addr().unwrap());
    let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        let mut replies = replies.into_iter();
        for c in l.incoming() {
            let mut c = c.unwrap();
            let mut buf = vec![];
            let (head, body) = loop {
                let mut b = [0u8; 65536];
                let n = c.read(&mut b).unwrap_or(0);
                if n == 0 {
                    break (String::new(), vec![]);
                }
                buf.extend_from_slice(&b[..n]);
                let Some(h) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let head = String::from_utf8_lossy(&buf[..h]).to_lowercase();
                let len = head.lines().find_map(|l| l.strip_prefix("content-length: ")).map_or(0, |v| v.parse().unwrap());
                if buf.len() >= h + 4 + len {
                    break (head, buf[h + 4..].to_vec());
                }
            };
            let mut o = String::from("HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-type: ");
            if head.starts_with("get") {
                o.push_str("application/json\r\n\r\n{\"data\":[{\"id\":\"m1\",\"context_length\":50000}]}");
            } else {
                log.lock().unwrap().push(serde_json::from_slice(&body).unwrap_or(Value::Null));
                o.push_str("text/event-stream\r\n\r\n");
                for d in replies.next().unwrap_or_default() {
                    o.push_str(&format!("data: {}\n\n", json!({"choices": [{"delta": d}]})));
                }
                o.push_str("data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n");
            }
            let _ = c.write_all(o.as_bytes());
        }
    });
    (url, seen)
}

fn nz(n: u16) -> std::num::NonZero<u16> {
    std::num::NonZero::new(n).unwrap()
}

struct Term {
    screen: Arc<Mutex<vt100::Parser>>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
    master: Box<dyn portable_pty::MasterPty + Send>,
    _home: tempfile::TempDir,
}

impl Term {
    fn start(url: &str, args: &[&str]) -> Term {
        let home = tempfile::tempdir().unwrap();
        let cfg = format!("provider = \"mock\"\n[providers.mock]\nbase_url = \"{url}\"\nmodel = \"m1\"\n");
        std::fs::write(home.path().join("config.toml"), cfg).unwrap();
        let size = PtySize { rows: 40, cols: 140, pixel_width: 0, pixel_height: 0 };
        let pty = native_pty_system().openpty(size).unwrap();
        let mut c = CommandBuilder::new(env!("CARGO_BIN_EXE_riven"));
        c.args(args);
        c.env("RIVEN_HOME", home.path());
        c.env("TERM", "xterm-256color");
        c.env("COLORTERM", "truecolor");
        c.cwd(home.path());
        let child = pty.slave.spawn_command(c).unwrap();
        drop(pty.slave);
        let screen = Arc::new(Mutex::new(vt100::Parser::new(nz(40), nz(140), 0)));
        let writer = Arc::new(Mutex::new(pty.master.take_writer().unwrap()));
        let mut r = pty.master.try_clone_reader().unwrap();
        let (s, w) = (screen.clone(), writer.clone());
        std::thread::spawn(move || {
            let mut b = [0u8; 65536];
            while let Ok(n @ 1..) = r.read(&mut b) {
                // ConPTY asks where the cursor is before it shows anything.
                if b[..n].windows(4).any(|x| x == b"\x1b[6n") {
                    let _ = w.lock().unwrap().write_all(b"\x1b[1;1R");
                }
                s.lock().unwrap().process(&b[..n]);
            }
        });
        Term { screen, writer, child, master: pty.master, _home: home }
    }

    fn text(&self) -> String {
        self.screen.lock().unwrap().screen().contents()
    }

    #[track_caller]
    fn wait(&self, what: &str) {
        let end = Instant::now() + Duration::from_secs(20);
        while !self.text().contains(what) {
            assert!(Instant::now() < end, "`{what}` never appeared:\n{}", self.text());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn raw(&self, s: &str) {
        self.writer.lock().unwrap().write_all(s.as_bytes()).unwrap();
    }

    /// Type like a person, so it is not taken for a paste.
    fn keys(&self, s: &str) {
        for c in s.chars() {
            self.raw(&c.to_string());
            std::thread::sleep(Duration::from_millis(35));
        }
    }

    fn quit(mut self) {
        self.raw("\x03");
        std::thread::sleep(Duration::from_millis(150));
        self.raw("\x03");
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                assert!(s.success(), "exit status {s:?}");
                return;
            }
            assert!(Instant::now() < end, "did not quit:\n{}", self.text());
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn call(name: &str, args: Value) -> Value {
    json!({"tool_calls": [{"index": 0, "id": name, "function": {"name": name, "arguments": args.to_string()}}]})
}

#[test]
fn a_whole_session() {
    let (url, seen) = provider(vec![
        vec![call("function", json!({"target": "entry"}))],
        vec![call("run_command", json!({"command": "echo approved-output"}))],
        vec![json!({"content": "All **done** here."})],
    ]);
    let exe = env!("CARGO_BIN_EXE_riven");
    let t = Term::start(&url, &[exe]);
    t.wait("functions");
    t.wait("Sections");
    t.wait("m1");
    t.keys("look at it\r");
    t.wait("Run this command?");
    t.wait("echo approved-output");
    std::thread::sleep(Duration::from_millis(800));
    t.keys("y");
    t.wait("All done here.");
    t.wait("exit code 0");
    // The inspector followed the agent to the function it read.
    t.wait("callers");
    // Browse: functions, filter, open.
    // What the start of this program is called depends on the symbols it has.
    let start = if cfg!(windows) {
        "entry"
    } else if cfg!(target_os = "macos") {
        "main"
    } else {
        "_start"
    };
    t.keys(&format!("\t3/{start}\r\r"));
    t.wait(&format!("{start}  "));
    t.keys("\t");
    // Resizing must not lose anything.
    t.master.resize(PtySize { rows: 30, cols: 90, pixel_width: 0, pixel_height: 0 }).unwrap();
    t.screen.lock().unwrap().screen_mut().set_size(nz(30), nz(90));
    std::thread::sleep(Duration::from_millis(400));
    t.wait("All done here.");
    let n = seen.lock().unwrap().len();
    assert_eq!(n, 3);
    t.quit();
}

#[test]
fn pasted_lines_do_not_submit() {
    let (url, seen) = provider(vec![vec![json!({"content": "got it"})]]);
    let t = Term::start(&url, &[]);
    t.wait("Drop a file here");
    t.raw("first line\rsecond line\rthird");
    t.wait("third");
    std::thread::sleep(Duration::from_millis(300));
    assert!(seen.lock().unwrap().is_empty(), "submitted too early:\n{}", t.text());
    t.keys("\r");
    t.wait("got it");
    let sent = seen.lock().unwrap()[0]["messages"][1]["content"].as_str().unwrap().to_string();
    assert_eq!(sent, "first line\nsecond line\nthird");
    t.quit();
}

#[test]
fn typing_does_not_answer_an_approval() {
    let (url, _) =
        provider(vec![vec![call("run_command", json!({"command": "echo no"}))], vec![json!({"content": "ok, skipped"})]]);
    let t = Term::start(&url, &[]);
    t.wait("Drop a file here");
    t.keys("go\r");
    t.wait("Run this command?");
    std::thread::sleep(Duration::from_millis(700));
    // The first key after a pause counts, so start with one that means nothing.
    t.keys("today anyway");
    assert!(t.text().contains("Run this command?"), "{}", t.text());
    t.keys("\x1b");
    t.wait("ok, skipped");
    t.quit();
}

/// Programs can write to the console itself, past redirected output. That must
/// not land on top of the interface.
#[cfg(windows)]
#[test]
fn commands_cannot_draw_over_the_screen() {
    // The names are put together at run time, so the card does not show them.
    let cmd =
        "Write-Progress -Activity ('BLUE'+'BAR') -Status 'x'; cmd /c ('echo CON'+'LEAK > CON'); Start-Sleep 2; 'fin'+'ished'";
    let (url, seen) = provider(vec![vec![call("run_command", json!({"command": cmd}))], vec![json!({"content": "all quiet"})]]);
    let t = Term::start(&url, &[]);
    t.wait("Drop a file here");
    t.keys("go\r");
    t.wait("Run this command?");
    std::thread::sleep(Duration::from_millis(800));
    t.keys("y");
    let end = Instant::now() + Duration::from_secs(20);
    while !t.text().contains("all quiet") {
        let s = t.text();
        assert!(!s.contains("BLUEBAR") && !s.contains("CONLEAK"), "drawn over the interface:\n{s}");
        assert!(Instant::now() < end, "never finished:\n{s}");
        std::thread::sleep(Duration::from_millis(20));
    }
    // The real output still arrives.
    let result = seen.lock().unwrap()[1]["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap().to_string();
    assert!(result.contains("finished") && result.contains("exit code 0"), "{result}");
    t.quit();
}

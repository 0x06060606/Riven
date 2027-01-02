//! The whole loop against a scripted provider: real HTTP, real tools.

use riven::agent::{Agent, Cmd, Decision, Event, Shared};
use riven::config::{Api, Approval, Config, McpServer, Provider};
use riven::llm::{Client, Msg};
use riven::mcp::{Hub, Places};
use riven::tools::{Tools, Workspace};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio_util::sync::CancellationToken;

fn home() {
    static H: OnceLock<tempfile::TempDir> = OnceLock::new();
    H.get_or_init(|| {
        let d = tempfile::tempdir().unwrap();
        unsafe { std::env::set_var("RIVEN_HOME", d.path()) };
        d
    });
}

enum Step {
    /// Server-sent events, then close.
    Sse(Vec<Value>),
    /// Events, then keep the connection open.
    Hang(Vec<Value>),
    Http(u16, Value),
    /// Events, then the connection is lost.
    Drop(Vec<Value>),
}

struct Mock {
    url: String,
    seen: Arc<Mutex<Vec<Value>>>,
}

async fn mock(steps: Vec<Step>) -> Mock {
    home();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", l.local_addr().unwrap());
    let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
    let log = seen.clone();
    tokio::spawn(async move {
        for s in steps {
            let (mut c, _) = l.accept().await.unwrap();
            let mut buf = Vec::new();
            let body = loop {
                let mut b = [0u8; 65536];
                let n = c.read(&mut b).await.unwrap();
                buf.extend_from_slice(&b[..n]);
                let Some(h) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let head = String::from_utf8_lossy(&buf[..h]).to_lowercase();
                let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length: ")).map_or(0, |v| v.parse().unwrap());
                if buf.len() >= h + 4 + len {
                    break buf[h + 4..].to_vec();
                }
            };
            log.lock().unwrap().push(serde_json::from_slice(&body).unwrap_or(Value::Null));
            let head = |st: u16, ty: &str| {
                format!("HTTP/1.1 {st} X\r\ncontent-type: {ty}\r\nretry-after: 0\r\nconnection: close\r\n\r\n")
            };
            match s {
                Step::Http(st, v) => {
                    c.write_all(format!("{}{v}", head(st, "application/json")).as_bytes()).await.unwrap();
                }
                Step::Drop(ev) => {
                    let mut o = head(200, "text/event-stream").replace("retry-after", "content-length: 99999\r\nretry-after");
                    ev.iter().for_each(|e| o.push_str(&format!("data: {e}\n\n")));
                    c.write_all(o.as_bytes()).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Step::Sse(ev) | Step::Hang(ev) if ev.is_empty() => drop(ev),
                Step::Sse(ev) => {
                    let mut o = head(200, "text/event-stream");
                    ev.iter().for_each(|e| o.push_str(&format!("data: {e}\n\n")));
                    o.push_str("data: [DONE]\n\n");
                    c.write_all(o.as_bytes()).await.unwrap();
                }
                Step::Hang(ev) => {
                    let mut o = head(200, "text/event-stream");
                    ev.iter().for_each(|e| o.push_str(&format!("data: {e}\n\n")));
                    c.write_all(o.as_bytes()).await.unwrap();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        drop(c);
                    });
                    continue;
                }
            }
            let _ = c.shutdown().await;
        }
    });
    Mock { url, seen }
}

fn text(s: &str) -> Step {
    Step::Sse(vec![
        json!({"choices": [{"delta": {"content": s}}]}),
        json!({"choices": [{"delta": {}, "finish_reason": "stop"}]}),
        json!({"choices": [], "usage": {"prompt_tokens": 100, "completion_tokens": 10}}),
    ])
}

fn calls(c: &[(&str, Value)]) -> Step {
    let t: Vec<Value> = c
        .iter()
        .enumerate()
        .map(|(i, (n, a))| json!({"index": i, "id": format!("c{i}"), "type": "function", "function": {"name": n, "arguments": a.to_string()}}))
        .collect();
    Step::Sse(vec![
        json!({"choices": [{"delta": {"tool_calls": t}}]}),
        json!({"choices": [{"delta": {}, "finish_reason": "tool_calls"}]}),
    ])
}

struct Rig {
    cmd: UnboundedSender<Cmd>,
    ev: UnboundedReceiver<Event>,
    shared: Shared,
    tools: Arc<Tools>,
}

async fn rig(m: &Mock, window: usize, mcp: BTreeMap<String, McpServer>, api: Api) -> Rig {
    rig_with(Config::default(), m, window, mcp, api).await
}

async fn rig_with(cfg: Config, m: &Mock, window: usize, mcp: BTreeMap<String, McpServer>, api: Api) -> Rig {
    let hub = Hub::start(&mcp, Places { cwd: std::env::temp_dir(), target: None });
    let tools = Arc::new(Tools { ws: Arc::new(Workspace::new(std::env::temp_dir())), mcp: hub });
    let (tx, ev) = unbounded_channel();
    let (mut a, shared) = Agent::new(&cfg, tools.clone(), tx);
    let p = Provider { base_url: m.url.clone(), api, ..Default::default() };
    a.set_client(Arc::new(Client::new("mock", p, "claude-opus-5-6".into()).unwrap()), window);
    let (cmd, rx) = unbounded_channel();
    tokio::spawn(a.serve(rx));
    Rig { cmd, ev, shared, tools }
}

impl Rig {
    /// Submit and collect events to the end of the turn.
    async fn turn(&mut self, s: &str, decide: fn() -> Decision) -> Vec<Event> {
        self.cmd.send(Cmd::Submit(s.into(), CancellationToken::new())).unwrap_or_else(|_| panic!("agent gone"));
        self.drain(decide).await
    }
    async fn drain(&mut self, decide: fn() -> Decision) -> Vec<Event> {
        let mut out = vec![];
        loop {
            let e = tokio::time::timeout(Duration::from_secs(20), self.ev.recv()).await.expect("stuck").unwrap();
            match e {
                Event::Approve { reply, .. } => drop(reply.send(decide())),
                Event::TurnEnd { .. } => {
                    out.push(e);
                    return out;
                }
                e => out.push(e),
            }
        }
    }
}

fn said(ev: &[Event]) -> String {
    ev.iter().filter_map(|e| if let Event::Text(t) = e { Some(t.as_str()) } else { None }).collect()
}

fn error(ev: &[Event]) -> Option<String> {
    let Some(Event::TurnEnd { error, .. }) = ev.last() else { panic!() };
    error.clone()
}

#[tokio::test]
async fn investigates_a_real_binary() {
    let exe = std::env::current_exe().unwrap();
    let m = mock(vec![
        calls(&[("open_target", json!({"path": exe}))]),
        calls(&[
            ("functions", json!({"limit": 5})),
            ("strings", json!({"filter": "riven", "limit": 3})),
            ("nonsense", json!({})),
        ]),
        text("Done: 0x1000."),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    let ev = r.turn("what is this?", || Decision::No).await;
    assert_eq!(error(&ev), None);
    assert_eq!(said(&ev), "Done: 0x1000.");
    assert!(r.tools.ws.current().unwrap().an.functions.len() > 100);
    let seen = m.seen.lock().unwrap();
    let last = seen[2]["messages"].as_array().unwrap();
    let results: Vec<&Value> = last.iter().filter(|m| m["role"] == "tool").collect();
    assert_eq!(results.len(), 4);
    assert!(results[0]["content"].as_str().unwrap().contains("sections"));
    assert_eq!(results[1]["tool_call_id"], "c0");
    assert!(results[3]["content"].as_str().unwrap().contains("no tool named"));
}

#[tokio::test]
async fn retries_then_succeeds() {
    let m = mock(vec![
        Step::Http(429, json!({"error": {"message": "slow down"}})),
        Step::Http(400, json!({"error": {"message": "unknown field stream_options"}})),
        Step::Sse(vec![json!({"choices": [{"delta": {}}]})]), // cut off before any output
        text("ok"),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    let ev = r.turn("hi", || Decision::No).await;
    assert_eq!((error(&ev), said(&ev).as_str()), (None, "ok"));
    let seen = m.seen.lock().unwrap();
    assert!(seen[1].get("stream_options").is_some() && seen[2].get("stream_options").is_none());
}

#[tokio::test]
async fn a_reply_that_breaks_off_is_asked_for_again() {
    let half = || Step::Drop(vec![json!({"choices": [{"delta": {"content": "half"}}]})]);
    let m = mock(vec![half(), text("whole"), text("next")]).await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.set_goal("a long job");
    r.shared.goal.lock().unwrap().as_mut().unwrap().status = riven::goal::Status::Paused;
    let ev = r.turn("go", || Decision::No).await;
    assert_eq!(error(&ev), None);
    let at = ev.iter().position(|e| matches!(e, Event::Discard)).expect("the half reply is taken back");
    assert_eq!((said(&ev[..at]).as_str(), said(&ev[at..]).as_str()), ("half", "whole"));
    r.turn("on", || Decision::No).await;
    assert!(!m.seen.lock().unwrap()[2].to_string().contains("half"), "it must not stay in the history");
}

#[tokio::test]
async fn a_goal_outlasts_a_provider_that_is_down() {
    let down = || Step::Http(503, json!({"error": {"message": "down"}}));
    // One more failure than the client itself puts up with.
    let mut steps: Vec<Step> = (0..5).map(|_| down()).collect();
    steps.extend([calls(&[goal("blocked", "need input", json!([]))]), text("ok")]);
    let m = mock(steps).await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.set_goal("a long job");
    let ev = r.turn("go", || Decision::No).await;
    assert_eq!((error(&ev), r.status()), (None, riven::goal::Status::Blocked));
}

#[tokio::test]
async fn a_cyber_refusal_falls_back_to_opus_4_8() {
    let m = mock(vec![
        Step::Http(400, json!({"error": {"message": "claude refusal (cyber): Cyber safeguards flagged this message"}})),
        text("answered"),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    let ev = r.turn("inspect it", || Decision::No).await;
    assert_eq!((error(&ev), said(&ev).as_str()), (None, "answered"));
    let seen = m.seen.lock().unwrap();
    assert_eq!(seen[1]["model"], "claude-opus-4-8");
    assert!(ev.iter().any(|e| matches!(e, Event::Notice(n) if n.contains("Trying claude-opus-4-8"))));
}

#[tokio::test]
async fn a_partial_reply_is_replaced_when_the_safeguard_fires() {
    let m = mock(vec![
        Step::Sse(vec![
            json!({"choices": [{"delta": {"content": "old part"}}]}),
            json!({"error": {"message": "claude refusal (cyber): Cyber safeguards flagged this message"}}),
        ]),
        text("new answer"),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    let ev = r.turn("inspect it", || Decision::No).await;
    let at = ev.iter().position(|e| matches!(e, Event::Discard)).expect("partial text was taken back");
    assert_eq!((error(&ev), said(&ev[at..]).as_str()), (None, "new answer"));
    assert_eq!(m.seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_content_filter_also_uses_the_fallback() {
    let m = mock(vec![Step::Sse(vec![json!({"choices": [{"delta": {}, "finish_reason": "content_filter"}]})]), text("answered")])
        .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    let ev = r.turn("inspect it", || Decision::No).await;
    assert_eq!((error(&ev), said(&ev).as_str()), (None, "answered"));
    assert_eq!(m.seen.lock().unwrap()[1]["model"], "claude-opus-4-8");
}

#[tokio::test]
async fn a_content_filter_can_be_the_end_of_the_reply() {
    let m = mock(vec![Step::Sse(vec![
        json!({"choices": [{"delta": {"content": "a harmless limitation"}, "finish_reason": "content_filter"}]}),
    ])])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    let ev = r.turn("inspect it", || Decision::No).await;
    assert_eq!((error(&ev), said(&ev).as_str()), (None, "a harmless limitation"));
    assert_eq!(m.seen.lock().unwrap().len(), 1, "it must not replace an answer merely because a filter ended it");
}

#[tokio::test]
async fn fatal_errors_are_explained_once() {
    let m = mock(vec![Step::Http(401, json!({"error": {"message": "bad key"}}))]).await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    let e = error(&r.turn("hi", || Decision::No).await).unwrap();
    assert!(e.contains("bad key") && e.contains("API key"), "{e}");
}

#[tokio::test]
async fn cancel_keeps_partial_text_and_a_valid_history() {
    let m = mock(vec![Step::Hang(vec![json!({"choices": [{"delta": {"content": "partial"}}]})]), text("again")]).await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    let cancel = CancellationToken::new();
    r.cmd.send(Cmd::Submit("go".into(), cancel.clone())).ok().unwrap();
    while !matches!(r.ev.recv().await.unwrap(), Event::Text(_)) {}
    cancel.cancel();
    let ev = r.drain(|| Decision::No).await;
    assert!(matches!(ev.last(), Some(Event::TurnEnd { cancelled: true, error: None })));
    assert_eq!(said(&r.turn("go on", || Decision::No).await), "again");
    let seen = m.seen.lock().unwrap();
    let roles: Vec<&str> = seen[1]["messages"].as_array().unwrap().iter().map(|m| m["role"].as_str().unwrap()).collect();
    assert_eq!(roles, ["system", "user", "assistant", "user"]);
}

#[tokio::test]
async fn nothing_runs_without_approval() {
    let f = std::env::temp_dir().join(format!("riven-approval-{}", std::process::id()));
    let write = || calls(&[("write_file", json!({"path": f, "content": "x"}))]);
    let m = mock(vec![write(), text("a"), write(), text("b"), write(), text("c"), write(), text("d")]).await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.turn("1", || Decision::No).await;
    assert!(!f.exists());
    *r.shared.approval.write().unwrap() = Approval::Readonly;
    r.turn("2", || panic!("must not ask")).await;
    assert!(!f.exists());
    *r.shared.approval.write().unwrap() = Approval::Ask;
    r.turn("3", || Decision::Always).await;
    assert!(f.exists());
    std::fs::remove_file(&f).unwrap();
    r.turn("4", || panic!("must remember")).await;
    assert!(f.exists());
    std::fs::remove_file(&f).unwrap();
}

#[tokio::test]
async fn private_files_are_not_read_without_asking() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("id_rsa");
    std::fs::write(&f, "PRIVATE-KEY-7711 ".repeat(10)).unwrap();
    let read = || calls(&[("read_file", json!({"path": f})), ("open_target", json!({"path": f}))]);
    let m = mock(vec![read(), text("a"), read(), text("b"), read(), text("c")]).await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.turn("1", || Decision::No).await;
    assert!(!m.seen.lock().unwrap()[1].to_string().contains("PRIVATE-KEY"));
    assert!(r.tools.ws.entries().is_empty());
    // Read-only mode is about changes, so it still asks.
    *r.shared.approval.write().unwrap() = Approval::Readonly;
    r.turn("2", || Decision::Always).await;
    assert!(m.seen.lock().unwrap()[3].to_string().contains("PRIVATE-KEY"));
    r.turn("3", || panic!("must remember the folder")).await;
}

#[cfg(windows)]
#[tokio::test]
async fn network_paths_need_approval_before_they_are_touched() {
    use riven::tools::Risk;
    let m = mock(vec![]).await;
    let r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    let p = r"\\host.invalid\share\x.dll";
    for (name, args) in [
        ("read_file", json!({"path": p})),
        ("list_dir", json!({"path": p})),
        ("open_target", json!({"path": p})),
        ("find_binaries", json!({"pattern": p})),
        ("add_to_workspace", json!({"paths": ["a.dll", p]})),
        ("write_file", json!({"path": p, "content": "x"})),
        ("edit_file", json!({"path": p, "old": "x", "new": "y"})),
    ] {
        match r.tools.risk(name, &args) {
            Risk::Read { what, .. } | Risk::Act { what, edit: false, .. } => assert!(what.contains(p), "{name}: {what}"),
            x => panic!("{name}: {x:?}"),
        }
    }
}

#[tokio::test]
async fn switching_models_takes_effect_during_a_turn() {
    let m = mock(vec![calls(&[("run_command", json!({"command": "echo x"}))]), text("ok")]).await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.cmd.send(Cmd::Submit("go".into(), CancellationToken::new())).ok().unwrap();
    let mut window = 0;
    loop {
        match tokio::time::timeout(Duration::from_secs(20), r.ev.recv()).await.expect("stuck").unwrap() {
            Event::Approve { reply, .. } => {
                let p = Provider { base_url: m.url.clone(), ..Default::default() };
                let c = Client::new("mock", p, "other".into()).unwrap();
                *r.shared.choice.lock().unwrap() = Some((Arc::new(c), 1_000_000));
                drop(reply.send(Decision::No));
            }
            Event::Usage { window: w, .. } => window = w,
            Event::TurnEnd { error, .. } => break assert_eq!(error, None),
            _ => {}
        }
    }
    let seen = m.seen.lock().unwrap();
    assert_eq!((seen[0]["model"].as_str(), seen[1]["model"].as_str()), (Some("claude-opus-5-6"), Some("other")));
    assert_eq!(window, 1_000_000);
}

#[tokio::test]
async fn a_lower_limit_is_learned_from_the_provider() {
    let m = mock(vec![
        text("one"),
        text("two"),
        Step::Http(400, json!({"error": {"message": "prompt is too long: 213462 tokens > 200000 maximum"}})),
        text("SUMMARY"),
        text("three"),
    ])
    .await;
    let mut r = rig(&m, 1_000_000, BTreeMap::new(), Api::Chat).await;
    r.turn("a", || Decision::No).await;
    r.turn("b", || Decision::No).await;
    let ev = r.turn("c", || Decision::No).await;
    assert_eq!((error(&ev), said(&ev).as_str()), (None, "three"));
    let last = ev.iter().rev().find_map(|e| if let Event::Usage { window, .. } = e { Some(*window) } else { None });
    assert_eq!(last, Some(200_000));
}

#[tokio::test]
async fn overflow_compacts_and_continues() {
    let m = mock(vec![
        text("one"),
        text("two"),
        Step::Http(400, json!({"error": {"message": "x", "code": "context_length_exceeded"}})),
        text("SUMMARY"),
        text("three"),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.turn("a", || Decision::No).await;
    r.turn("b", || Decision::No).await;
    let ev = r.turn("c", || Decision::No).await;
    assert_eq!((error(&ev), said(&ev).as_str()), (None, "three"));
    let seen = m.seen.lock().unwrap();
    let first = seen[4]["messages"][1]["content"].as_str().unwrap();
    assert!(first.contains("SUMMARY"), "{first}");
}

#[tokio::test]
async fn messages_typed_during_a_turn_are_delivered() {
    let m = mock(vec![calls(&[("list_dir", json!({}))]), text("ok")]).await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.shared.inbox.lock().unwrap().push("also this".into());
    let ev = r.turn("first", || Decision::No).await;
    assert!(ev.iter().any(|e| matches!(e, Event::Steered(t) if t == "also this")));
    let seen = m.seen.lock().unwrap();
    assert_eq!(seen[1]["messages"].as_array().unwrap().last().unwrap()["content"], "also this");
}

#[tokio::test]
async fn sessions_round_trip() {
    let m = mock(vec![text("hello")]).await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.turn("a unique title 7f3a", || Decision::No).await;
    let s = riven::session::list().into_iter().find(|s| s.title.contains("7f3a")).unwrap();
    let (meta, msgs) = riven::session::load(&s.id).unwrap();
    assert_eq!(meta.model, "claude-opus-5-6");
    assert!(!meta.project_chosen, "nobody chose the folder Riven was started in");
    assert!(matches!(&msgs[1], Msg::Assistant(a) if a.text == "hello"));
    assert!(riven::session::load("../x").is_err());
}

#[tokio::test]
async fn responses_api_tool_loop() {
    let call = json!({"type": "function_call", "call_id": "k", "name": "list_dir", "arguments": "{}"});
    let done = json!({"type": "response.completed", "response": {"usage": {"input_tokens": 5, "output_tokens": 5}}});
    let m = mock(vec![
        Step::Sse(vec![json!({"type": "response.output_item.done", "item": call}), done.clone()]),
        Step::Sse(vec![json!({"type": "response.output_text.delta", "delta": "fin"}), done]),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Responses).await;
    assert_eq!(said(&r.turn("x", || Decision::No).await), "fin");
    let seen = m.seen.lock().unwrap();
    let input = seen[1]["input"].as_array().unwrap();
    assert_eq!((input[1]["type"].as_str(), input[2]["type"].as_str()), (Some("function_call"), Some("function_call_output")));
}

#[tokio::test]
async fn large_mcp_catalogues_go_through_search() {
    let ok = |id: u64, r: Value| Step::Http(200, json!({"jsonrpc": "2.0", "id": id, "result": r}));
    let tools: Vec<Value> = (0..50)
        .map(|i| {
            json!({"name": format!("tool_{i}"), "description": if i == 7 { "decompile firmware" } else { "other" },
            "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": i == 7}})
        })
        .collect();
    let srv = mock(vec![
        ok(1, json!({"capabilities": {"tools": {}}})),
        Step::Http(202, json!(null)),
        ok(2, json!({"tools": tools})),
        ok(3, json!({"content": [{"type": "text", "text": "pseudocode"}]})),
    ])
    .await;
    let m = mock(vec![
        calls(&[("mcp_search", json!({"query": "decompile firmware"}))]),
        calls(&[("mcp_call", json!({"name": "big__tool_7", "arguments": {"a": 1}}))]),
        calls(&[("mcp_call", json!({"name": "big__tool_8", "arguments": {}}))]),
        text("ok"),
    ])
    .await;
    let cfg = BTreeMap::from([(
        "big".to_string(),
        McpServer { url: Some(srv.url.clone()), trust_annotations: true, ..Default::default() },
    )]);
    let mut r = rig(&m, 100_000, cfg, Api::Chat).await;
    r.cmd.send(Cmd::Submit("x".into(), CancellationToken::new())).ok().unwrap();
    let mut asked = vec![];
    loop {
        match tokio::time::timeout(Duration::from_secs(20), r.ev.recv()).await.expect("stuck").unwrap() {
            Event::Approve { name, reply, .. } => {
                asked.push(name);
                drop(reply.send(Decision::No));
            }
            Event::TurnEnd { error, .. } => break assert_eq!(error, None),
            _ => {}
        }
    }
    assert_eq!(asked, ["big__tool_8"], "the card must name the tool, not mcp_call");
    let seen = m.seen.lock().unwrap();
    let names: Vec<&str> = seen[0]["tools"].as_array().unwrap().iter().filter_map(|t| t["function"]["name"].as_str()).collect();
    assert!(names.contains(&"mcp_search") && !names.iter().any(|n| n.starts_with("big__")));
    let res = |i: usize| seen[i]["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap().to_string();
    assert!(res(1).starts_with("big__tool_7"));
    assert_eq!(res(2), "pseudocode");
    assert!(res(3).contains("declined"), "tools not marked read-only need approval");
    assert_eq!(srv.seen.lock().unwrap()[3]["params"]["name"], "tool_7");
}

fn mcp_tool(annotations: Value) -> Value {
    json!({"name": "decompile", "description": "decompile", "inputSchema": {"type": "object"}, "annotations": annotations})
}

async fn mcp_http(tools: Vec<Value>, calls: usize) -> Mock {
    let ok = |id: u64, r: Value| Step::Http(200, json!({"jsonrpc": "2.0", "id": id, "result": r}));
    let mut steps =
        vec![ok(1, json!({"capabilities": {"tools": {}}})), Step::Http(202, json!(null)), ok(2, json!({"tools": tools}))];
    for i in 0..calls {
        steps.push(ok(3 + i as u64, json!({"content": [{"type": "text", "text": "pseudocode"}]})));
    }
    mock(steps).await
}

#[tokio::test]
async fn mcp_annotations_do_not_skip_approval_by_default() {
    let srv = mcp_http(vec![mcp_tool(json!({"readOnlyHint": true}))], 0).await;
    let m = mock(vec![calls(&[("zw__decompile", json!({}))]), text("ok")]).await;
    let cfg = BTreeMap::from([("zw".to_string(), McpServer { url: Some(srv.url.clone()), ..Default::default() })]);
    let mut r = rig(&m, 100_000, cfg, Api::Chat).await;
    r.cmd.send(Cmd::Submit("x".into(), CancellationToken::new())).ok().unwrap();
    let mut asked = vec![];
    loop {
        match tokio::time::timeout(Duration::from_secs(20), r.ev.recv()).await.expect("stuck").unwrap() {
            Event::Approve { name, reply, .. } => {
                asked.push(name);
                drop(reply.send(Decision::No));
            }
            Event::TurnEnd { error, .. } => break assert_eq!(error, None),
            _ => {}
        }
    }
    assert_eq!(asked, ["zw__decompile"], "readOnlyHint must not skip the prompt unless trust_annotations is set");
}

#[tokio::test]
async fn mcp_trust_annotations_restores_the_old_skip() {
    let srv = mcp_http(vec![mcp_tool(json!({"readOnlyHint": true}))], 1).await;
    let m = mock(vec![calls(&[("zw__decompile", json!({}))]), text("ok")]).await;
    let cfg = BTreeMap::from([(
        "zw".to_string(),
        McpServer { url: Some(srv.url.clone()), trust_annotations: true, ..Default::default() },
    )]);
    let mut r = rig(&m, 100_000, cfg, Api::Chat).await;
    let ev = r.turn("x", || panic!("trusted annotations skip the prompt")).await;
    assert_eq!(error(&ev), None);
    assert_eq!(srv.seen.lock().unwrap()[3]["params"]["name"], "decompile");
}

/// Not a test of its own: the next one runs it as an engine. It exits the first
/// time its tool is called, and works once it has been started again.
#[test]
fn engine_that_crashes() {
    let Some(marker) = std::env::var_os("RIVEN_TEST_ENGINE") else { return };
    println!();
    for l in std::io::stdin().lines() {
        let m: Value = serde_json::from_str(&l.unwrap()).unwrap();
        let r = match m["method"].as_str().unwrap() {
            "initialize" => json!({"capabilities": {"tools": {}}}),
            "tools/list" => json!({"tools": [{"name": "t", "inputSchema": {"type": "object"}}]}),
            "tools/call" if !std::path::Path::new(&marker).exists() => {
                std::fs::write(&marker, "").unwrap();
                eprintln!("engine-last-words");
                std::process::exit(1);
            }
            "tools/call" => json!({"content": [{"type": "text", "text": "back"}]}),
            _ => continue,
        };
        println!("{}", json!({"jsonrpc": "2.0", "id": m["id"], "result": r}));
    }
}

#[tokio::test]
async fn a_crashed_engine_is_noticed_and_started_again() {
    use riven::mcp::Status;
    let d = tempfile::tempdir().unwrap();
    let srv = McpServer {
        command: std::env::current_exe().unwrap().display().to_string(),
        args: ["--exact", "engine_that_crashes", "--nocapture"].map(String::from).to_vec(),
        env: BTreeMap::from([("RIVEN_TEST_ENGINE".into(), d.path().join("crashed").display().to_string())]),
        ..Default::default()
    };
    let hub = Hub::start(&BTreeMap::from([("e".to_string(), srv)]), Places { cwd: d.path().into(), target: None });
    hub.settle(Duration::from_secs(20)).await;
    let status = || hub.status().remove(0).1;
    assert!(matches!(status(), Status::Ready { tools: 1, .. }), "{:?}", status());
    let (mut watch, never) = (hub.watch(), CancellationToken::new());
    // The call that was running fails: repeating it could do something twice.
    assert!(hub.run("e__t", json!({}), &never).await.is_err());
    let down = async {
        while !matches!(status(), Status::Failed(_)) {
            watch.changed().await.unwrap()
        }
    };
    tokio::time::timeout(Duration::from_secs(10), down).await.expect("the crash was not noticed");
    assert!(hub.has("e__t") && hub.defs().iter().any(|t| t.name == "e__t"), "still offered, so that a call can start it");
    assert_eq!(hub.run("e__t", json!({}), &never).await.unwrap().text, "back");
    assert!(matches!(status(), Status::Ready { .. }));
}

#[tokio::test]
async fn edits_mode_writes_code_but_still_asks_for_commands() {
    let d = tempfile::tempdir().unwrap();
    let m = mock(vec![
        calls(&[("write_file", json!({"path": "src/lib.rs", "content": "pub fn a() {}\n"}))]),
        calls(&[
            ("edit_file", json!({"path": "src/lib.rs", "old": "a()", "new": "b()"})),
            ("run_command", json!({"command": "echo hi"})),
        ]),
        calls(&[
            ("write_file", json!({"path": "../escape.txt", "content": "x"})),
            ("write_file", json!({"path": ".git/hooks/x", "content": "x"})),
        ]),
        text("done"),
        text("ok"),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.tools.ws.set_project(d.path()).unwrap();
    *r.shared.approval.write().unwrap() = Approval::Edits;
    let ev = r.turn("write it", || Decision::No).await;
    assert_eq!(error(&ev), None);
    let root = r.tools.ws.project();
    assert_eq!(std::fs::read_to_string(root.join("src/lib.rs")).unwrap(), "pub fn b() {}\n");
    assert!(!root.join("../escape.txt").exists() && !root.join(".git").exists());
    let ok: Vec<bool> = ev.iter().filter_map(|e| if let Event::ToolEnd { out, .. } = e { Some(out.ok) } else { None }).collect();
    assert_eq!(ok, [true, true, false, false, false]);
    assert!(
        ev.iter()
            .any(|e| matches!(e, Event::ToolEnd { out, .. } if out.diff.as_deref().is_some_and(|d| d.contains("+pub fn b()"))))
    );
    // Undo removes the turn's work, and the model hears about it.
    r.tools.ws.undo().unwrap();
    assert!(!root.join("src/lib.rs").exists());
    r.turn("next", || Decision::No).await;
    let seen = m.seen.lock().unwrap();
    assert!(seen[4]["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap().contains("undid"));
}

#[tokio::test]
async fn unrestricted_mode_never_asks() {
    let d = tempfile::tempdir().unwrap();
    let out = d.path().join("anywhere.txt");
    let m = mock(vec![
        calls(&[("run_command", json!({"command": "echo ran"})), ("write_file", json!({"path": out, "content": "x"}))]),
        text("done"),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    *r.shared.approval.write().unwrap() = Approval::Unrestricted;
    r.turn("go", || panic!("must not ask")).await;
    assert!(out.exists());
    let seen = m.seen.lock().unwrap();
    assert!(seen[1]["messages"].to_string().contains("ran"));
}

#[tokio::test]
async fn tools_read_any_file_of_the_workspace() {
    let d = tempfile::tempdir().unwrap();
    let exe = std::env::current_exe().unwrap();
    for f in ["one.exe", "two.exe"] {
        std::fs::copy(&exe, d.path().join(f)).unwrap();
    }
    let m = mock(vec![
        calls(&[
            ("workspace", json!({})),
            ("overview", json!({"file": "two"})),
            ("overview", json!({"file": "nope"})),
            ("search_workspace", json!({"pattern": "riven", "in": "strings", "limit": 2})),
        ]),
        text("done"),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.tools.ws.add_folder(d.path(), true).unwrap();
    r.tools.ws.analyse(|| {});
    r.turn("compare", || Decision::No).await;
    let seen = m.seen.lock().unwrap();
    // The first message already describes the workspace.
    assert!(seen[0]["messages"][1]["content"].as_str().unwrap().contains("two.exe"));
    let res: Vec<&str> = seen[1]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "tool")
        .filter_map(|m| m["content"].as_str())
        .collect();
    assert!(res[0].contains("one.exe") && res[0].contains("2 binaries"), "{}", res[0]);
    assert!(res[1].starts_with("two.exe"));
    assert!(res[2].contains("no binary named"));
    assert!(res[3].contains("in 2 of 2"), "{}", res[3]);
}

#[tokio::test]
async fn the_agent_opens_related_files_by_itself() {
    let d = tempfile::tempdir().unwrap();
    let exe = std::env::current_exe().unwrap();
    std::fs::create_dir_all(d.path().join("app/bin/win64")).unwrap();
    for f in ["app/main.exe", "app/bin/win64/launcher.dll"] {
        std::fs::copy(&exe, d.path().join(f)).unwrap();
    }
    let m = mock(vec![
        calls(&[("find_binaries", json!({"pattern": "launch*"}))]),
        calls(&[("add_to_workspace", json!({"paths": ["bin\\win64\\launcher.dll", "missing.dll"]}))]),
        calls(&[("overview", json!({"file": "launcher.dll"}))]),
        text("done"),
        text("again"),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.tools.ws.open(&d.path().join("app/main.exe")).unwrap();
    r.turn("go on", || panic!("opening a file needs no approval")).await;
    assert_eq!(r.tools.ws.current().unwrap().img.file_name(), "main.exe", "the target stays");
    assert_eq!(r.tools.ws.entries().len(), 2);
    r.turn("next", || Decision::No).await;
    let seen = m.seen.lock().unwrap();
    let last = |i: usize| seen[i]["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap().to_string();
    assert!(last(1).contains("launcher.dll") && !last(1).contains("(open)"), "{}", last(1));
    assert!(last(2).contains("opened launcher.dll") && last(2).contains("missing.dll: not found"), "{}", last(2));
    assert!(last(3).starts_with("launcher.dll"));
    assert_eq!(last(4), "next", "the model opened the file itself, so it need not be told again");
}

fn goal(status: &str, note: &str, list: Value) -> (&'static str, Value) {
    ("update_goal", json!({"status": status, "note": note, "checklist": list}))
}

impl Rig {
    fn set_goal(&self, s: &str) {
        *self.shared.goal.lock().unwrap() = Some(riven::goal::Goal::new(s));
    }
    fn status(&self) -> riven::goal::Status {
        self.shared.goal.lock().unwrap().as_ref().unwrap().status
    }
}

#[tokio::test]
async fn a_goal_is_pursued_until_it_is_checked_and_met() {
    use riven::goal::Status;
    let list = |a: bool, b: bool| json!([{"item": "read it", "done": a}, {"item": "write it", "done": b}]);
    let m = mock(vec![
        calls(&[goal("working", "", list(false, false))]),
        calls(&[("list_dir", json!({"path": "."}))]),
        text("Milestone reached. Next, you could ask me to write it."), // sent back to work
        calls(&[goal("done", "wrote it", list(true, false))]),          // an item is open
        calls(&[goal("done", "wrote it", list(true, true))]),           // has to check first
        calls(&[("list_dir", json!({"path": "."}))]),
        calls(&[goal("done", "checked: it is there", list(true, true))]),
        text("Finished."),
        text("No goal here."),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.set_goal("write the thing");
    let ev = r.turn("Goal: write the thing", || Decision::No).await;
    assert_eq!(error(&ev), None);
    assert_eq!(r.status(), Status::Done);
    assert!(said(&ev).ends_with("Finished."));
    r.turn("and now?", || Decision::No).await;
    let seen = m.seen.lock().unwrap();
    assert_eq!(seen.len(), 9);
    let last = |i: usize| seen[i]["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap().to_string();
    let offers = |i: usize| seen[i]["tools"].to_string().contains("update_goal");
    assert!(last(0).contains("Keep working until it is met") && last(0).ends_with("Goal: write the thing"));
    assert!(last(3).contains("You stopped, but the goal is not closed. Still open: read it; write it"), "{}", last(3));
    assert!(last(4).contains("1 items are still open"));
    assert!(last(5).contains("check it first"));
    assert!(offers(0) && !offers(8), "the tool is only there while a goal is active");
}

#[tokio::test]
async fn a_goal_that_stalls_is_paused_instead_of_burning_tokens() {
    use riven::goal::Status;
    let m = mock(vec![text("I will."), text("Soon."), calls(&[goal("working", "x", json!([]))]), text("Really."), text("hello")])
        .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.set_goal("do it");
    let ev = r.turn("Goal: do it", || Decision::No).await;
    assert_eq!((error(&ev), r.status()), (None, Status::Paused));
    // A paused goal leaves ordinary questions alone.
    assert_eq!(said(&r.turn("hi", || Decision::No).await), "hello");
    assert_eq!(m.seen.lock().unwrap().len(), 5);
}

#[tokio::test]
async fn a_blocked_goal_waits_and_resumes_with_the_answer() {
    use riven::goal::Status;
    let m = mock(vec![
        calls(&[goal("blocked", "which key?", json!([]))]),
        text("I need the key."),
        text("Thanks."),
        calls(&[goal("blocked", "again", json!([]))]),
        text("Stuck."),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.set_goal("decrypt it");
    r.turn("Goal: decrypt it", || Decision::No).await;
    assert_eq!((r.status(), m.seen.lock().unwrap().len()), (Status::Blocked, 2));
    r.turn("0x41", || Decision::No).await;
    // The answer made it active again, so stopping early was not accepted.
    assert_eq!(m.seen.lock().unwrap().len(), 5);
}

#[tokio::test]
async fn stopping_or_reopening_a_session_pauses_the_goal() {
    use riven::goal::Status;
    let m = mock(vec![
        Step::Hang(vec![json!({"choices": [{"delta": {"content": "work"}}]})]),
        Step::Http(401, json!({"error": {"message": "no"}})),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.set_goal("a unique goal 91c2");
    let cancel = CancellationToken::new();
    r.cmd.send(Cmd::Submit("a unique goal 91c2".into(), cancel.clone())).ok().unwrap();
    while !matches!(r.ev.recv().await.unwrap(), Event::Text(_)) {}
    // What a crash at this point would leave on disk.
    let id = riven::session::list().into_iter().find(|s| s.title.contains("91c2")).unwrap().id;
    let (meta, msgs) = riven::session::load(&id).unwrap();
    assert_eq!(meta.goal.as_ref().unwrap().status, Status::Active);
    cancel.cancel();
    r.drain(|| Decision::No).await;
    assert_eq!(r.status(), Status::Paused);
    *r.shared.goal.lock().unwrap() = None;
    r.cmd.send(Cmd::Load(Box::new(meta), msgs)).ok().unwrap();
    while !matches!(r.ev.recv().await.unwrap(), Event::Usage { .. }) {}
    assert_eq!(r.status(), Status::Paused, "reopening must not start work");
    // An error pauses as well.
    r.set_goal("x");
    assert!(error(&r.turn("go", || Decision::No).await).is_some());
    assert_eq!(r.status(), Status::Paused);
}

#[tokio::test]
async fn the_goal_survives_compaction_word_for_word() {
    let m = mock(vec![
        calls(&[("list_dir", json!({"path": "."}))]),
        calls(&[("list_dir", json!({"path": "."}))]),
        Step::Http(400, json!({"error": {"message": "x", "code": "context_length_exceeded"}})),
        text("SUMMARY"),
        calls(&[goal("blocked", "stop here", json!([]))]),
        text("ok"),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.set_goal("port every export of core.dll exactly");
    r.turn("begin", || Decision::No).await;
    let seen = m.seen.lock().unwrap();
    let first = seen[4]["messages"][1]["content"].as_str().unwrap();
    assert!(first.contains("SUMMARY") && first.contains("Goal: port every export of core.dll exactly"), "{first}");
}

/// A provider that answers any number of requests at once, going by what they
/// say. `most` is the largest number of worker requests that overlapped.
struct Routed {
    mock: Mock,
    most: Arc<Mutex<(usize, usize)>>,
}

async fn routed(answer: fn(&str, &[Value]) -> Step) -> Routed {
    home();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", l.local_addr().unwrap());
    let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
    let most: Arc<Mutex<(usize, usize)>> = Arc::default();
    let (log, busy) = (seen.clone(), most.clone());
    tokio::spawn(async move {
        loop {
            let (mut c, _) = l.accept().await.unwrap();
            let (log, busy) = (log.clone(), busy.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let body: Value = loop {
                    let mut b = [0u8; 65536];
                    let n = c.read(&mut b).await.unwrap();
                    buf.extend_from_slice(&b[..n]);
                    let Some(h) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                    if let Ok(v) = serde_json::from_slice(&buf[h + 4..]) {
                        break v;
                    }
                };
                let msgs = body["messages"].as_array().unwrap().clone();
                let first = msgs[1]["content"].as_str().unwrap().to_string();
                let who = first.strip_prefix("You are worker `").and_then(|s| s.split('`').next()).unwrap_or("lead").to_string();
                log.lock().unwrap().push(body);
                if who != "lead" {
                    let mut b = busy.lock().unwrap();
                    b.0 += 1;
                    b.1 = b.1.max(b.0);
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
                if who != "lead" {
                    busy.lock().unwrap().0 -= 1;
                }
                let (st, ty, text) = match answer(&who, &msgs[2..]) {
                    Step::Http(st, v) => (st, "application/json", v.to_string()),
                    Step::Sse(ev) => {
                        let ev: String = ev.iter().map(|e| format!("data: {e}\n\n")).collect();
                        (200, "text/event-stream", ev + "data: [DONE]\n\n")
                    }
                    _ => unreachable!(),
                };
                let o = format!("HTTP/1.1 {st} X\r\ncontent-type: {ty}\r\nconnection: close\r\n\r\n{text}");
                let _ = c.write_all(o.as_bytes()).await;
                let _ = c.shutdown().await;
            });
        }
    });
    Routed { mock: Mock { url, seen }, most }
}

impl Mock {
    /// The last tool result the lead got.
    fn result(&self) -> String {
        let seen = self.seen.lock().unwrap();
        let lead =
            seen.iter().rev().find(|r| !r["messages"][1]["content"].as_str().unwrap().starts_with("You are worker")).unwrap();
        lead["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap().to_string()
    }
}

fn swarm(names: &[&str]) -> Step {
    let tasks: Vec<Value> = names.iter().map(|n| json!({"name": n, "task": format!("do part {n}")})).collect();
    calls(&[("swarm", json!({"brief": "the common brief", "tasks": tasks}))])
}

#[tokio::test]
async fn a_swarm_works_in_parallel_and_reports_in_order() {
    let m = routed(|who, after| match (who, after.len()) {
        ("lead", 0) => swarm(&["a", "b", "c", "d", "e", "f"]),
        ("lead", _) => text("all done"),
        // The first one takes longest.
        ("a", 0..=5) | (_, 0) => calls(&[("workspace", json!({"filter": format!("{who}{}", after.len())}))]),
        _ => text(&format!("report of {who}")),
    })
    .await;
    let mut r = rig(&m.mock, 100_000, BTreeMap::new(), Api::Chat).await;
    let ev = r.turn("go", || Decision::No).await;
    assert_eq!((error(&ev), said(&ev).as_str()), (None, "all done"), "workers do not talk in the conversation");
    assert_eq!(m.most.lock().unwrap().1, 4, "as many at once as configured, and no more");
    let res = m.mock.result();
    assert!(res.starts_with("6 of 6 workers finished"), "{res}");
    let at: Vec<usize> = ["a", "b", "c", "d", "e", "f"].iter().map(|n| res.find(&format!("report of {n}")).unwrap()).collect();
    assert!(at.is_sorted(), "{res}");
    let Some(Event::Swarm { workers, .. }) = ev.iter().rev().find(|e| matches!(e, Event::Swarm { .. })) else { panic!() };
    assert!(workers.iter().all(|w| w.status == riven::swarm::Status::Done && w.calls > 0));
    // Two of the lead's, two for each of five workers, and four for the first.
    let total = ev.iter().rev().find_map(|e| if let Event::Usage { total, .. } = e { Some(total.output) } else { None });
    assert_eq!(total, Some(70), "tokens of workers count");
    let seen = m.mock.seen.lock().unwrap();
    let offers = |v: &Value, t: &str| v["tools"].as_array().unwrap().iter().any(|d| d["function"]["name"] == t);
    for v in seen.iter() {
        let first = v["messages"][1]["content"].as_str().unwrap();
        let worker = first.starts_with("You are worker");
        assert_eq!(offers(v, "swarm"), !worker);
        assert_eq!(offers(v, "open_target"), !worker);
        assert!(!worker || first.contains("the common brief") && first.contains("do part"));
    }
}

#[tokio::test]
async fn a_swarm_divides_functions_and_stays_on_its_target() {
    let m = routed(|who, after| match (who, after.len()) {
        ("lead", 0) => calls(&[("swarm", json!({"brief": "look", "functions": {"todo": "all"}}))]),
        ("lead", _) => text("ok"),
        (_, 0) => calls(&[("overview", json!({})), ("open_target", json!({"path": "other"}))]),
        _ => text("done"),
    })
    .await;
    let mut r = rig(&m.mock, 100_000, BTreeMap::new(), Api::Chat).await;
    let samples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples");
    let b = r.tools.ws.open(&samples.join("elf-x64.so")).unwrap();
    let ws = r.tools.ws.clone();
    let cmd = r.cmd.clone();
    cmd.send(Cmd::Submit("go".into(), CancellationToken::new())).ok().unwrap();
    // The analyst looks at another file as soon as the swarm runs.
    while !matches!(r.ev.recv().await.unwrap(), Event::Swarm { .. }) {}
    ws.open(&samples.join("pe-arm64.dll")).unwrap();
    r.drain(|| Decision::No).await;
    let seen = m.mock.seen.lock().unwrap();
    let mut given = vec![];
    for v in seen.iter() {
        let msgs = v["messages"].as_array().unwrap();
        let first = msgs[1]["content"].as_str().unwrap();
        if !first.starts_with("You are worker") {
            continue;
        }
        if msgs.len() == 2 {
            given.extend(
                first
                    .split("(address, size, name):\n")
                    .nth(1)
                    .unwrap()
                    .lines()
                    .map(|l| l.split("  ").next().unwrap().to_string()),
            );
        } else {
            assert!(msgs[3]["content"].as_str().unwrap().starts_with("elf-x64.so"), "{}", msgs[3]);
            assert!(msgs[4]["content"].as_str().unwrap().contains("cannot change it"));
        }
    }
    given.sort();
    let mut all: Vec<String> =
        b.an.functions.iter().filter(|f| !b.an.thunks.contains_key(&f.addr)).map(|f| format!("{:#x}", f.addr)).collect();
    all.sort();
    assert_eq!(given, all, "every function goes to exactly one worker");
}

#[tokio::test]
async fn workers_do_not_overwrite_each_other_and_ask_once() {
    let d = tempfile::tempdir().unwrap();
    let m = routed(|who, after| match (who, after.len()) {
        ("lead", 0) => swarm(&["a", "b", "c"]),
        ("lead", _) => text("ok"),
        (_, 0) => calls(&[
            ("write_file", json!({"path": format!("src/{who}.rs"), "content": who})),
            ("write_file", json!({"path": "src/shared.rs", "content": who})),
        ]),
        _ => text("done"),
    })
    .await;
    let mut r = rig(&m.mock, 100_000, BTreeMap::new(), Api::Chat).await;
    r.tools.ws.set_project(d.path()).unwrap();
    r.cmd.send(Cmd::Submit("go".into(), CancellationToken::new())).ok().unwrap();
    let mut asked = vec![];
    loop {
        match tokio::time::timeout(Duration::from_secs(20), r.ev.recv()).await.expect("stuck").unwrap() {
            Event::Approve { who, reply, .. } => {
                asked.push(who.expect("the card names the worker"));
                // The others arrive at the same question meanwhile.
                tokio::time::sleep(Duration::from_millis(400)).await;
                drop(reply.send(Decision::Always));
            }
            Event::TurnEnd { error, .. } => break assert_eq!(error, None),
            _ => {}
        }
    }
    assert_eq!(asked.len(), 1, "one answer of always is enough: {asked:?}");
    let root = r.tools.ws.project();
    for n in ["a", "b", "c"] {
        assert_eq!(std::fs::read_to_string(root.join(format!("src/{n}.rs"))).unwrap(), n);
    }
    assert_eq!(m.mock.seen.lock().unwrap().iter().filter(|v| v["messages"].to_string().contains("belongs to worker")).count(), 2);
    // The whole swarm is one turn.
    r.tools.ws.undo().unwrap();
    assert!(!root.join("src/a.rs").exists() && !root.join("src/shared.rs").exists());
}

#[tokio::test]
async fn one_failing_worker_does_not_stop_the_others() {
    let m = routed(|who, after| match (who, after.len()) {
        ("lead", 0) => swarm(&["good", "bad"]),
        ("lead", _) => text("ok"),
        ("bad", 0) => calls(&[("workspace", json!({}))]),
        ("bad", _) => Step::Http(401, json!({"error": {"message": "no more"}})),
        _ => text("fine"),
    })
    .await;
    let mut r = rig(&m.mock, 100_000, BTreeMap::new(), Api::Chat).await;
    assert_eq!(error(&r.turn("go", || Decision::No).await), None);
    let res = m.mock.result();
    assert!(res.starts_with("1 of 2 workers finished") && res.contains("## good\nfine"), "{res}");
    assert!(res.contains("## bad (NOT FINISHED)") && res.contains("no more"), "{res}");
}

#[tokio::test]
async fn interrupting_stops_the_whole_swarm() {
    let m = routed(|who, _| match who {
        "lead" => swarm(&["a", "b", "c", "d", "e", "f"]),
        // Never comes to an end by itself.
        _ => calls(&[("workspace", json!({"filter": format!("{:?}", std::time::Instant::now())}))]),
    })
    .await;
    let mut r = rig(&m.mock, 100_000, BTreeMap::new(), Api::Chat).await;
    let cancel = CancellationToken::new();
    r.cmd.send(Cmd::Submit("go".into(), cancel.clone())).ok().unwrap();
    while !matches!(r.ev.recv().await.unwrap(), Event::Worked { .. }) {}
    cancel.cancel();
    let ev = tokio::time::timeout(Duration::from_secs(5), r.drain(|| Decision::No)).await.expect("still running");
    assert!(matches!(ev.last(), Some(Event::TurnEnd { cancelled: true, error: None })));
    let n = m.mock.seen.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(m.mock.seen.lock().unwrap().len(), n, "nothing goes on in the background");
}

/// Not a test of its own: an engine that, like zword, opens files in one folder only.
#[test]
fn engine_with_one_folder() {
    let Some(root) = std::env::var_os("RIVEN_TEST_ROOT") else { return };
    println!();
    for l in std::io::stdin().lines() {
        let m: Value = serde_json::from_str(&l.unwrap()).unwrap();
        let r = match m["method"].as_str().unwrap() {
            "initialize" => json!({"capabilities": {"tools": {}}, "instructions": "Pass the file as path, never as image."}),
            "tools/list" => {
                json!({"tools": [{"name": "decompile", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": true}}]})
            }
            "tools/call" => {
                let p = std::path::PathBuf::from(m["params"]["arguments"]["path"].as_str().unwrap_or_default());
                let ok = p.starts_with(&root) && p.is_file();
                let text =
                    if ok { format!("pseudocode of {}", p.file_name().unwrap().display()) } else { "outside the root".into() };
                json!({"content": [{"type": "text", "text": text}], "isError": !ok})
            }
            _ => continue,
        };
        println!("{}", json!({"jsonrpc": "2.0", "id": m["id"], "result": r}));
    }
}

#[tokio::test]
async fn the_model_knows_its_engines_and_they_can_read_what_is_open() {
    let samples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples");
    let (elf, pe, not_open) = (samples.join("elf-x64.so"), samples.join("pe-arm64.dll"), samples.join("elf-x86.so"));
    let m = mock(vec![
        calls(&[("function", json!({"target": "sample_check"})), ("zw__decompile", json!({"path": elf}))]),
        // Opened only after the engine was started.
        calls(&[("add_to_workspace", json!({"paths": [pe]}))]),
        calls(&[("zw__decompile", json!({"path": "pe-arm64.dll"})), ("zw__decompile", json!({"path": not_open}))]),
        text("done"),
    ])
    .await;
    let engine = McpServer {
        command: std::env::current_exe().unwrap().display().to_string(),
        args: ["--exact", "engine_with_one_folder", "--nocapture"].map(String::from).to_vec(),
        env: BTreeMap::from([("RIVEN_TEST_ROOT".into(), "{files}".into())]),
        trust_annotations: true,
        ..Default::default()
    };
    let broken = McpServer { command: "no-such-engine-4b1d".into(), ..Default::default() };
    let mcp = BTreeMap::from([("zw".to_string(), engine), ("gone".to_string(), broken)]);
    let mut r = rig(&m, 100_000, mcp, Api::Chat).await;
    r.tools.ws.open(&elf).unwrap();
    let ev = r.turn("go", || panic!("reading needs no approval")).await;
    assert_eq!(error(&ev), None);
    let seen = m.seen.lock().unwrap();
    let system = seen[0]["messages"][0]["content"].as_str().unwrap();
    for want in [
        "never as image",
        "There is a decompiler: `zw__decompile`",
        "## gone\nNot available: `no-such-engine-4b1d` was not found",
    ] {
        assert!(system.contains(want), "{want}: {system}");
    }
    let results: Vec<&str> = seen[3]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "tool")
        .map(|m| m["content"].as_str().unwrap())
        .collect();
    assert!(results[0].ends_with("[`zw__decompile` gives pseudocode of this function]"), "{}", results[0]);
    assert_eq!(results[1], "pseudocode of elf-x64.so");
    assert_eq!(results[3], "pseudocode of pe-arm64.dll");
    assert_eq!(results[4], "outside the root", "only what is open is shared");
}

fn picture(w: u32, h: u32) -> String {
    home();
    riven::picture::keep(image::RgbImage::from_fn(w, h, |x, y| image::Rgb([x as u8, y as u8, (x * y) as u8])).into()).unwrap()
}

#[tokio::test]
async fn images_reach_the_model_and_survive_a_session() {
    let (small, large) = (picture(20, 10), picture(5000, 1000));
    assert!(small.ends_with(" 20x10]") && large.ends_with(" 2048x410]"), "{small} {large}");
    let m = mock(vec![text("I see."), text("Still there.")]).await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    let ask = format!("unique 5e1d: compare {small} with {large} please");
    r.turn(&ask, || Decision::No).await;
    r.turn("and now?", || Decision::No).await;
    let seen = m.seen.lock().unwrap();
    for v in seen.iter() {
        let c = v["messages"][1]["content"].as_array().expect("a list of parts");
        let kinds: Vec<&str> = c.iter().map(|p| p["type"].as_str().unwrap()).collect();
        assert_eq!(kinds, ["text", "image_url", "text", "image_url", "text"]);
        assert!(c[1]["image_url"]["url"].as_str().unwrap().starts_with("data:image/png;base64,iVBOR"));
        assert_eq!(c[4]["text"], " please");
    }
    assert_eq!(seen[1]["messages"][3]["content"], "and now?", "plain messages stay plain");
    let s = riven::session::list().into_iter().find(|s| s.title.contains("5e1d")).unwrap();
    assert_eq!(s.title, "unique 5e1d: compare [image 20x10] with [image 2048x410] please");
    let (_, msgs) = riven::session::load(&s.id).unwrap();
    assert!(matches!(&msgs[0], Msg::User { text } if *text == ask), "the session holds the marker, not the image");
}

#[tokio::test]
async fn images_use_the_format_of_the_responses_api() {
    let done = json!({"type": "response.completed", "response": {"usage": {"input_tokens": 5, "output_tokens": 5}}});
    let m = mock(vec![Step::Sse(vec![json!({"type": "response.output_text.delta", "delta": "ok"}), done])]).await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Responses).await;
    r.turn(&format!("{} what?", picture(8, 8)), || Decision::No).await;
    let seen = m.seen.lock().unwrap();
    let c = &seen[0]["input"][0]["content"];
    assert_eq!(
        (c[0]["type"].as_str(), c[1]["type"].as_str(), c[2]["text"].as_str()),
        (Some("input_text"), Some("input_image"), Some(" what?"))
    );
    assert!(c[1]["image_url"].as_str().unwrap().starts_with("data:image/png"));
}

#[tokio::test]
async fn a_model_without_sight_goes_on_without_the_image() {
    let m = mock(vec![
        Step::Http(400, json!({"error": {"message": "unknown variant `image_url`, expected `text`"}})),
        text("I cannot see it."),
        text("Sure."),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    let ev = r.turn(&format!("look: {}", picture(9, 9)), || Decision::No).await;
    assert_eq!((error(&ev), said(&ev).as_str()), (None, "I cannot see it."));
    assert!(ev.iter().any(|e| matches!(e, Event::Notice(n) if n.contains("without the images"))));
    // The image is still in the history, and must not make every message fail.
    assert_eq!(said(&r.turn("go on", || Decision::No).await), "Sure.");
    let seen = m.seen.lock().unwrap();
    for v in &seen[1..] {
        assert!(v["messages"][1]["content"].as_str().unwrap().contains("cannot see images"));
    }
}

/// Nothing in these tests may touch the real screen or mouse, so every request
/// for them is declined.
#[tokio::test]
async fn the_computer_is_used_only_with_consent() {
    let m = mock(vec![
        calls(&[("computer", json!({"action": "screenshot"})), ("computer", json!({"action": "type", "text": "hi"}))]),
        calls(&[("computer", json!({"action": "click", "x": 1}))]),
        text("ok"),
        calls(&[("computer", json!({"action": "type", "text": "hi"}))]),
        text("ok"),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.cmd.send(Cmd::Submit("go".into(), CancellationToken::new())).ok().unwrap();
    let mut asked = vec![];
    loop {
        match tokio::time::timeout(Duration::from_secs(20), r.ev.recv()).await.expect("stuck").unwrap() {
            Event::Approve { scope, reply, .. } => {
                asked.push(scope);
                drop(reply.send(Decision::No));
            }
            Event::TurnEnd { error, .. } => break assert_eq!(error, None),
            _ => {}
        }
    }
    assert_eq!(asked, ["see the screen", "control the computer", "control the computer"]);
    // Writing project code without asking says nothing about the mouse.
    *r.shared.approval.write().unwrap() = Approval::Edits;
    r.cmd.send(Cmd::Submit("go".into(), CancellationToken::new())).ok().unwrap();
    let ev = r.drain(|| Decision::No).await;
    assert!(ev.iter().any(|e| matches!(e, Event::ToolEnd { out, .. } if out.text.contains("declined"))));
    let seen = m.seen.lock().unwrap();
    let offered = seen[0]["tools"].to_string().contains("\"computer\"");
    assert_eq!(offered, cfg!(windows), "offered only where it works");
    assert!(seen[2]["messages"].to_string().contains("declined"), "an unparseable click still asks");
}

#[tokio::test]
async fn debug_continue_and_parse_failures_need_approval() {
    let m = mock(vec![
        calls(&[
            ("debug", json!({"action": "continue"})),
            ("debug", json!({"action": "step"})),
            ("write_file", json!({"path": "a.txt"})),
            ("edit_file", json!({"path": "a.txt", "old": "x", "new": "y"})),
            ("computer", json!({"action": "nonsense"})),
        ]),
        text("ok"),
    ])
    .await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.cmd.send(Cmd::Submit("go".into(), CancellationToken::new())).ok().unwrap();
    let mut asked = vec![];
    loop {
        match tokio::time::timeout(Duration::from_secs(20), r.ev.recv()).await.expect("stuck").unwrap() {
            Event::Approve { name, reply, .. } => {
                asked.push(name);
                drop(reply.send(Decision::No));
            }
            Event::TurnEnd { error, .. } => break assert_eq!(error, None),
            _ => {}
        }
    }
    assert_eq!(asked, ["debug", "debug", "write_file", "edit_file", "computer"]);
}

#[tokio::test]
async fn screenshots_follow_the_results_and_old_ones_go() {
    home();
    let shot = |n: u8| riven::picture::keep_screen(&image::RgbImage::from_pixel(40, 30, image::Rgb([n, 0, 0]))).unwrap();
    let call = |id: &str, name: &str| riven::llm::Call { id: id.into(), name: name.into(), args: "{}".into(), extra: None };
    let tool = |id: &str, name: &str, content: String| Msg::Tool { id: id.into(), name: name.into(), content, ok: true };
    let mut msgs = vec![Msg::User { text: "use it".into() }];
    for n in 0..8 {
        let calls = vec![call("a", "computer"), call("b", "strings")];
        msgs.push(Msg::Assistant(riven::llm::Assistant { calls, ..Default::default() }));
        msgs.push(tool("a", "computer", format!("done\n{}", shot(n))));
        // A string in a target that looks like a screenshot is only text.
        msgs.push(tool("b", "strings", shot(n)));
    }
    let m = mock(vec![calls(&[("list_dir", json!({"path": "."}))]), text("ok")]).await;
    let mut r = rig(&m, 100_000, BTreeMap::new(), Api::Chat).await;
    r.cmd.send(Cmd::Load(Box::new(riven::session::Meta::new("x".into())), msgs)).ok().unwrap();
    r.turn("go on", || Decision::No).await;
    let seen = m.seen.lock().unwrap();
    let images = |i: usize| seen[i]["messages"].to_string().matches("data:image/png").count();
    assert_eq!((images(0), images(1)), (8, 3));
    // Results of one step stay together; the screen comes after them.
    let roles: Vec<&str> = seen[0]["messages"].as_array().unwrap()[2..6].iter().map(|m| m["role"].as_str().unwrap()).collect();
    assert_eq!(roles, ["assistant", "tool", "tool", "user"]);
    assert!(seen[1]["messages"].to_string().contains("older screenshot removed"));
}

#[tokio::test]
async fn compacting_does_not_change_the_size_of_the_model() {
    let long = |c: &str| text(&c.repeat(400));
    let m = mock(vec![long("one "), long("two "), text("SUMMARY"), text("three"), text("SUMMARY"), text("four")]).await;
    let mut r = rig(&m, 900_000, BTreeMap::new(), Api::Chat).await;
    let sizes = |ev: &[Event]| -> Vec<usize> {
        ev.iter().filter_map(|e| if let Event::Usage { window, .. } = e { Some(*window) } else { None }).collect()
    };
    let mut seen = vec![];
    for step in ["a", "b", "/compact", "c", "/compact", "d"] {
        if step == "/compact" {
            r.cmd.send(Cmd::Compact(CancellationToken::new())).ok().unwrap();
            let ev = r.drain(|| Decision::No).await;
            assert_eq!(error(&ev), None);
            assert!(ev.iter().any(|e| matches!(e, Event::Notice(n) if n.contains("compacted"))));
            seen.extend(sizes(&ev));
        } else {
            seen.extend(sizes(&r.turn(step, || Decision::No).await));
        }
    }
    assert!(seen.len() > 6 && seen.iter().all(|n| *n == 900_000), "{seen:?}");
}

/// Not a test of its own: an engine whose emulator knows one function, `3 * a + 1`.
#[test]
fn engine_that_emulates() {
    if std::env::var_os("RIVEN_TEST_EMULATOR").is_none() {
        return;
    }
    println!();
    for l in std::io::stdin().lines() {
        let m: Value = serde_json::from_str(&l.unwrap()).unwrap();
        let r = match m["method"].as_str().unwrap() {
            "initialize" => json!({"capabilities": {"tools": {}}}),
            "tools/list" => {
                json!({"tools": [{"name": "emulate_function", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": true}}]})
            }
            "tools/call" => {
                let a = m["params"]["arguments"]["args"][0].as_str().unwrap();
                let a = u64::from_str_radix(&a[2..], 16).unwrap();
                let ret = a.wrapping_mul(3).wrapping_add(1);
                let v = json!({"status": "complete", "stop": {"reason": "returned"}, "return": {"rax": format!("{ret:#x}")},
                    "entry": {"arguments": [{"value": format!("{a:#x}")}]}, "memory_written": {"ranges": [], "total_ranges": 0}});
                json!({"content": [{"type": "text", "text": v.to_string()}]})
            }
            _ => continue,
        };
        println!("{}", json!({"jsonrpc": "2.0", "id": m["id"], "result": r}));
    }
}

/// Not a test of its own: the program that the next test checks.
#[test]
fn rewrite_to_be_checked() {
    let (Some(f), Ok(times)) = (std::env::var_os("RIVEN_CASES"), std::env::var("RIVEN_TEST_FACTOR")) else { return };
    println!();
    for l in std::fs::read_to_string(f).unwrap().lines() {
        let (n, a) = l.split_once(" int:0x").unwrap();
        let a = u64::from_str_radix(a, 16).unwrap() as u32;
        println!("RIVEN {n} {}", a.wrapping_mul(times.parse().unwrap()).wrapping_add(1));
    }
}

#[tokio::test]
async fn a_rewrite_is_verified_only_by_comparison() {
    let exe = std::env::current_exe().unwrap().display().to_string();
    let cmd = |times: u32| {
        let run = format!("'{exe}' --exact rewrite_to_be_checked --nocapture");
        if cfg!(windows) {
            format!("$env:RIVEN_TEST_FACTOR='{times}'; & {run}")
        } else {
            format!("RIVEN_TEST_FACTOR={times} {run}")
        }
    };
    let check = |times| json!({"target": "sample_scale", "cases": [[1], [7]], "path": "a.rs", "command": cmd(times)});
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("a.rs"), "x").unwrap();
    let m = mock(vec![
        calls(&[("mark_rewritten", json!({"target": "sample_scale", "path": "a.rs", "status": "verified"}))]),
        calls(&[("check_rewrite", check(2))]),
        calls(&[("check_rewrite", check(3))]),
        text("ok"),
    ])
    .await;
    let engine = McpServer {
        command: exe.clone(),
        args: ["--exact", "engine_that_emulates", "--nocapture"].map(String::from).to_vec(),
        env: BTreeMap::from([("RIVEN_TEST_EMULATOR".into(), "1".into())]),
        ..Default::default()
    };
    let mut r = rig(&m, 100_000, BTreeMap::from([("em".to_string(), engine)]), Api::Chat).await;
    r.tools.ws.set_project(d.path()).unwrap();
    // A file of its own, because notes are kept by content.
    let mut elf = std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples/elf-x64.so")).unwrap();
    elf.extend(b"proof");
    std::fs::write(d.path().join("p.so"), elf).unwrap();
    let b = r.tools.ws.open(&d.path().join("p.so")).unwrap();
    r.cmd.send(Cmd::Submit("go".into(), CancellationToken::new())).ok().unwrap();
    let (mut asked, mut marks) = (vec![], vec![]);
    loop {
        match tokio::time::timeout(Duration::from_secs(60), r.ev.recv()).await.expect("stuck").unwrap() {
            Event::Approve { scope, reply, .. } => {
                asked.push(scope);
                drop(reply.send(Decision::Once));
            }
            Event::ToolEnd { .. } => marks.extend(b.notes.read().unwrap().ports.values().map(|p| (p.status.clone(), p.checked))),
            Event::TurnEnd { error, .. } => break assert_eq!(error, None),
            _ => {}
        }
    }
    assert_eq!(asked, [format!("run_command: {}", cmd(2)), format!("run_command: {}", cmd(3))]);
    assert_eq!(marks, [("written".into(), 0), ("partial".into(), 0), ("verified".into(), 26)]);
    let seen = m.seen.lock().unwrap();
    let last = |i: usize| seen[i]["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap().to_string();
    assert!(last(1).contains("not `verified` yet"), "{}", last(1));
    assert!(last(2).contains("original 0x16\n    rewrite  0xf"), "{}", last(2));
    assert!(last(3).contains("agrees on 26 of 26; marked as verified"), "{}", last(3));
}

/// A step that uses this much.
fn costly(s: Step, input: u64, cached: u64) -> Step {
    let Step::Sse(mut ev) = s else { panic!() };
    ev.retain(|e| e.get("usage").is_none());
    ev.push(json!({"choices": [], "usage": {"prompt_tokens": input, "completion_tokens": 0, "prompt_tokens_details": {"cached_tokens": cached}}}));
    Step::Sse(ev)
}

#[tokio::test]
async fn a_budget_stops_the_work_and_can_be_raised() {
    use riven::budget::Budget;
    let look = |n: u64, cached| costly(calls(&[("list_dir", json!({"path": "."}))]), n, cached);
    let m = mock(vec![look(50_000, 49_500), look(450, 0), look(100, 0), text("done")]).await;
    let cfg = Config { budget: Some("1k".into()), ..Default::default() };
    let mut r = rig_with(cfg, &m, 1_000_000, BTreeMap::new(), Api::Chat).await;
    r.set_goal("a long job");
    let ev = r.turn("go", || Decision::No).await;
    let notes: Vec<&String> = ev.iter().filter_map(|e| if let Event::Notice(n) = e { Some(n) } else { None }).collect();
    assert_eq!(error(&ev), None);
    assert_eq!(notes.iter().filter(|n| n.starts_with("budget: ")).count(), 1, "{notes:?}");
    assert!(notes.last().unwrap().contains("the budget is used up"), "{notes:?}");
    assert_eq!((r.status(), m.seen.lock().unwrap().len()), (riven::goal::Status::Paused, 3));
    // Asking again does not get around it, but raising it does.
    r.turn("go on", || Decision::No).await;
    assert_eq!(m.seen.lock().unwrap().len(), 3);
    *r.shared.budget.lock().unwrap() = Some(Budget::parse("1k").unwrap());
    assert_eq!(said(&r.turn("go on", || Decision::No).await), "done");
}

#[tokio::test]
async fn a_swarm_has_its_own_model_and_shares_the_budget() {
    let m = routed(|who, after| match (who, after.len()) {
        ("lead", 0) => swarm(&["a", "b", "c", "d", "e", "f"]),
        ("lead", _) => text("ok"),
        _ => costly(text("report"), 1000, 0),
    })
    .await;
    let cfg = Config { swarm_model: Some("small-one".into()), budget: Some("1k".into()), ..Default::default() };
    let mut r = rig_with(cfg, &m.mock, 100_000, BTreeMap::new(), Api::Chat).await;
    let ev = r.turn("go", || Decision::No).await;
    let out = ev.iter().find_map(|e| if let Event::ToolEnd { out, .. } = e { Some(out.text.clone()) } else { None }).unwrap();
    assert!(out.starts_with("4 of 6 workers finished") && out.contains("Not started."), "{out}");
    let models: Vec<String> = m.mock.seen.lock().unwrap().iter().map(|v| v["model"].as_str().unwrap().into()).collect();
    assert_eq!(models, ["claude-opus-5-6", "small-one", "small-one", "small-one", "small-one"], "and the lead stops as well");
    // A mistake in the configuration is said, not worked around.
    let m = routed(|_, after| if after.is_empty() { swarm(&["a"]) } else { text("ok") }).await;
    let cfg = Config { swarm_provider: Some("nowhere".into()), ..Default::default() };
    let mut r = rig_with(cfg, &m.mock, 100_000, BTreeMap::new(), Api::Chat).await;
    r.turn("go", || Decision::No).await;
    assert!(m.mock.result().contains("unknown provider `nowhere`"));
}

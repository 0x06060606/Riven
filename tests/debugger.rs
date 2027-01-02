//! The debugger, on a copy of this test program itself.
#![cfg(all(windows, target_arch = "x86_64"))]

use riven::debug;
use riven::tools::{Workspace, native};
use serde_json::{Value, json};
use std::hint::black_box;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

#[repr(C)]
struct Unit {
    health: i32,
    speed: f32,
    name: [u8; 16],
    next: *const Unit,
}

static CALLS: AtomicU32 = AtomicU32::new(0);

#[inline(never)]
extern "C" fn heal(u: &mut Unit, by: i32) -> i32 {
    u.health = black_box(u.health + by);
    CALLS.fetch_add(1, Ordering::Relaxed);
    u.health
}

#[inline(never)]
extern "C" fn tick(u: &mut Unit, label: *const u8) -> i32 {
    black_box(label);
    let a = heal(u, 2);
    black_box(heal(u, black_box(-2)) + a)
}

/// Not a test of its own: what the next ones debug. Two threads call the same
/// functions, and every result is checked, so that damage shows.
#[test]
fn debuggee() {
    let Ok(ms) = std::env::var("RIVEN_TEST_DEBUGGEE") else { return };
    let until = Instant::now() + Duration::from_millis(ms.parse().unwrap());
    let work = move || {
        let mut u = Unit { health: 100, speed: 1.5, name: *b"medic\0\0\0\0\0\0\0\0\0\0\0", next: std::ptr::null() };
        while Instant::now() < until {
            assert_eq!(tick(&mut u, c"hello from tick".as_ptr().cast()), 202);
            std::thread::sleep(Duration::from_millis(2));
        }
    };
    let other = std::thread::spawn(work);
    work();
    other.join().unwrap();
    assert!(CALLS.load(Ordering::Relaxed) > 10);
}

struct Rig(Workspace);

impl Rig {
    fn go(&self, v: Value) -> Result<String, String> {
        debug::run(&self.0, &v, &CancellationToken::new()).map(|o| o.text).map_err(|e| format!("{e:#}"))
    }
    fn ok(&self, v: Value) -> String {
        self.go(v.clone()).unwrap_or_else(|e| panic!("{v}: {e}"))
    }
}

/// There is one debugger, so this is one test.
#[test]
fn a_program_is_debugged_and_left_unharmed() {
    if std::env::var_os("RIVEN_TEST_DEBUGGEE").is_some() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    unsafe { std::env::set_var("RIVEN_HOME", d.path().join("home")) };
    let exe = std::env::current_exe().unwrap();
    let r = Rig(Workspace::new(d.path().into()));
    let b = r.0.open(&exe).unwrap();
    // This is the same program, so its functions are at the same offsets.
    let base = unsafe { GetModuleHandleW(std::ptr::null()) } as u64;
    let at = |f: usize| format!("{:#x}", f as u64 - base + b.img.base);
    let note = |n: &str, a: Value| native::run(&r.0, n, &a).unwrap();
    note("annotate", json!({"target": at(tick as *const () as usize), "name": "tick"}));
    note("annotate", json!({"target": at(heal as *const () as usize), "name": "heal"}));
    note(
        "define_struct",
        json!({"name": "Unit", "fields": [{"offset": 0, "name": "health", "type": "int"}, {"offset": 4, "name": "speed", "type": "float"},
        {"offset": 8, "name": "name", "type": "char[16]"}, {"offset": 24, "name": "next", "type": "Unit*"}]}),
    );
    assert!(r.go(json!({"action": "registers"})).unwrap_err().contains("nothing is being debugged"));

    // Started by Riven.
    unsafe { std::env::set_var("RIVEN_TEST_DEBUGGEE", "60000") };
    let args = "--exact debuggee --nocapture";
    let o = r.ok(json!({"action": "start", "args": args}));
    assert!(o.contains("breakpoint at"), "stops where its code begins: {o}");
    assert!(r.go(json!({"action": "start", "args": args})).unwrap_err().contains("already being debugged"));
    assert_eq!(debug::held().as_deref(), exe.file_name().and_then(|n| n.to_str()));
    r.ok(json!({"action": "break", "target": "tick"}));
    let o = r.ok(json!({"action": "continue"}));
    assert!(o.contains("breakpoint at tick"), "{o}");
    let o = r.ok(json!({"action": "registers"}));
    assert!(o.contains("hello from tick") && o.contains("tick"), "{o}");
    let o = r.ok(json!({"action": "read", "target": "rcx", "as": "Unit"}));
    assert!(o.contains("100 (0x64)") && o.contains("1.5") && o.contains("\"medic\""), "{o}");
    assert!(r.ok(json!({"action": "read", "target": "rdx", "as": "string"})).contains("hello from tick"));
    // Over and into calls, with the breakpoint still set.
    r.ok(json!({"action": "break", "target": "heal"}));
    let o = r.ok(json!({"action": "continue"}));
    assert!(o.contains("breakpoint at heal"), "{o}");
    let o = r.ok(json!({"action": "stack"}));
    assert!(o.contains("  rsp+0x0  tick+"), "called from tick: {o}");
    r.ok(json!({"action": "clear", "target": "heal"}));
    for _ in 0..30 {
        let o = r.ok(json!({"action": "step", "over": true}));
        assert!(o.starts_with("stepped") || o.contains("breakpoint at tick"), "{o}");
    }
    r.ok(json!({"action": "clear"}));
    // Calls are noted without stopping, while two threads run into them.
    r.ok(json!({"action": "break", "target": "heal", "log": true}));
    let o = r.ok(json!({"action": "continue", "seconds": 1}));
    assert!(o.contains("goes on running") && o.matches("heal (").count() > 20 && o.contains("rdx=0x2 "), "{o}");
    r.ok(json!({"action": "clear"}));
    // Which functions run.
    let o = r.ok(json!({"action": "trace", "seconds": 2}));
    assert!(o.contains("  tick (") && o.contains("  heal ("), "{o}");
    let o = r.ok(json!({"action": "trace", "seconds": 1, "fresh": true}));
    assert!(!o.contains("  tick ("), "{o}");
    assert!(r.go(json!({"action": "registers"})).unwrap_err().contains("is running"));
    let o = r.ok(json!({"action": "pause"}));
    assert!(o.starts_with("paused"), "{o}");
    let pid: u32 =
        r.ok(json!({"action": "status"})).split("process ").nth(1).unwrap().split(')').next().unwrap().parse().unwrap();
    assert!(r.ok(json!({"action": "stop"})).contains("let go"));
    assert!(debug::held().is_none());
    let list = std::process::Command::new("tasklist").args(["/FI", &format!("PID eq {pid}")]).output().unwrap();
    assert!(!String::from_utf8_lossy(&list.stdout).contains(&pid.to_string()), "what Riven started ends with it");

    // Started by someone else. Let go at a bad moment, several times.
    unsafe { std::env::set_var("RIVEN_TEST_DEBUGGEE", "9000") };
    let mut child = std::process::Command::new(&exe).args(args.split(' ')).stdout(std::process::Stdio::null()).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    for round in 0..4 {
        let o = r.ok(json!({"action": "attach", "process": child.id()}));
        assert!(o.contains("attached"), "{o}");
        r.ok(json!({"action": "break", "target": "heal", "log": round % 2 == 0}));
        r.ok(json!({"action": "continue", "seconds": 1}));
        if round == 3 {
            r.ok(json!({"action": "clear"}));
            r.ok(json!({"action": "trace", "seconds": 1}));
        }
        r.ok(json!({"action": "stop"}));
    }
    let end = child.wait().unwrap();
    assert!(end.success(), "the program was damaged: {end}");
}

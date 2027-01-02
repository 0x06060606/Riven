//! A debugger on the Windows debug API.
//!
//! Everything that touches the program happens on one thread, because Windows
//! delivers debug events only to the thread that started or attached.

use super::Action;
use crate::re::Binary;
use crate::tools::{Output, Workspace};
use anyhow::{Result, anyhow, bail};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
use windows_sys::Win32::System::Diagnostics::Debug::*;
use windows_sys::Win32::System::Threading::*;

const FULL: u32 = 0x10_000b; // CONTEXT_FULL on x64
const TRAP: u32 = 0x100;

#[repr(align(16))]
struct Context(CONTEXT);

pub struct Module {
    base: u64,
    size: u64,
    path: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Stop,
    /// Note the arguments and go on.
    Log,
    /// Part of a trace: counts once.
    Once,
    /// The end of a step over a call, for one thread.
    Temp(u32),
}

struct Bp {
    old: u8,
    kind: Kind,
}

/// The program stands still, and this thread has something to report.
struct Halt {
    tid: u32,
    status: NTSTATUS,
}

struct Stepping {
    tid: u32,
    left: u32,
    over: bool,
}

/// Someone waits for the program to stop.
struct Waiter {
    reply: Sender<Result<String>>,
    until: Instant,
    cancel: CancellationToken,
    trace: bool,
}

pub struct Dbg {
    pid: u32,
    process: HANDLE,
    path: PathBuf,
    main: u32,
    threads: BTreeMap<u32, HANDLE>,
    modules: Vec<Module>,
    bps: HashMap<u64, Bp>,
    /// Breakpoints that are gone, but that a thread may just have run into.
    retired: HashSet<u64>,
    /// Breakpoints to put back once a thread is past them.
    rearm: HashMap<u32, u64>,
    /// Threads that were told to stop after one instruction and have not yet. If
    /// that came unexpectedly, it would end the program.
    trapped: HashSet<u32>,
    step: Option<Stepping>,
    halt: Option<Halt>,
    /// The thread that is looked at while the program stands still.
    cur: u32,
    launched: bool,
    /// The first break, which Windows makes itself, has come.
    begun: bool,
    pausing: bool,
    /// Letting go: whatever still arrives from the debugger itself is swallowed.
    ending: bool,
    ended: Option<u32>,
    /// Breakpoints in modules that are not loaded yet.
    wanted: Vec<(Arc<Binary>, u64, Kind)>,
    files: Vec<Arc<Binary>>,
    log: Vec<String>,
    hits: Vec<u64>,
    seen: HashSet<u64>,
    waiter: Option<Waiter>,
}

type Job = Box<dyn FnOnce(&mut Dbg) -> Result<String> + Send>;

enum Cmd {
    /// Do something now.
    Do(Job, Sender<Result<String>>),
    /// Do something, then let the program run until it stops.
    Run(Job, Waiter),
    End,
}

struct Session {
    tx: Sender<Cmd>,
    title: String,
    thread: std::thread::JoinHandle<()>,
}

static SESSION: Mutex<Option<Session>> = Mutex::new(None);

fn last_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

impl Dbg {
    // ---- memory and registers ------------------------------------------------

    fn read(&self, at: u64, n: usize) -> Vec<u8> {
        let mut b = vec![0u8; n];
        let mut got = 0;
        unsafe { ReadProcessMemory(self.process, at as *const c_void, b.as_mut_ptr().cast(), n, &mut got) };
        if got == 0 && n > 1 {
            // Part of it may still be there, up to the next page.
            let m = ((at | 0xfff) + 1 - at) as usize;
            return if m < n { self.read(at, m) } else { vec![] };
        }
        b.truncate(got);
        // Show the program as it is without the breakpoints.
        for (a, p) in &self.bps {
            if let Some(x) = a.checked_sub(at).and_then(|i| b.get_mut(i as usize)).filter(|x| **x == 0xcc) {
                *x = p.old;
            }
        }
        b
    }

    fn word(&self, at: u64) -> Option<u64> {
        Some(u64::from_le_bytes(self.read(at, 8).try_into().ok()?))
    }

    fn poke(&self, at: u64, byte: u8) -> bool {
        let mut n = 0;
        let p = at as *const c_void;
        unsafe {
            let ok = WriteProcessMemory(self.process, p, (&raw const byte).cast(), 1, &mut n) != 0;
            FlushInstructionCache(self.process, p, 1);
            ok && n == 1
        }
    }

    fn context(&self, tid: u32) -> Result<Context> {
        let mut c: Context = unsafe { std::mem::zeroed() };
        c.0.ContextFlags = FULL;
        let h = self.threads.get(&tid).ok_or_else(|| anyhow!("thread {tid} has ended"))?;
        if unsafe { GetThreadContext(*h, &mut c.0) } == 0 {
            bail!("cannot read the registers: {}", last_error());
        }
        Ok(c)
    }

    fn set_context(&self, tid: u32, c: &Context) -> Result<()> {
        let h = self.threads.get(&tid).ok_or_else(|| anyhow!("thread {tid} has ended"))?;
        if unsafe { SetThreadContext(*h, &c.0) } == 0 {
            bail!("cannot set the registers: {}", last_error());
        }
        Ok(())
    }

    /// Have a thread stop again after one instruction.
    fn trap(&mut self, tid: u32) -> Result<()> {
        let mut c = self.context(tid)?;
        c.0.EFlags |= TRAP;
        self.set_context(tid, &c)?;
        self.trapped.insert(tid);
        Ok(())
    }

    /// Take that back.
    fn untrap(&mut self, tid: u32) {
        let Some(h) = self.threads.get(&tid).copied().filter(|_| self.trapped.contains(&tid)) else { return };
        // The registers of a running thread cannot be changed.
        unsafe { SuspendThread(h) };
        if let Ok(mut c) = self.context(tid) {
            c.0.EFlags &= !TRAP;
            if self.set_context(tid, &c).is_ok() {
                self.trapped.remove(&tid);
            }
        }
        unsafe { ResumeThread(h) };
    }

    // ---- breakpoints ---------------------------------------------------------

    fn arm(&mut self, at: u64, kind: Kind) -> Result<()> {
        if let Some(p) = self.bps.get_mut(&at) {
            // One that stops counts for more than one that only watches.
            if !matches!(p.kind, Kind::Stop) {
                p.kind = kind;
            }
            return Ok(());
        }
        let Some(old) = self.read(at, 1).first().copied() else { bail!("{at:#x} is not readable in the program") };
        self.bps.insert(at, Bp { old, kind });
        if !self.poke(at, 0xcc) {
            self.bps.remove(&at);
            bail!("cannot set a breakpoint at {at:#x}: {}", last_error());
        }
        Ok(())
    }

    fn disarm(&mut self, at: u64) {
        if let Some(p) = self.bps.remove(&at) {
            self.poke(at, p.old);
            self.retired.insert(at);
        }
    }

    // ---- names ---------------------------------------------------------------

    /// The module of the program that a file of the workspace was loaded as.
    fn module(&self, b: &Binary) -> Option<&Module> {
        let same = |a: &Path, c: &Path| a.to_string_lossy().eq_ignore_ascii_case(&c.to_string_lossy());
        let named =
            |m: &&Module| m.path.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(&b.img.file_name()));
        self.modules.iter().find(|m| same(&m.path, &b.img.path)).or_else(|| self.modules.iter().find(named))
    }

    fn file(&self, m: &Module) -> Option<&Arc<Binary>> {
        self.files.iter().find(|b| self.module(b).is_some_and(|x| x.base == m.base))
    }

    fn describe(&self, at: u64) -> String {
        let Some(m) = self.modules.iter().find(|m| at >= m.base && at < m.base + m.size) else { return format!("rt:{at:#x}") };
        let name = m.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        match self.file(m) {
            Some(b) => {
                let va = at - m.base + b.img.base;
                format!("{} ({va:#x} in {name})", b.place(va))
            }
            None => format!("{name}+{:#x}", at - m.base),
        }
    }

    /// A value with what it seems to be.
    fn value(&self, v: u64) -> String {
        if v < 0x10000 {
            return format!("{v:#x}");
        }
        if self.modules.iter().any(|m| v >= m.base && v < m.base + m.size) {
            let text = preview(&self.read(v, 64)).map(|s| format!(" -> {s:?}")).unwrap_or_default();
            return format!("{v:#x} = {}{text}", self.describe(v));
        }
        let b = self.read(v, 64);
        match preview(&b) {
            Some(s) => format!("{v:#x} -> {s:?}"),
            None if b.is_empty() => format!("{v:#x}"),
            None => format!("{v:#x} (memory)"),
        }
    }

    fn arguments(&self, c: &CONTEXT) -> String {
        format!("rcx={} rdx={} r8={} r9={}", self.value(c.Rcx), self.value(c.Rdx), self.value(c.R8), self.value(c.R9))
    }

    fn here(&self) -> String {
        let Ok(c) = self.context(self.cur) else { return "no thread to look at".into() };
        let at = c.0.Rip;
        let mut o = format!("thread {} at {}", self.cur, self.describe(at));
        for (addr, text) in self.code(at, 6) {
            o.push_str(&format!("\n  {}{:#x}  {text}", if addr == at { "> " } else { "  " }, addr));
        }
        o
    }

    fn code(&self, at: u64, n: usize) -> Vec<(u64, String)> {
        use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
        let b = self.read(at, n * 15);
        let mut f = IntelFormatter::new();
        let mut out = vec![];
        for i in Decoder::with_ip(64, &b, at, DecoderOptions::NONE).iter().take(n) {
            let mut s = String::new();
            f.format(&i, &mut s);
            let t = i.near_branch_target();
            if t != 0 {
                s.push_str(&format!("  ; {}", self.describe(t)));
            }
            out.push((i.ip(), s));
        }
        out
    }
}

/// Text at the start of some memory, if it looks like text.
fn preview(b: &[u8]) -> Option<String> {
    let plain = |c: &u8| (0x20..0x7f).contains(c);
    let narrow: Vec<u8> = b.iter().copied().take_while(plain).collect();
    if narrow.len() >= 4 {
        return Some(String::from_utf8_lossy(&narrow).into_owned());
    }
    let pairs = b.as_chunks::<2>().0;
    let wide: Vec<u8> = pairs.iter().take_while(|c| c[1] == 0 && plain(&c[0])).map(|c| c[0]).collect();
    (wide.len() >= 4).then(|| String::from_utf8_lossy(&wide).into_owned())
}

// ---- events --------------------------------------------------------------------

impl Dbg {
    /// Wait a moment for something to happen. Gives the reason if the program
    /// stands still now.
    fn wait(&mut self, ms: u32) -> Option<String> {
        let mut e: DEBUG_EVENT = unsafe { std::mem::zeroed() };
        if unsafe { WaitForDebugEventEx(&mut e, ms) } == 0 {
            return None;
        }
        let tid = e.dwThreadId;
        let mut status = DBG_CONTINUE;
        let stop = match e.dwDebugEventCode {
            CREATE_PROCESS_DEBUG_EVENT => {
                let i = unsafe { e.u.CreateProcessInfo };
                (self.process, self.main) = (i.hProcess, tid);
                self.threads.insert(tid, i.hThread);
                self.add_module(i.lpBaseOfImage as u64, i.hFile);
                if self.launched
                    && let Some(at) = i.lpStartAddress.map(|f| f as usize as u64)
                {
                    let _ = self.arm(at, Kind::Stop);
                }
                None
            }
            CREATE_THREAD_DEBUG_EVENT => {
                self.threads.insert(tid, unsafe { e.u.CreateThread }.hThread);
                None
            }
            EXIT_THREAD_DEBUG_EVENT => {
                self.threads.remove(&tid);
                self.rearm.remove(&tid);
                self.trapped.remove(&tid);
                None
            }
            EXIT_PROCESS_DEBUG_EVENT => {
                let code = unsafe { e.u.ExitProcess }.dwExitCode;
                self.ended = Some(code);
                self.threads.clear();
                Some(format!("the program ended with exit code {code:#x}"))
            }
            LOAD_DLL_DEBUG_EVENT => {
                let i = unsafe { e.u.LoadDll };
                self.add_module(i.lpBaseOfDll as u64, i.hFile);
                None
            }
            UNLOAD_DLL_DEBUG_EVENT => {
                let base = unsafe { e.u.UnloadDll }.lpBaseOfDll as u64;
                if let Some(i) = self.modules.iter().position(|m| m.base == base) {
                    let m = self.modules.remove(i);
                    self.bps.retain(|a, _| *a < m.base || *a >= m.base + m.size);
                }
                None
            }
            OUTPUT_DEBUG_STRING_EVENT => {
                let i = unsafe { e.u.DebugString };
                let n = (i.nDebugStringLength as usize).min(400) * if i.fUnicode != 0 { 2 } else { 1 };
                let b = self.read(i.lpDebugStringData as u64, n);
                let s = if i.fUnicode != 0 {
                    String::from_utf16_lossy(&b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>())
                } else {
                    String::from_utf8_lossy(&b).into_owned()
                };
                self.note(format!("debug output: {:?}", s.trim_end_matches(['\0', '\r', '\n'])));
                None
            }
            EXCEPTION_DEBUG_EVENT => {
                let i = unsafe { e.u.Exception };
                let (code, at) = (i.ExceptionRecord.ExceptionCode, i.ExceptionRecord.ExceptionAddress as u64);
                let (s, stop) = self.exception(tid, code, at, i.dwFirstChance != 0);
                status = s;
                stop
            }
            _ => None,
        };
        if stop.is_some() && self.ended.is_none() {
            self.halt = Some(Halt { tid, status });
        } else {
            unsafe { ContinueDebugEvent(self.pid, tid, status) };
        }
        stop
    }

    fn note(&mut self, s: String) {
        // A program can go on like this forever.
        if self.log.len() < 300 {
            self.log.push(s);
        } else if self.log.len() == 300 {
            self.log.push("… and more, which is not kept".into());
        }
    }

    fn add_module(&mut self, base: u64, file: HANDLE) {
        let mut b = [0u16; 1024];
        let n = unsafe { GetFinalPathNameByHandleW(file, b.as_mut_ptr(), b.len() as u32, 0) } as usize;
        if !file.is_null() {
            unsafe { CloseHandle(file) };
        }
        let path = String::from_utf16_lossy(&b[..n.min(b.len())]);
        // The size is in the headers, which are mapped as well.
        let head = self.read(base, 0x1000);
        let u32_at = |o: usize| Some(u32::from_le_bytes(head.get(o..o + 4)?.try_into().ok()?));
        let size = u32_at(0x3c).and_then(|pe| u32_at(pe as usize + 0x50)).unwrap_or(0x1000) as u64;
        self.modules.push(Module { base, size, path: path.trim_start_matches(r"\\?\").into() });
        for (b, va, kind) in std::mem::take(&mut self.wanted) {
            match self.runtime(&b, va) {
                Some(at) => drop(self.arm(at, kind)),
                None => self.wanted.push((b, va, kind)),
            }
        }
    }

    fn runtime(&self, b: &Binary, va: u64) -> Option<u64> {
        self.module(b).map(|m| va - b.img.base + m.base)
    }

    fn exception(&mut self, tid: u32, code: NTSTATUS, at: u64, first: bool) -> (NTSTATUS, Option<String>) {
        let go = (DBG_CONTINUE, None);
        match code {
            EXCEPTION_BREAKPOINT => {
                if let Some(kind) = self.bps.get(&at).map(|p| p.kind) {
                    return (DBG_CONTINUE, self.hit(tid, at, kind));
                }
                if self.retired.contains(&at) {
                    self.back_to(tid, at);
                    return go;
                }
                if !self.begun {
                    self.begun = true;
                    self.cur = self.main;
                    // A program that was started stops again where its code begins.
                    return (DBG_CONTINUE, (!self.launched).then(|| "attached; the program stands still".into()));
                }
                if std::mem::take(&mut self.pausing) {
                    self.cur = self.main;
                    return (DBG_CONTINUE, Some("paused".into()));
                }
                (DBG_EXCEPTION_NOT_HANDLED, None)
            }
            EXCEPTION_SINGLE_STEP => {
                let ours = self.trapped.remove(&tid);
                let past = self.rearm.remove(&tid);
                if let Some(a) = past.filter(|a| self.bps.contains_key(a)) {
                    self.poke(a, 0xcc);
                }
                if self.step.as_ref().is_some_and(|s| s.tid == tid) {
                    return (DBG_CONTINUE, self.stepped(tid));
                }
                if ours || past.is_some() || self.ending { go } else { (DBG_EXCEPTION_NOT_HANDLED, None) }
            }
            _ if first => {
                // Programs handle many of these themselves.
                if code != 0x406d_1388 {
                    let s = format!("exception {:#x} at {}", code as u32, self.describe(at));
                    self.note(s);
                }
                (DBG_EXCEPTION_NOT_HANDLED, None)
            }
            _ => {
                self.cur = tid;
                (
                    DBG_EXCEPTION_NOT_HANDLED,
                    Some(format!("the program crashed: exception {:#x}, which it does not handle", code as u32)),
                )
            }
        }
    }

    /// Undo that the breakpoint instruction itself was run.
    fn back_to(&self, tid: u32, at: u64) {
        if let Ok(mut c) = self.context(tid) {
            c.0.Rip = at;
            let _ = self.set_context(tid, &c);
        }
    }

    fn hit(&mut self, tid: u32, at: u64, kind: Kind) -> Option<String> {
        self.back_to(tid, at);
        match kind {
            Kind::Once => {
                self.hits.push(at);
                self.disarm(at);
                None
            }
            Kind::Log => {
                let s = match self.context(tid) {
                    Ok(c) => format!("{}  {}", self.describe(at), self.arguments(&c.0)),
                    Err(_) => self.describe(at),
                };
                self.note(s);
                self.pass(tid, at);
                None
            }
            Kind::Stop => {
                (self.cur, self.step) = (tid, None);
                Some(format!("breakpoint at {}", self.describe(at)))
            }
            // Another thread came by the end of this one's step.
            Kind::Temp(t) if t != tid => {
                self.pass(tid, at);
                None
            }
            Kind::Temp(_) => {
                self.disarm(at);
                if let Some(a) = self.rearm.remove(&tid) {
                    self.poke(a, 0xcc);
                }
                self.stepped(tid)
            }
        }
    }

    /// Let a thread run the instruction under a breakpoint, and put it back.
    fn pass(&mut self, tid: u32, at: u64) {
        if let Some(p) = self.bps.get(&at) {
            self.poke(at, p.old);
            self.rearm.insert(tid, at);
            let _ = self.trap(tid);
        }
    }

    fn stepped(&mut self, tid: u32) -> Option<String> {
        let s = self.step.as_mut()?;
        s.left = s.left.saturating_sub(1);
        let over = s.over;
        if s.left == 0 {
            (self.cur, self.step) = (tid, None);
            return Some("stepped".into());
        }
        // A breakpoint on the way ends it.
        let at = self.context(tid).map(|c| c.0.Rip).unwrap_or(0);
        if self.bps.get(&at).is_some_and(|p| p.kind == Kind::Stop) {
            (self.cur, self.step) = (tid, None);
            return Some(format!("breakpoint at {}", self.describe(at)));
        }
        self.one(tid, over);
        None
    }

    /// Prepare a single step.
    fn one(&mut self, tid: u32, over: bool) {
        let Ok(c) = self.context(tid) else { return };
        let at = c.0.Rip;
        let call = over.then(|| self.after_call(at)).flatten();
        if self.bps.contains_key(&at) {
            self.pass(tid, at);
        }
        match call {
            Some(next) if self.arm(next, Kind::Temp(tid)).is_ok() => {
                self.untrap(tid);
            }
            _ => drop(self.trap(tid)),
        }
    }

    fn after_call(&self, at: u64) -> Option<u64> {
        let b = self.read(at, 15);
        let i = iced_x86::Decoder::with_ip(64, &b, at, iced_x86::DecoderOptions::NONE).decode();
        i.mnemonic().eq(&iced_x86::Mnemonic::Call).then(|| i.next_ip())
    }

    /// Let the program run again.
    fn resume(&mut self) {
        let Some(h) = self.halt.take() else { return };
        // Whoever stands on a breakpoint has to get past it first.
        for tid in self.threads.keys().copied().collect::<Vec<_>>() {
            if self.step.as_ref().is_none_or(|s| s.tid != tid)
                && !self.rearm.contains_key(&tid)
                && let Ok(c) = self.context(tid)
                && self.bps.contains_key(&c.0.Rip)
                && (tid == h.tid || self.cur == tid)
            {
                self.pass(tid, c.0.Rip);
            }
        }
        unsafe { ContinueDebugEvent(self.pid, h.tid, h.status) };
    }
}

// ---- the thread ------------------------------------------------------------------

impl Dbg {
    fn answer(&mut self, why: &str) {
        let Some(w) = self.waiter.take() else {
            // Nobody was waiting, so it is said with the next answer.
            return self.note(why.to_string());
        };
        let mut o = why.to_string();
        if !self.log.is_empty() {
            o.push_str(&format!("\n\nmeanwhile:\n{}", std::mem::take(&mut self.log).join("\n")));
        }
        if self.halt.is_some() {
            o.push_str(&format!("\n\n{}", self.here()));
        }
        let _ = w.reply.send(Ok(o));
    }

    /// End a trace, and say what ran.
    fn traced(&mut self) -> String {
        let left: Vec<u64> = self.bps.iter().filter(|b| b.1.kind == Kind::Once).map(|b| *b.0).collect();
        left.iter().for_each(|a| self.disarm(*a));
        let hits = std::mem::take(&mut self.hits);
        let lines: Vec<String> = hits.iter().take(300).map(|a| format!("  {}", self.describe(*a))).collect();
        let more = if hits.len() > 300 { format!("\n  … {} more", hits.len() - 300) } else { String::new() };
        let n = hits.len();
        self.seen.extend(hits);
        format!("{n} functions ran, in the order of their first call:\n{}{more}", lines.join("\n"))
    }

    fn serve(mut self, rx: Receiver<Cmd>) {
        loop {
            let still = self.halt.is_some() || self.ended.is_some();
            let cmd = if still {
                rx.recv().map_err(|_| RecvTimeoutError::Disconnected)
            } else {
                if let Some(why) = self.wait(20) {
                    let why =
                        if self.waiter.as_ref().is_some_and(|w| w.trace) { format!("{why}\n{}", self.traced()) } else { why };
                    self.answer(&why);
                }
                rx.recv_timeout(Duration::ZERO)
            };
            match cmd {
                Ok(Cmd::Do(f, reply)) => drop(reply.send(f(&mut self))),
                Ok(Cmd::Run(f, w)) => match f(&mut self) {
                    Ok(_) if self.ended.is_some() => drop(w.reply.send(Err(anyhow!("the program has ended")))),
                    Ok(_) => {
                        self.waiter = Some(w);
                        self.resume();
                    }
                    Err(e) => drop(w.reply.send(Err(e))),
                },
                Ok(Cmd::End) | Err(RecvTimeoutError::Disconnected) => return self.end(),
                Err(RecvTimeoutError::Timeout) => {}
            }
            if let Some(w) = self.waiter.as_ref().filter(|w| Instant::now() > w.until || w.cancel.is_cancelled()) {
                let (stopped, trace) = (w.cancel.is_cancelled(), w.trace);
                let why = if trace { self.traced() } else { "nothing stopped it; the program goes on running".into() };
                self.answer(&if stopped { format!("cancelled by the analyst; the program goes on running\n{why}") } else { why });
            }
        }
    }

    /// Let go of the program, leaving nothing of the debugger in it.
    fn end(mut self) {
        if self.ended.is_some() {
            return;
        }
        if self.launched {
            unsafe { TerminateProcess(self.process, 1) };
            self.step = None;
            self.resume();
            let t = Instant::now();
            while self.ended.is_none() && t.elapsed() < Duration::from_secs(3) {
                self.wait(20);
                if let Some(h) = self.halt.take() {
                    unsafe { ContinueDebugEvent(self.pid, h.tid, h.status) };
                }
            }
            return;
        }
        (self.step, self.ending) = (None, true);
        for a in self.bps.keys().copied().collect::<Vec<_>>() {
            self.disarm(a);
        }
        for tid in self.trapped.iter().copied().collect::<Vec<_>>() {
            self.untrap(tid);
        }
        self.rearm.clear();
        self.resume();
        // Threads that have just run into a breakpoint are still to be helped.
        for _ in 0..10 {
            self.wait(10);
            self.resume();
        }
        unsafe { DebugActiveProcessStop(self.pid) };
    }
}

// ---- actions ---------------------------------------------------------------------

enum Begin {
    Launch { path: PathBuf, args: String },
    Attach { pid: u32, path: PathBuf },
}

fn begin(how: Begin, files: Vec<Arc<Binary>>, cancel: &CancellationToken) -> Result<String> {
    let mut slot = SESSION.lock().unwrap();
    if let Some(s) = slot.as_ref().filter(|s| !s.thread.is_finished()) {
        bail!("{} is already being debugged; `stop` ends that first", s.title);
    }
    let title = match &how {
        Begin::Launch { path, .. } | Begin::Attach { path, .. } => {
            path.file_name().unwrap_or_default().to_string_lossy().into_owned()
        }
    };
    let (tx, rx) = channel();
    let (reply, result) = channel();
    let w =
        Waiter { reply: reply.clone(), until: Instant::now() + Duration::from_secs(20), cancel: cancel.clone(), trace: false };
    let thread = std::thread::Builder::new().name("debugger".into()).spawn(move || match open(how) {
        Ok(mut d) => {
            (d.files, d.waiter) = (files, Some(w));
            d.serve(rx);
        }
        Err(e) => drop(reply.send(Err(e))),
    })?;
    *slot = Some(Session { tx, title, thread });
    drop(slot);
    result.recv().map_err(|_| anyhow!("the debugger stopped unexpectedly"))?
}

/// Runs on the debugger thread.
fn open(how: Begin) -> Result<Dbg> {
    let (pid, path, launched) = match how {
        Begin::Launch { path, args } => {
            let mut line = wide(&format!("\"{}\" {args}", path.display()));
            let (app, dir) = (wide(&path.to_string_lossy()), wide(&path.parent().unwrap_or(&path).to_string_lossy()));
            let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
            si.cb = size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
            let flags = DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_CONSOLE;
            let ok = unsafe {
                CreateProcessW(app.as_ptr(), line.as_mut_ptr(), null(), null(), 0, flags, null(), dir.as_ptr(), &si, &mut pi)
            };
            if ok == 0 {
                bail!("cannot start {}: {}", path.display(), last_error());
            }
            // The debug events bring handles of their own.
            unsafe {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            (pi.dwProcessId, path, true)
        }
        Begin::Attach { pid, path } => {
            if unsafe { DebugActiveProcess(pid) } == 0 {
                bail!(
                    "cannot attach to {pid}: {}. A program that runs as administrator needs Riven to do so as well",
                    last_error()
                );
            }
            unsafe { DebugSetProcessKillOnExit(0) };
            (pid, path, false)
        }
    };
    Ok(Dbg {
        pid,
        process: null_mut(),
        path,
        main: 0,
        threads: BTreeMap::new(),
        modules: vec![],
        bps: HashMap::new(),
        retired: HashSet::new(),
        rearm: HashMap::new(),
        trapped: HashSet::new(),
        step: None,
        halt: None,
        cur: 0,
        launched,
        begun: false,
        pausing: false,
        ending: false,
        ended: None,
        wanted: vec![],
        files: vec![],
        log: vec![],
        hits: vec![],
        seen: HashSet::new(),
        waiter: None,
    })
}

/// Running programs as (id, path), and whether they are 64-bit.
fn find_process(what: &str) -> Result<(u32, PathBuf)> {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    let mut v: Vec<(u32, String)> = vec![];
    unsafe {
        let s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(s, &mut e) != 0;
        while more {
            let n = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(0);
            v.push((e.th32ProcessID, String::from_utf16_lossy(&e.szExeFile[..n])));
            more = Process32NextW(s, &mut e) != 0;
        }
        CloseHandle(s);
    }
    let id = what.trim().parse::<u32>().ok();
    let base = what.trim().trim_end_matches(".exe");
    v.retain(|(p, n)| id.map_or_else(|| n.trim_end_matches(".exe").eq_ignore_ascii_case(base), |id| id == *p));
    let (pid, name) = match &v[..] {
        [] => bail!("no program `{what}` is running"),
        [x] => x.clone(),
        _ => bail!(
            "`{what}` runs several times; give an id: {}",
            v.iter().take(20).map(|x| x.0.to_string()).collect::<Vec<_>>().join(", ")
        ),
    };
    if pid == std::process::id() {
        bail!("that is Riven itself");
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            bail!("Windows does not let Riven open {name}: {}", last_error());
        }
        let (mut b, mut n, mut old) = ([0u16; 1024], 1024u32, 0);
        QueryFullProcessImageNameW(h, 0, b.as_mut_ptr(), &mut n);
        IsWow64Process(h, &mut old);
        CloseHandle(h);
        if old != 0 {
            bail!("{name} is a 32-bit program, which the debugger does not handle");
        }
        Ok((pid, String::from_utf16_lossy(&b[..n as usize]).into()))
    }
}

/// Give the session something to do. With a waiter, the answer comes when the
/// program stops.
fn ask(files: Vec<Arc<Binary>>, run: Option<(u64, bool, &CancellationToken)>, f: Job) -> Result<String> {
    let (reply, result) = channel();
    {
        let g = SESSION.lock().unwrap();
        let s = g.as_ref().filter(|s| !s.thread.is_finished());
        let s = s.ok_or_else(|| anyhow!("nothing is being debugged; `start` or `attach` comes first"))?;
        let f: Job = Box::new(move |d| {
            d.files = files;
            f(d)
        });
        let cmd = match run {
            None => Cmd::Do(f, reply),
            Some((secs, trace, cancel)) => {
                Cmd::Run(f, Waiter { reply, until: Instant::now() + Duration::from_secs(secs), cancel: cancel.clone(), trace })
            }
        };
        s.tx.send(cmd).map_err(|_| anyhow!("the debugger has ended"))?;
    }
    result.recv().map_err(|_| anyhow!("the debugger has ended"))?
}

fn halted(d: &Dbg) -> Result<()> {
    if let Some(c) = d.ended {
        bail!("the program has ended with exit code {c:#x}");
    }
    if d.halt.is_none() {
        bail!("the program is running; `pause` it or set a breakpoint first");
    }
    Ok(())
}

pub fn run(ws: &Workspace, file: Option<&str>, a: Action, cancel: &CancellationToken) -> Result<Output> {
    let files = ws.ready();
    let text = match a {
        Action::Start { program, args } => {
            let path = super::program(ws, file, program.as_deref())?;
            begin(Begin::Launch { path, args }, files, cancel)?
        }
        Action::Attach { process } => {
            let (pid, path) = find_process(&process)?;
            begin(Begin::Attach { pid, path }, files, cancel)?
        }
        Action::Stop => {
            let Some(s) = SESSION.lock().unwrap().take() else { bail!("nothing is being debugged") };
            let _ = s.tx.send(Cmd::End);
            let _ = s.thread.join();
            format!("the debugger let go of {}", s.title)
        }
        Action::Status => ask(files, None, Box::new(|d| d.status()))?,
        Action::Break { target, log } => {
            let b = ws.pick(file)?;
            let va = b.resolve(&target)?;
            let kind = if log { Kind::Log } else { Kind::Stop };
            ask(
                files,
                None,
                Box::new(move |d| {
                    let name = b.place(va);
                    let Some(at) = d.runtime(&b, va) else {
                        d.wanted.push((b.clone(), va, kind));
                        return Ok(format!(
                            "{} is not loaded yet; the breakpoint at {name} is set as soon as it is",
                            b.img.file_name()
                        ));
                    };
                    let now = d.read(at, 1);
                    d.arm(at, kind)?;
                    let differs = b.img.bytes(va, 1).is_some_and(|f| f != now);
                    let warn =
                        if differs { "\nthe code there is not what the file holds: it is packed, patched or hooked" } else { "" };
                    Ok(format!("{} at {name}{warn}", if log { "logging calls" } else { "breakpoint" }))
                }),
            )?
        }
        Action::Clear { target } => {
            let at = target
                .map(|t| -> Result<_> {
                    let b = ws.pick(file)?;
                    let va = b.resolve(&t)?;
                    Ok((b, va))
                })
                .transpose()?;
            ask(
                files,
                None,
                Box::new(move |d| {
                    let v: Vec<u64> = match at {
                        None => {
                            d.wanted.clear();
                            d.bps.keys().copied().collect()
                        }
                        Some((b, va)) => {
                            d.wanted.retain(|w| w.1 != va || !Arc::ptr_eq(&w.0, &b));
                            d.runtime(&b, va).into_iter().filter(|a| d.bps.contains_key(a)).collect()
                        }
                    };
                    v.iter().for_each(|a| d.disarm(*a));
                    Ok(format!("{} breakpoints removed", v.len()))
                }),
            )?
        }
        Action::Continue { seconds } => ask(files, Some((seconds, false, cancel)), Box::new(|_| Ok(String::new())))?,
        Action::Pause => ask(
            files,
            Some((5, false, cancel)),
            Box::new(|d| {
                if d.halt.is_some() {
                    bail!("the program already stands still\n{}", d.here());
                }
                if d.ended.is_none() {
                    d.pausing = true;
                    if unsafe { DebugBreakProcess(d.process) } == 0 {
                        bail!("cannot pause: {}", last_error());
                    }
                }
                Ok(String::new())
            }),
        )?,
        Action::Step { count, over } => ask(
            files,
            Some((20, false, cancel)),
            Box::new(move |d| {
                halted(d)?;
                // Only the thread that reported can be stepped with certainty.
                d.step = Some(Stepping { tid: d.cur, left: count, over });
                d.one(d.cur, over);
                Ok(String::new())
            }),
        )?,
        Action::Registers => ask(
            files,
            None,
            Box::new(|d| {
                halted(d)?;
                d.registers()
            }),
        )?,
        Action::Stack => ask(
            files,
            None,
            Box::new(|d| {
                halted(d)?;
                d.stack()
            }),
        )?,
        Action::Read { target, length, as_ } => {
            let b = ws.pick(file).ok();
            ask(files, None, Box::new(move |d| d.show(b, &target, length, as_.as_deref())))?
        }
        Action::Trace { filter, seconds, fresh } => {
            let b = ws.pick(file)?;
            let re = filter.map(|f| regex::RegexBuilder::new(&f).case_insensitive(true).build()).transpose()?;
            ask(
                files,
                Some((seconds, true, cancel)),
                Box::new(move |d| {
                    let m = d.module(&b).ok_or_else(|| anyhow!("{} is not loaded in the program", b.img.file_name()))?.base;
                    let v = b.an.functions.iter().filter(|f| !b.an.thunks.contains_key(&f.addr));
                    let v = v.filter(|f| re.as_ref().is_none_or(|r| b.label(f.addr).is_some_and(|n| r.is_match(&n))));
                    let v: Vec<(u64, u8)> = v
                        .filter_map(|f| Some((f.addr - b.img.base + m, *b.img.bytes(f.addr, 1)?.first()?)))
                        .filter(|(a, _)| !d.bps.contains_key(a) && !(fresh && d.seen.contains(a)))
                        .collect();
                    // Where the code is not what the file holds, a breakpoint
                    // could land in the middle of something.
                    let n = v.into_iter().filter(|(a, old)| d.read(*a, 1) == [*old] && d.arm(*a, Kind::Once).is_ok()).count();
                    if n == 0 {
                        bail!("no function is left to watch");
                    }
                    d.hits.clear();
                    Ok(String::new())
                }),
            )?
        }
    };
    Ok(Output::text(text))
}

pub fn held() -> Option<String> {
    SESSION.lock().unwrap().as_ref().filter(|s| !s.thread.is_finished()).map(|s| s.title.clone())
}

pub fn finish() {
    if let Some(s) = SESSION.lock().unwrap().take() {
        let _ = s.tx.send(Cmd::End);
        let _ = s.thread.join();
    }
}

// ---- looking ---------------------------------------------------------------------

impl Dbg {
    fn status(&self) -> Result<String> {
        let mut o = format!("{} (process {}), ", self.path.display(), self.pid);
        match (self.ended, &self.halt) {
            (Some(c), _) => o.push_str(&format!("ended with exit code {c:#x}")),
            (_, Some(_)) => o.push_str(&format!("stopped\n{}", self.here())),
            _ => o.push_str("running"),
        }
        o.push_str(&format!("\n{} threads, {} modules", self.threads.len(), self.modules.len()));
        for b in &self.files {
            if let Some(m) = self.module(b) {
                o.push_str(&format!("\n{} is loaded at {:#x}", b.img.file_name(), m.base));
            }
        }
        let mut v: Vec<_> = self.bps.iter().filter(|b| matches!(b.1.kind, Kind::Stop | Kind::Log)).collect();
        v.sort_by_key(|b| *b.0);
        for (at, p) in v {
            o.push_str(&format!("\n{} at {}", if p.kind == Kind::Log { "logging" } else { "breakpoint" }, self.describe(*at)));
        }
        if !self.log.is_empty() {
            o.push_str(&format!("\nsince the last answer:\n{}", self.log.join("\n")));
        }
        Ok(o)
    }

    fn registers(&self) -> Result<String> {
        let c = self.context(self.cur)?.0;
        let all = registers(&c).map(|(n, v)| format!("{n:<4} {}", self.value(v)));
        Ok(format!("{}\nflags {:#x}\n\n{}", all.join("\n"), c.EFlags, self.here()))
    }

    /// Return addresses on the stack. Without unwinding, a few can be leftovers.
    fn stack(&self) -> Result<String> {
        let sp = self.context(self.cur)?.0.Rsp;
        let b = self.read(sp, 16 * 1024);
        let mut o = self.here();
        o.push_str("\n\nreturn addresses on the stack, the nearest caller first (some can be leftovers of earlier calls):");
        let mut n = 0;
        for (i, w) in b.as_chunks::<8>().0.iter().enumerate() {
            let v = u64::from_le_bytes(*w);
            if n < 24 && self.follows_call(v) {
                o.push_str(&format!("\n  rsp+{:#x}  {}", i * 8, self.describe(v)));
                n += 1;
            }
        }
        Ok(o)
    }

    fn follows_call(&self, at: u64) -> bool {
        if !self.modules.iter().any(|m| at > m.base + 0x1000 && at < m.base + m.size) {
            return false;
        }
        let b = self.read(at - 7, 7);
        // e8 rel32, or ff /2 in one of its lengths.
        b.len() == 7 && (b[2] == 0xe8 || (0..=5).any(|i| b[i] == 0xff && b[i + 1] >> 3 & 7 == 2))
    }

    /// The running address that `rcx+8`, `[rsp+0x28]`, `rt:0x…` or a place in
    /// the file means.
    fn place(&self, b: Option<&Binary>, s: &str) -> Result<u64> {
        let s = s.trim();
        if let Some(inner) = s.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let at = self.place(b, inner)?;
            return self.word(at).ok_or_else(|| anyhow!("{at:#x} is not readable"));
        }
        if let Some(v) = s.strip_prefix("rt:") {
            return crate::re::parse_num(v).ok_or_else(|| anyhow!("`{v}` is not an address"));
        }
        let split = s.find(['+', '-']).unwrap_or(s.len());
        let (reg, rest) = (s[..split].trim().to_lowercase(), s[split..].replace(' ', ""));
        let known = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip"].contains(&reg.as_str());
        if known || reg.strip_prefix('r').is_some_and(|n| n.parse::<u8>().is_ok_and(|n| (8..16).contains(&n))) {
            halted(self)?;
            let c = self.context(self.cur)?.0;
            let v = registers(&c).into_iter().find(|r| r.0 == reg).map(|r| r.1).ok_or_else(|| anyhow!("no register {reg}"))?;
            let off = match rest.split_at_checked(1) {
                None => 0,
                Some((sign, n)) => {
                    let n = crate::re::parse_num(n).ok_or_else(|| anyhow!("`{rest}` is not an offset"))?;
                    if sign == "-" { n.wrapping_neg() } else { n }
                }
            };
            return Ok(v.wrapping_add(off));
        }
        let b = b.ok_or_else(|| anyhow!("no binary is open that `{s}` could refer to"))?;
        let va = b.resolve(s)?;
        self.runtime(b, va).ok_or_else(|| anyhow!("{} is not loaded in the program", b.img.file_name()))
    }

    fn show(&self, b: Option<Arc<Binary>>, target: &str, n: usize, as_: Option<&str>) -> Result<String> {
        if self.ended.is_some() {
            halted(self)?;
        }
        let at = self.place(b.as_deref(), target)?;
        let head = format!("{target} = {}", self.describe(at));
        let body = match as_.unwrap_or("hex") {
            "hex" => crate::tools::native::hexdump(at, &self.read(at, n)),
            "string" => {
                let d = self.read(at, n);
                preview(&d).map_or_else(|| "no text there".into(), |s| format!("{s:?}"))
            }
            "pointers" => {
                let d = self.read(at, n);
                let l = d.as_chunks::<8>().0.iter().enumerate();
                l.map(|(i, w)| format!("{:#x}  {}", at + i as u64 * 8, self.value(u64::from_le_bytes(*w))))
                    .collect::<Vec<_>>()
                    .join("\n")
            }
            name => {
                let b = b.ok_or_else(|| anyhow!("no binary is open that could know the struct `{name}`"))?;
                let all = b.notes.read().unwrap().structs.clone();
                let name = name.trim_end_matches('*').trim();
                let s = all.get(name).ok_or_else(|| anyhow!("there is no struct `{name}`; define_struct makes one"))?;
                let f = s
                    .fields
                    .iter()
                    .map(|(off, f)| format!("  {off:#06x} {:<20} {}", f.name, self.field(at + *off as u64, &f.ty, &all)));
                format!("{name}:\n{}", f.collect::<Vec<_>>().join("\n"))
            }
        };
        Ok(if body.trim().is_empty() { format!("{head}\nnot readable") } else { format!("{head}\n{body}") })
    }

    /// One field with its value, as its type says.
    fn field(&self, at: u64, ty: &str, all: &crate::re::types::Structs) -> String {
        let t = ty.trim();
        if let Some((inner, n)) = t.strip_suffix(']').and_then(|t| t.rsplit_once('['))
            && let (Some(each), Some(n)) = (crate::re::types::size_of(inner, all, 8), crate::re::parse_num(n))
        {
            if matches!(inner.trim(), "char" | "wchar_t") {
                return preview(&self.read(at, (n as usize * each as usize).min(256)))
                    .map_or("\"\"".into(), |s| format!("{s:?}"));
            }
            let v: Vec<String> = (0..n.min(16)).map(|i| self.field(at + i * each as u64, inner, all)).collect();
            return format!("[{}{}]", v.join(", "), if n > 16 { ", …" } else { "" });
        }
        if let Some(s) = all.get(t) {
            let v = s.fields.iter().map(|(o, f)| format!("{}: {}", f.name, self.field(at + *o as u64, &f.ty, all)));
            return format!("{{ {} }}", v.collect::<Vec<_>>().join(", "));
        }
        let size = crate::re::types::size_of(t, all, 8).unwrap_or(4) as usize;
        let mut b = self.read(at, size);
        if b.len() < size {
            return "not readable".into();
        }
        b.resize(8, 0);
        let v = u64::from_le_bytes(b.try_into().unwrap());
        let low = t.to_lowercase();
        match (low.as_str(), size) {
            ("float" | "f32", _) => format!("{:?}", f32::from_bits(v as u32)),
            ("double" | "f64", _) => format!("{:?}", f64::from_bits(v)),
            (t, 8) if t.ends_with('*') => self.value(v),
            (t, n) if t.starts_with(['u', 'b', 'd', 'w', 'q']) || n > 8 => format!("{v} ({v:#x})"),
            (_, n) => {
                let shift = 64 - n as u32 * 8;
                format!("{} ({v:#x})", (v << shift) as i64 >> shift)
            }
        }
    }
}

fn registers(c: &CONTEXT) -> [(&'static str, u64); 17] {
    [
        ("rax", c.Rax),
        ("rbx", c.Rbx),
        ("rcx", c.Rcx),
        ("rdx", c.Rdx),
        ("rsi", c.Rsi),
        ("rdi", c.Rdi),
        ("rbp", c.Rbp),
        ("rsp", c.Rsp),
        ("r8", c.R8),
        ("r9", c.R9),
        ("r10", c.R10),
        ("r11", c.R11),
        ("r12", c.R12),
        ("r13", c.R13),
        ("r14", c.R14),
        ("r15", c.R15),
        ("rip", c.Rip),
    ]
}

//! The files being worked on: binaries under analysis, and the project folder
//! that code is written to.

use crate::re::Binary;
use crate::re::analysis::Xref;
use crate::re::image::Import;
use anyhow::{Context, Result, anyhow, bail};
use rayon::prelude::*;
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

#[derive(Clone)]
pub enum State {
    Pending,
    Ready(Arc<Binary>),
    Failed(String),
    /// Over the memory budget; analysed when something asks for it.
    OnDemand,
}

#[derive(Clone)]
pub struct Entry {
    pub path: PathBuf,
    /// Path relative to the opened folder, or just the file name.
    pub label: String,
    pub kind: String,
    pub size: u64,
    pub state: State,
}

impl Entry {
    pub fn binary(&self) -> Option<&Arc<Binary>> {
        if let State::Ready(b) = &self.state { Some(b) } else { None }
    }
}

/// When a folder was listed, and what was in it.
type Listing = (Instant, Arc<Vec<PathBuf>>);

struct Change {
    turn: u64,
    path: PathBuf,
    before: Option<Vec<u8>>,
    after: Vec<u8>,
}

#[derive(Default)]
pub struct Workspace {
    current: RwLock<Option<Arc<Binary>>>,
    entries: RwLock<Vec<Entry>>,
    /// Folders opened as a whole.
    folders: RwLock<Vec<PathBuf>>,
    /// What the analyst opened, as opposed to what the agent added: folders,
    /// and single files where the folder around them is not one program's.
    trusted: RwLock<Vec<PathBuf>>,
    project: RwLock<PathBuf>,
    /// The analyst chose the project folder, so opening folders leaves it alone.
    pinned: AtomicBool,
    /// The project folder is a folder the analyst opened.
    from_folder: AtomicBool,
    /// Executable files near the open ones, by program folder.
    nearby: Mutex<HashMap<PathBuf, Listing>>,
    changes: Mutex<Vec<Change>>,
    turn: AtomicU64,
    /// Content of files the agent has read or written, by hash.
    seen: Mutex<HashMap<PathBuf, u64>>,
    /// Things the model should hear about with the next message.
    news: Mutex<Vec<String>>,
}

/// Total size of binaries kept analysed at once when opening a folder.
const BUDGET: u64 = 768 << 20;
const MAX_BINARIES: usize = 3000;
const MAX_VISITED: usize = 60_000;
const SKIP: &[&str] = &["target", "node_modules", "__pycache__", "$RECYCLE.BIN", "System Volume Information"];

fn hash(d: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    d.hash(&mut h);
    h.finish()
}

/// Resolve `.` and `..` without touching the disk.
fn normal(p: &Path) -> PathBuf {
    let mut o = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => drop(o.pop()),
            c => o.push(c),
        }
    }
    o
}

/// Dot files and folders often hold secrets, or settings that make other tools
/// run code.
pub fn hidden(rel: &Path) -> bool {
    rel.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        s.starts_with('.') && s != ".gitignore"
    })
}

/// Whether a path names another computer or a device. Even checking that such a
/// path exists can send the user's credentials over the network.
pub fn is_remote(p: &Path) -> bool {
    match p.components().next() {
        Some(Component::Prefix(x)) => !matches!(x.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)),
        _ => false,
    }
}

/// Whether `p` is ordinary content of `root`: not hidden, also not behind a
/// Windows short name such as `GIT~1`, and not reached through a link.
fn plainly_inside(root: &Path, p: &Path) -> bool {
    let Ok(rel) = p.strip_prefix(root) else { return false };
    if hidden(rel) {
        return false;
    }
    // Top down, so that nothing behind a link is touched.
    let mut at = root.to_path_buf();
    for c in rel.components() {
        at.push(c);
        match std::fs::symlink_metadata(&at) {
            Ok(m) if m.is_symlink() => return false,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    really_inside(root, p) != Some(false)
}

/// The same question for where a path really leads. None if the root does not
/// exist yet, so there is nothing in it to be misled by.
fn really_inside(root: &Path, p: &Path) -> Option<bool> {
    let root = root.canonicalize().ok()?;
    let real = p.ancestors().find(|a| a.exists()).and_then(|a| a.canonicalize().ok());
    Some(real.is_some_and(|r| r.strip_prefix(&root).is_ok_and(|rel| !hidden(rel))))
}

fn same_name(a: &str, b: &str) -> bool {
    let base = |s: &str| s.rsplit(['/', '\\']).next().unwrap_or(s).to_lowercase();
    base(a) == base(b)
}

impl Workspace {
    pub fn new(project: PathBuf) -> Workspace {
        Workspace { project: RwLock::new(normal(&project)), ..Default::default() }
    }

    // ---- binaries ----------------------------------------------------------

    pub fn current(&self) -> Option<Arc<Binary>> {
        self.current.read().unwrap().clone()
    }

    pub fn entries(&self) -> Vec<Entry> {
        self.entries.read().unwrap().clone()
    }

    pub fn folders(&self) -> Vec<PathBuf> {
        self.folders.read().unwrap().clone()
    }

    pub fn ready(&self) -> Vec<Arc<Binary>> {
        self.entries.read().unwrap().iter().filter_map(|e| e.binary().cloned()).collect()
    }

    /// (analysed, total).
    pub fn progress(&self) -> (usize, usize) {
        let e = self.entries.read().unwrap();
        (e.iter().filter(|e| !matches!(e.state, State::Pending)).count(), e.len())
    }

    fn put(&self, path: &Path, state: State) {
        let mut v = self.entries.write().unwrap();
        if let Some(e) = v.iter_mut().find(|e| e.path == path) {
            if let State::Ready(b) = &state {
                e.kind = b.img.kind.clone();
                e.size = b.img.data.len() as u64;
            }
            e.state = state;
        } else if let State::Ready(b) = &state {
            let (kind, size) = (b.img.kind.clone(), b.img.data.len() as u64);
            v.push(Entry { path: path.into(), label: b.img.file_name(), kind, size, state });
        }
    }

    /// Analyse a file without changing the current target. Free if it is
    /// already analysed and has not changed on disk.
    pub fn load(&self, path: &Path) -> Result<Arc<Binary>> {
        let full = normal(&std::path::absolute(path)?);
        let old = self.entries.read().unwrap().iter().find(|e| e.path == full).and_then(|e| e.binary().cloned());
        let len = std::fs::metadata(&full).map(|m| m.len()).ok();
        if let Some(b) = old {
            // The loaded slice of a universal binary is shorter than the file.
            let whole = !b.img.facts.iter().any(|f| f.0 == "universal" || f.0 == "layout");
            if !whole || (len == Some(b.img.data.len() as u64) && std::fs::read(&full).is_ok_and(|d| d == b.img.data)) {
                return Ok(b);
            }
        }
        match Binary::open(&full) {
            Ok(b) => {
                let b = Arc::new(b);
                self.put(&full, State::Ready(b.clone()));
                Ok(b)
            }
            Err(e) => {
                self.put(&full, State::Failed(format!("{e:#}")));
                Err(e)
            }
        }
    }

    /// Analyse a file and make it the current target.
    pub fn open(&self, path: &Path) -> Result<Arc<Binary>> {
        let b = self.load(path)?;
        *self.current.write().unwrap() = Some(b.clone());
        Ok(b)
    }

    /// The analyst opened this, so what belongs to it may be read freely.
    pub fn trust(&self, p: &Path) {
        let Ok(p) = std::path::absolute(p) else { return };
        let p = normal(&p);
        let p = if p.is_dir() { p } else { program_root(&p).unwrap_or(p) };
        let mut v = self.trusted.write().unwrap();
        if !v.contains(&p) {
            v.push(p);
        }
    }

    pub fn is_trusted(&self, p: &Path) -> bool {
        std::path::absolute(p).is_ok_and(|p| self.trusted.read().unwrap().contains(&normal(&p)))
    }

    pub fn trusted(&self) -> Vec<PathBuf> {
        self.trusted.read().unwrap().clone()
    }

    /// Whether the agent may read a file or folder without asking.
    pub fn may_read(&self, p: &Path) -> bool {
        let project = self.project();
        // Without a project, that folder is just where Riven was started. Its
        // listing is harmless, but not everything in it is.
        p == project || (self.has_project() && plainly_inside(&project, p)) || self.trusted().iter().any(|t| plainly_inside(t, p))
    }

    /// The place outside the workspace that opening `what` as a binary would
    /// read, if the analyst has to agree first. Programs and libraries on this
    /// computer need no agreement, so that a trail can be followed.
    pub fn opens_outside(&self, what: &str) -> Option<PathBuf> {
        let named = as_path(what);
        let free = |p: &Path| self.may_read(p) || self.entries.read().unwrap().iter().any(|e| e.path == p);
        if is_remote(&named) {
            return Some(normal(&named)).filter(|p| !free(p));
        }
        let p = self.direct(what)?;
        let binary = || !is_remote(&p) && std::fs::metadata(&p).is_ok_and(|m| m.is_file() && sniff(&p, m.len()).is_some());
        (!free(&p) && !binary()).then_some(p)
    }

    /// Make an analysed binary the current target.
    pub fn target(&self, b: Arc<Binary>) {
        *self.current.write().unwrap() = Some(b);
    }

    pub fn close(&self, name: &str) -> Result<String> {
        let e = self.find(name)?;
        self.entries.write().unwrap().retain(|x| x.path != e.path);
        let mut cur = self.current.write().unwrap();
        if cur.as_ref().is_some_and(|b| b.img.path == e.path) {
            *cur = self.ready().first().cloned();
        }
        Ok(e.label)
    }

    /// The binary a tool call means: the named one, or the current target.
    pub fn pick(&self, name: Option<&str>) -> Result<Arc<Binary>> {
        let Some(n) = name else {
            return self.current().ok_or_else(|| anyhow!("no target is open. Call open_target with a path first."));
        };
        let e = self.find(n)?;
        match &e.state {
            State::Ready(b) => Ok(b.clone()),
            State::Failed(why) => bail!("{} could not be analysed: {why}", e.label),
            _ => self.load(&e.path),
        }
    }

    fn find(&self, name: &str) -> Result<Entry> {
        let v = self.entries.read().unwrap();
        let n = name.trim().trim_matches(['"', '`']).replace('\\', "/").to_lowercase();
        let label = |e: &Entry| e.label.replace('\\', "/").to_lowercase();
        let file = |e: &Entry| label(e).rsplit('/').next().unwrap_or("").to_string();
        let tests: [&dyn Fn(&Entry) -> bool; 4] = [
            &|e| e.path.to_string_lossy().replace('\\', "/").to_lowercase() == n || label(e) == n,
            &|e| file(e) == n,
            &|e| file(e).rsplit_once('.').is_some_and(|x| x.0 == n),
            &|e| label(e).contains(&n),
        ];
        for t in tests {
            let hits: Vec<&Entry> = v.iter().filter(|e| t(e)).collect();
            match hits[..] {
                [] => {}
                [e] => return Ok(e.clone()),
                _ => {
                    let l: Vec<&str> = hits.iter().take(8).map(|e| e.label.as_str()).collect();
                    bail!("`{name}` matches several files: {}", l.join(", "));
                }
            }
        }
        bail!("no binary named `{name}` in the workspace. Call workspace to list them, or open_target with a path.")
    }

    /// Find the binaries under a folder. They are analysed by [`analyse`](Self::analyse).
    /// With `project`, the first such folder also becomes the place code goes.
    pub fn add_folder(&self, dir: &Path, project: bool) -> Result<usize> {
        let root = normal(&std::path::absolute(dir)?);
        if !root.is_dir() {
            bail!("{} is not a folder", root.display());
        }
        let mut found = vec![];
        let mut visited = 0;
        walk(&root, 12, &mut visited, &mut |p, m| {
            if found.len() < MAX_BINARIES
                && let Some(kind) = sniff(p, m.len())
            {
                let label = p.strip_prefix(&root).unwrap_or(p).to_string_lossy().into_owned();
                found.push(Entry { path: p.into(), label, kind, size: m.len(), state: State::Pending });
            }
        });
        found.sort_by_key(|e| e.label.to_lowercase());
        let n = found.len();
        let mut v = self.entries.write().unwrap();
        for e in found {
            match v.iter_mut().find(|x| x.path == e.path) {
                Some(x) => x.label = e.label,
                None => v.push(e),
            }
        }
        // Stay within memory: the largest files wait until they are needed.
        let mut order: Vec<usize> = (0..v.len()).filter(|i| matches!(v[*i].state, State::Pending)).collect();
        order.sort_by_key(|i| v[*i].size);
        let mut used: u64 = v.iter().filter(|e| e.binary().is_some()).map(|e| e.size).sum();
        for i in order {
            used += v[i].size;
            if used > BUDGET {
                v[i].state = State::OnDemand;
            }
        }
        drop(v);
        let mut f = self.folders.write().unwrap();
        if !f.contains(&root) {
            f.push(root.clone());
        }
        let settled = self.pinned.load(Ordering::Relaxed) || self.from_folder.load(Ordering::Relaxed);
        if project && !settled {
            *self.project.write().unwrap() = root;
            self.from_folder.store(true, Ordering::Relaxed);
        }
        Ok(n)
    }

    /// Analyse everything pending, in parallel. `tick` runs after each file.
    pub fn analyse(&self, tick: impl Fn() + Sync) {
        let mut todo: Vec<Entry> = self.entries().into_iter().filter(|e| matches!(e.state, State::Pending)).collect();
        if self.current().is_none()
            && let Some(first) = self.main_candidate()
        {
            // Have something to look at right away.
            if self.open(&first).is_ok() {
                tick();
            }
            todo.retain(|e| e.path != first);
        }
        todo.sort_by_key(|e| std::cmp::Reverse(e.size));
        todo.par_iter().for_each(|e| {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.load(&e.path)));
            if r.is_err() {
                self.put(&e.path, State::Failed("the analysis crashed on this file".into()));
            }
            tick();
        });
    }

    /// The largest program, or the largest library if there is none.
    fn main_candidate(&self) -> Option<PathBuf> {
        let v = self.entries.read().unwrap();
        let native = v.iter().filter(|e| matches!(e.state, State::Pending) && !e.kind.starts_with("archive"));
        native.max_by_key(|e| (!e.kind.ends_with("DLL") && !e.kind.ends_with("library"), e.size)).map(|e| e.path.clone())
    }

    // ---- finding files on disk -------------------------------------------------

    /// Folders that belong to the programs being studied.
    fn program_folders(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = self.folders();
        v.extend(self.entries.read().unwrap().iter().filter_map(|e| program_root(&e.path)));
        v.sort();
        v.dedup();
        // A folder inside another one is covered by it.
        let all = v.clone();
        v.retain(|d| !all.iter().any(|o| o != d && d.starts_with(o)));
        v
    }

    /// Executable files under a folder, nearest first. Remembered for a while,
    /// because game folders can hold tens of thousands of files.
    fn index(&self, dir: &Path) -> Arc<Vec<PathBuf>> {
        if let Some((at, v)) = self.nearby.lock().unwrap().get(dir)
            && at.elapsed() < Duration::from_secs(30)
        {
            return v.clone();
        }
        let mut out = vec![];
        let mut queue = std::collections::VecDeque::from([(dir.to_path_buf(), 0)]);
        let mut visited = 0;
        while let Some((d, depth)) = queue.pop_front() {
            let mut sub = vec![];
            walk(&d, 0, &mut visited, &mut |p, _| {
                if is_executable_name(p) {
                    out.push(p.to_path_buf());
                }
            });
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let n = e.file_name();
                let n = n.to_string_lossy();
                if e.file_type().is_ok_and(|t| t.is_dir()) && !n.starts_with('.') && !SKIP.contains(&n.as_ref()) {
                    sub.push(e.path());
                }
            }
            sub.sort();
            if depth < 8 && visited < MAX_VISITED {
                queue.extend(sub.into_iter().map(|s| (s, depth + 1)));
            }
        }
        let v = Arc::new(out);
        self.nearby.lock().unwrap().insert(dir.into(), (Instant::now(), v.clone()));
        v
    }

    /// The existing file or folder that a full or relative path means.
    fn direct(&self, what: &str) -> Option<PathBuf> {
        let path = as_path(what);
        if path.as_os_str().is_empty() || what.contains('*') {
            return None;
        }
        let mut bases: Vec<PathBuf> = vec![];
        if let Some(b) = self.current() {
            bases.extend(b.img.path.parent().map(Path::to_path_buf));
        }
        bases.extend(self.program_folders());
        bases.push(self.project());
        bases.iter().map(|b| normal(&b.join(&path))).find(|p| p.exists())
    }

    /// Find files or folders from a path, a file name, part of a path, or a
    /// pattern with `*`. Looks where the open binaries live.
    pub fn locate(&self, what: &str) -> Vec<PathBuf> {
        let t = unquote(what);
        if t.is_empty() {
            return vec![];
        }
        if let Some(p) = self.direct(t) {
            return vec![p];
        }
        let roots = self.program_folders();
        let low = |s: &str| s.replace('\\', "/").to_lowercase();
        let want = low(t);
        let want = want.trim_start_matches("./");
        let mut out: Vec<PathBuf> = vec![];
        for r in &roots {
            for p in self.index(r).iter() {
                let rel = low(&p.strip_prefix(r).unwrap_or(p).to_string_lossy());
                let name = rel.rsplit('/').next().unwrap_or(&rel);
                let hit = if want.contains('*') {
                    glob(want.as_bytes(), if want.contains('/') { rel.as_bytes() } else { name.as_bytes() })
                } else {
                    // `launcher` finds launcher.dll, `win64/launcher.dll` any path ending so.
                    rel == want || rel.ends_with(&format!("/{want}")) || name.rsplit_once('.').is_some_and(|n| n.0 == want)
                };
                if hit && !out.contains(p) {
                    out.push(p.clone());
                }
            }
        }
        out
    }

    /// Modules a binary imports or names in its strings that exist on disk but
    /// are not open yet.
    pub fn related(&self, b: &Binary) -> Vec<PathBuf> {
        let Some(root) = program_root(&b.img.path) else { return vec![] };
        let index = self.index(&root);
        let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
        let open: Vec<PathBuf> = self.entries.read().unwrap().iter().map(|e| e.path.clone()).collect();
        let mut wanted: std::collections::HashSet<String> = std::collections::HashSet::new();
        let base = |s: &str| s.rsplit(['/', '\\']).next().unwrap_or(s).to_lowercase();
        wanted.extend(b.img.libs.iter().map(|l| base(l.trim_end_matches(" (delay)"))));
        for s in b.an.strings.iter().filter(|s| (5..520).contains(&s.len)) {
            let t = b.text(*s);
            if is_executable_name(Path::new(t.trim())) {
                wanted.insert(base(t.trim()));
            }
        }
        // Programs often leave the extension to the loader.
        let mut v: Vec<PathBuf> = index.iter().filter(|p| wanted.contains(&name(p)) && !open.contains(p)).cloned().collect();
        v.truncate(60);
        v
    }

    // ---- links between binaries ----------------------------------------------

    /// Where an import is implemented, if that module is in the workspace.
    pub fn implementation(&self, b: &Binary, i: &Import) -> Option<(Arc<Binary>, u64)> {
        self.ready().into_iter().filter(|o| o.img.path != b.img.path && provides(o, i, b)).find_map(|o| {
            let k = o.img.export_raw.iter().position(|n| *n == i.raw)?;
            let va = o.img.exports[k].1;
            Some((o, va))
        })
    }

    /// The import a slot or thunk address stands for.
    pub fn import_at(b: &Binary, va: u64) -> Option<&Import> {
        b.img.imports.iter().find(|i| i.slot == va && va != 0).or_else(|| {
            let name = b.an.thunks.get(&va)?;
            b.img.imports.iter().find(|i| i.name == *name)
        })
    }

    /// Code in other modules that uses an export of this one.
    pub fn importers(&self, b: &Binary, va: u64) -> Vec<(Arc<Binary>, Vec<Xref>)> {
        let names: Vec<&String> =
            b.img.exports.iter().zip(&b.img.export_raw).filter(|(e, _)| e.1 == va).map(|(_, raw)| raw).collect();
        if names.is_empty() {
            return vec![];
        }
        let others = self.ready().into_iter().filter(|o| o.img.path != b.img.path);
        others
            .filter_map(|o| {
                let refs: Vec<Xref> = o
                    .img
                    .imports
                    .iter()
                    .filter(|i| i.slot != 0 && names.contains(&&i.raw) && provides(b, i, &o))
                    .flat_map(|i| o.refs(i.slot))
                    .collect();
                (!refs.is_empty()).then_some((o, refs))
            })
            .collect()
    }

    // ---- project files -------------------------------------------------------

    /// The folder code is written to and commands run in.
    pub fn project(&self) -> PathBuf {
        self.project.read().unwrap().clone()
    }

    /// Whether the project folder was chosen, rather than just being where
    /// Riven happened to start, such as a home directory.
    pub fn has_project(&self) -> bool {
        let p = self.project();
        self.pinned.load(Ordering::Relaxed)
            || self.from_folder.load(Ordering::Relaxed)
            || [".git", "Cargo.toml", "package.json", "CMakeLists.txt", "Makefile", "pyproject.toml", "go.mod"]
                .iter()
                .any(|f| p.join(f).exists())
    }

    pub fn need_project(&self) -> Result<()> {
        if !self.has_project() {
            bail!(
                "no project folder is set. Give a path, or ask the analyst to choose a folder with /project or to open one with /open."
            );
        }
        Ok(())
    }

    pub fn set_project(&self, p: &Path) -> Result<PathBuf> {
        let p = normal(&std::path::absolute(self.project().join(p))?);
        std::fs::create_dir_all(&p).with_context(|| format!("cannot create {}", p.display()))?;
        *self.project.write().unwrap() = p.clone();
        self.pinned.store(true, Ordering::Relaxed);
        Ok(p)
    }

    pub fn resolve(&self, p: &str) -> PathBuf {
        normal(&self.project().join(p.trim().trim_matches('"')))
    }

    /// Whether a path is ordinary project content. Links that lead elsewhere and
    /// dot folders such as `.git`, which can make other tools run code, are not.
    pub fn is_project_file(&self, p: &Path) -> bool {
        if !self.has_project() {
            return false;
        }
        let root = self.project();
        let Ok(rel) = p.strip_prefix(&root) else { return false };
        !rel.as_os_str().is_empty() && !hidden(rel) && really_inside(&root, p) != Some(false)
    }

    pub fn note_read(&self, p: &Path, d: &[u8]) {
        self.seen.lock().unwrap().insert(p.into(), hash(d));
    }

    /// Refuse to replace content the agent has not seen in its present form.
    pub fn check_fresh(&self, p: &Path, now: &[u8]) -> Result<()> {
        match self.seen.lock().unwrap().get(p) {
            Some(h) if *h == hash(now) => Ok(()),
            Some(_) => bail!("{} changed since you last read it. Read it again first.", p.display()),
            None => bail!("{} already exists. Read it before replacing it, or use edit_file.", p.display()),
        }
    }

    /// Write a file and remember how to take it back.
    pub fn write(&self, p: &Path, after: Vec<u8>) -> Result<()> {
        if self.entries.read().unwrap().iter().any(|e| e.path == p) {
            bail!("{} is a binary under analysis and is never overwritten. Use patch_bytes to write a copy.", p.display());
        }
        let before = match std::fs::read(p) {
            Ok(d) => Some(d),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", p.display())),
        };
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).with_context(|| format!("cannot create {}", d.display()))?;
        }
        std::fs::write(p, &after).with_context(|| format!("cannot write {}", p.display()))?;
        self.note_read(p, &after);
        self.changes.lock().unwrap().push(Change { turn: self.turn.load(Ordering::Relaxed), path: p.into(), before, after });
        Ok(())
    }

    pub fn begin_turn(&self) {
        self.turn.fetch_add(1, Ordering::Relaxed);
    }

    /// Take back the file changes of the latest turn that made any. Files edited
    /// by someone else since then are left alone.
    pub fn undo(&self) -> Result<Vec<String>> {
        let mut log = self.changes.lock().unwrap();
        let Some(turn) = log.last().map(|c| c.turn) else { bail!("there are no file changes to undo") };
        let mut out = vec![];
        let mut skipped = std::collections::HashSet::new();
        while log.last().is_some_and(|c| c.turn == turn) {
            let c = log.pop().unwrap();
            let name = c.path.strip_prefix(self.project()).unwrap_or(&c.path).display().to_string();
            if skipped.contains(&c.path) || std::fs::read(&c.path).ok().as_ref() != Some(&c.after) {
                if skipped.insert(c.path.clone()) {
                    out.push(format!("left {name}: it was changed by something else"));
                }
                continue;
            }
            match &c.before {
                Some(d) => {
                    std::fs::write(&c.path, d)?;
                    self.note_read(&c.path, d);
                    out.push(format!("restored {name}"));
                }
                None => {
                    std::fs::remove_file(&c.path)?;
                    self.seen.lock().unwrap().remove(&c.path);
                    out.push(format!("removed {name}"));
                }
            }
        }
        out.dedup();
        self.tell(format!("The analyst undid your last file changes: {}.", out.join("; ")));
        Ok(out)
    }

    pub fn tell(&self, s: String) {
        self.news.lock().unwrap().push(s);
    }

    pub fn take_news(&self) -> Vec<String> {
        std::mem::take(&mut *self.news.lock().unwrap())
    }

    /// Text files of the project as (relative path, size), for listings.
    pub fn project_files(&self, max: usize) -> Vec<(PathBuf, u64)> {
        let root = self.project();
        let bins: std::collections::HashSet<PathBuf> = self.entries.read().unwrap().iter().map(|e| e.path.clone()).collect();
        let mut out = vec![];
        let mut visited = 0;
        walk(&root, 10, &mut visited, &mut |p, m| {
            if out.len() < max && m.len() < 8 << 20 && !bins.contains(p) && looks_like_text(p) {
                out.push((p.strip_prefix(&root).unwrap_or(p).to_path_buf(), m.len()));
            }
        });
        out.sort_by_key(|f| f.0.to_string_lossy().to_lowercase());
        out
    }
}

fn unquote(s: &str) -> &str {
    s.trim().trim_matches(['"', '`', '\''])
}

fn as_path(what: &str) -> PathBuf {
    let t = unquote(what);
    if cfg!(windows) { t.into() } else { t.replace('\\', "/").into() }
}

fn is_executable_name(p: &Path) -> bool {
    let Some(n) = p.file_name().map(|n| n.to_string_lossy().to_lowercase()) else { return false };
    let ext = n.rsplit_once('.').map_or("", |x| x.1);
    matches!(ext, "exe" | "dll" | "sys" | "ocx" | "so" | "dylib" | "node" | "asi" | "pyd" | "efi") || n.contains(".so.")
}

/// The folder of the program a file belongs to: its own folder, or the one
/// above it when that is only a `bin/win64`. None for places that are not one
/// program's, such as a drive, a home folder or the operating system.
fn program_root(file: &Path) -> Option<PathBuf> {
    let mut d = file.parent()?;
    for _ in 0..3 {
        let n = d.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
        let inner = [
            "bin", "bin32", "bin64", "win32", "win64", "x86", "x64", "x86_64", "amd64", "arm64", "lib", "lib64", "linux32",
            "linux64", "macos",
        ];
        match d.parent() {
            Some(up) if inner.contains(&n.as_str()) && !shared(up) => d = up,
            _ => break,
        }
    }
    (!shared(d)).then(|| d.to_path_buf())
}

fn shared(d: &Path) -> bool {
    if d.parent().is_none() {
        return true;
    }
    let home = directories::BaseDirs::new().map(|b| b.home_dir().to_path_buf());
    let is = |p: Option<PathBuf>| p.is_some_and(|p| d == p);
    let under = |p: &str| d.starts_with(p);
    let folders = directories::UserDirs::new();
    let user = |f: fn(&directories::UserDirs) -> Option<&Path>| folders.as_ref().and_then(f).map(Path::to_path_buf);
    is(home)
        || is(user(directories::UserDirs::download_dir))
        || is(user(directories::UserDirs::desktop_dir))
        || is(user(directories::UserDirs::document_dir))
        || d == std::env::temp_dir()
        || std::env::var_os("SystemRoot")
            .is_some_and(|w| d.to_string_lossy().to_lowercase().starts_with(&w.to_string_lossy().to_lowercase()))
        || (cfg!(unix)
            && (["/usr", "/bin", "/lib", "/sbin", "/System", "/Library"].iter().any(|p| under(p)) || d == Path::new("/opt")))
}

/// `*` matches anything, including separators.
fn glob(pat: &[u8], s: &[u8]) -> bool {
    let (mut p, mut i) = (0, 0);
    // Where to resume after the last `*`: one more byte goes to the star.
    let mut star = None;
    while i < s.len() {
        if pat.get(p) == Some(&b'*') {
            star = Some((p + 1, i));
            p += 1;
        } else if pat.get(p) == Some(&s[i]) {
            (p, i) = (p + 1, i + 1);
        } else if let Some((sp, si)) = star {
            star = Some((sp, si + 1));
            (p, i) = (sp, si + 1);
        } else {
            return false;
        }
    }
    pat[p..].iter().all(|c| *c == b'*')
}

/// Whether module `o` is the one that import `i` of `user` names.
fn provides(o: &Binary, i: &Import, user: &Binary) -> bool {
    if !i.lib.is_empty() {
        return same_name(&i.lib, &o.img.file_name());
    }
    // ELF does not say which library a symbol comes from.
    user.img.libs.iter().any(|l| same_name(l, &o.img.file_name()))
}

/// Visit the files below `dir`, without following links or entering folders
/// that only hold build output.
fn walk(dir: &Path, depth: usize, visited: &mut usize, f: &mut dyn FnMut(&Path, &std::fs::Metadata)) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut dirs = vec![];
    for e in rd.flatten() {
        *visited += 1;
        if *visited > MAX_VISITED {
            return;
        }
        let Ok(m) = e.metadata() else { continue }; // does not follow links
        if m.is_dir() {
            let n = e.file_name();
            let n = n.to_string_lossy();
            if !n.starts_with('.') && !SKIP.contains(&n.as_ref()) {
                dirs.push(e.path());
            }
        } else if m.is_file() {
            f(&e.path(), &m);
        }
    }
    dirs.sort();
    if depth > 0 {
        for d in dirs {
            walk(&d, depth - 1, visited, f);
        }
    }
}

fn looks_like_text(p: &Path) -> bool {
    let ext = p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    let binary = [
        "exe", "dll", "sys", "so", "dylib", "bin", "dat", "pdb", "lib", "a", "o", "obj", "rlib", "zip", "7z", "gz", "xz", "rar",
        "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "tga", "dds", "wav", "mp3", "ogg", "mp4", "avi", "ttf", "otf", "woff",
        "woff2", "pdf", "vpk", "vtf", "bsp", "mdl", "cache", "db", "sqlite", "apk", "jar", "class", "pyc", "wasm", "dex", "i64",
    ];
    if binary.contains(&ext.as_str()) {
        return false;
    }
    // Only the name is looked at: opening a file can make cloud storage fetch it.
    let name = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    !ext.is_empty()
        || ["makefile", "dockerfile", "license", "readme", "notice", "gemfile", "justfile", ".gitignore"].contains(&name.as_str())
}

/// What a file is, from its first bytes; None if it is not worth analysing.
fn sniff(p: &Path, len: u64) -> Option<String> {
    if len < 64 {
        return None;
    }
    let ext = p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    let mut f = std::fs::File::open(p).ok()?;
    let mut h = [0u8; 64];
    f.read_exact(&mut h).ok()?;
    let u32le = |o: usize| u32::from_le_bytes(h[o..o + 4].try_into().unwrap());
    Some(match &h {
        [b'M', b'Z', ..] => {
            let mut pe = [0u8; 24];
            f.seek(SeekFrom::Start(u32le(0x3c) as u64)).ok()?;
            f.read_exact(&mut pe).ok()?;
            if !pe.starts_with(b"PE\0\0") {
                return None;
            }
            let arch = match u16::from_le_bytes([pe[4], pe[5]]) {
                0x14c => "x86",
                0x8664 => "x64",
                0xaa64 => "arm64",
                _ => "other",
            };
            let dll = pe[23] & 0x20 != 0;
            format!("PE {arch} {}", if dll { "DLL" } else { "executable" })
        }
        [0x7f, b'E', b'L', b'F', ..] => {
            let ty = if h[5] == 2 { h[17] } else { h[16] };
            let so = p.file_name().is_some_and(|n| n.to_string_lossy().contains(".so"));
            format!(
                "ELF {}",
                if ty == 1 {
                    "object"
                } else if so {
                    "library"
                } else {
                    "executable"
                }
            )
        }
        _ if matches!(u32le(0), 0xfeed_facf | 0xfeed_face) => {
            format!("Mach-O {}", if u32le(12) == 6 { "library" } else { "executable" })
        }
        [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 1..=16, ..] => "Mach-O universal".into(),
        _ if ["apk", "aab", "jar", "ipa", "dex", "wasm"].contains(&ext.as_str()) => format!("archive ({ext})"),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ws() -> (tempfile::TempDir, Workspace) {
        let d = tempfile::tempdir().unwrap();
        let w = Workspace::new(d.path().canonicalize().unwrap());
        w.set_project(&w.project()).unwrap();
        (d, w)
    }

    #[test]
    fn project_boundary() {
        let (_d, w) = ws();
        assert!(w.is_project_file(&w.resolve("src/new/main.rs")));
        assert!(w.is_project_file(&w.resolve(".gitignore")));
        for bad in ["../x.rs", "src/../../x.rs", ".git/hooks/pre-commit", "a/.cargo/config.toml", "."] {
            assert!(!w.is_project_file(&w.resolve(bad)), "{bad}");
        }
        assert!(!w.is_project_file(&w.resolve(&std::env::temp_dir().join("elsewhere.txt").to_string_lossy())));
    }

    #[cfg(windows)]
    #[test]
    fn short_names_do_not_hide_hidden_folders() {
        let (_d, w) = ws();
        std::fs::create_dir_all(w.resolve(".git/hooks")).unwrap();
        // Not every volume makes short names.
        if w.resolve("GIT~1").exists() {
            let p = w.resolve("GIT~1/hooks/pre-commit");
            assert!(!w.is_project_file(&p) && !w.may_read(&p));
        }
    }

    #[test]
    fn reading_is_free_only_where_the_analyst_pointed() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        for f in ["start/notes.txt", "app/readme.txt", "app/.env", "other/secret.txt", "other/lib/x.txt"] {
            let p = root.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "x".repeat(100)).unwrap();
        }
        for f in ["app/app.exe", "other/tool.exe"] {
            std::fs::copy(std::env::current_exe().unwrap(), root.join(f)).unwrap();
        }
        let w = Workspace::new(root.join("start"));
        w.trust(&root.join("app/app.exe"));
        w.open(&root.join("app/app.exe")).unwrap();
        let ok = |p: &str| w.may_read(&root.join(p));
        assert!(ok("app/readme.txt") && ok("app") && ok("start"));
        assert!(!ok("app/.env") && !ok("other/secret.txt") && !ok("other"));
        assert!(!ok("start/notes.txt"), "nobody chose the folder Riven was started in");
        // A program can be opened from anywhere, but does not open up its folder.
        let asks = |p: &str| w.opens_outside(&root.join(p).to_string_lossy()).is_some();
        assert!(!asks("other/tool.exe") && asks("other/secret.txt") && asks("other") && !asks("app"));
        w.load(&root.join("other/tool.exe")).unwrap();
        assert!(!ok("other/secret.txt"));
        w.set_project(&root.join("start")).unwrap();
        assert!(w.may_read(&root.join("start/notes.txt")));
    }

    #[cfg(windows)]
    #[test]
    fn other_computers_are_never_contacted_unasked() {
        let (_d, w) = ws();
        for p in [r"\\host.invalid\s\x", "//host.invalid/s/x", r"\\?\UNC\host.invalid\s\x", r"\\.\pipe\x"] {
            assert!(is_remote(&w.resolve(p)) && !w.may_read(&w.resolve(p)), "{p}");
            assert!(w.opens_outside(&format!(" `{p}` ")).is_some(), "{p}");
        }
        assert!(!is_remote(&w.project()));
    }

    #[test]
    fn a_folder_nobody_chose_is_not_a_project() {
        let d = tempfile::tempdir().unwrap();
        let w = Workspace::new(d.path().canonicalize().unwrap());
        assert!(!w.is_project_file(&w.resolve("a.rs")) && w.need_project().is_err());
        w.set_project(&w.resolve("code")).unwrap();
        assert!(w.is_project_file(&w.resolve("a.rs")));
    }

    #[test]
    fn files_are_found_from_what_a_binary_would_call_them() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap().join("game");
        let exe = std::env::current_exe().unwrap();
        for f in ["game.exe", "bin/win64/launcher.dll", "bin/win64/engine.dll", "mods/a/client.dll", "mods/b/client.dll"] {
            let p = root.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::copy(&exe, p).unwrap();
        }
        let w = Workspace::new(d.path().into());
        w.open(&root.join("game.exe")).unwrap();
        let one = |q: &str| {
            let v = w.locate(q);
            assert_eq!(v.len(), 1, "{q}: {v:?}");
            v[0].strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/")
        };
        assert_eq!(one(r"bin\win64\launcher.dll"), "bin/win64/launcher.dll");
        assert_eq!(one("launcher.dll"), "bin/win64/launcher.dll");
        assert_eq!(one("Engine"), "bin/win64/engine.dll");
        assert_eq!(one("a/client.dll"), "mods/a/client.dll");
        assert_eq!(w.locate("client.dll").len(), 2);
        assert_eq!(w.locate("*.dll").len(), 4);
        assert!(w.locate("nothing.dll").is_empty());
        // From inside bin/win64 the rest of the program is still found.
        w.open(&root.join("bin/win64/launcher.dll")).unwrap();
        assert_eq!(one("b/client.dll"), "mods/b/client.dll");
        // What the agent adds does not move the project.
        let before = w.project();
        w.add_folder(&root, false).unwrap();
        assert_eq!(w.project(), before);
        assert!(!w.has_project());
    }

    #[test]
    fn patterns() {
        let g = |p: &str, s: &str| glob(p.as_bytes(), s.as_bytes());
        assert!(g("*.dll", "a.dll") && g("bin/*/l*.dll", "bin/win64/launcher.dll") && g("*", "") && g("a*b*c", "aXbXbXc"));
        assert!(!g("*.dll", "a.dll.bak") && !g("a", "ab") && !g("a*b", "a"));
        assert!(!g(&"*a".repeat(40), &"a".repeat(39)));
    }

    #[test]
    fn home_and_system_folders_are_not_searched() {
        let home = directories::BaseDirs::new().unwrap().home_dir().to_path_buf();
        assert_eq!(program_root(&home.join("x.exe")), None);
        #[cfg(windows)]
        assert_eq!(program_root(Path::new(r"C:\Windows\System32\notepad.exe")), None);
        assert_eq!(program_root(&home.join("game/bin/win64/x.dll")), Some(home.join("game")));
    }

    #[cfg(unix)]
    #[test]
    fn links_out_of_the_project_do_not_count() {
        let (_d, w) = ws();
        let out = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(out.path(), w.project().join("link")).unwrap();
        assert!(!w.is_project_file(&w.resolve("link/x.rs")));
    }

    #[test]
    fn undo_takes_back_one_turn() {
        let (_d, w) = ws();
        let (a, b) = (w.resolve("a.txt"), w.resolve("sub/b.txt"));
        w.begin_turn();
        w.write(&a, b"one".to_vec()).unwrap();
        w.begin_turn();
        w.write(&a, b"two".to_vec()).unwrap();
        w.write(&a, b"three".to_vec()).unwrap();
        w.write(&b, b"new".to_vec()).unwrap();
        w.undo().unwrap();
        assert_eq!(std::fs::read(&a).unwrap(), b"one");
        assert!(!b.exists());
        assert!(w.take_news()[0].contains("undid"));
        // Someone else's edit survives.
        std::fs::write(&a, b"mine").unwrap();
        assert!(w.undo().unwrap()[0].starts_with("left"));
        assert_eq!(std::fs::read(&a).unwrap(), b"mine");
        assert!(w.undo().is_err());
    }

    #[test]
    fn stale_files_are_not_replaced() {
        let (_d, w) = ws();
        let a = w.resolve("a.txt");
        std::fs::write(&a, b"x").unwrap();
        assert!(w.check_fresh(&a, b"x").is_err());
        w.note_read(&a, b"x");
        assert!(w.check_fresh(&a, b"x").is_ok());
        assert!(w.check_fresh(&a, b"y").is_err());
    }

    #[test]
    fn folders_and_names() {
        let (_d, w) = ws();
        // The test binary is hundreds of megabytes, so three copies would be
        // parked as on-demand under the folder memory budget.
        let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples/elf-x64.so");
        std::fs::create_dir_all(w.resolve("bin")).unwrap();
        std::fs::create_dir_all(w.resolve("other")).unwrap();
        for f in ["bin/alpha.exe", "bin/beta.exe", "other/beta.exe"] {
            std::fs::copy(&sample, w.resolve(f)).unwrap();
        }
        std::fs::write(w.resolve("notes.md"), "hello").unwrap();
        assert_eq!(w.add_folder(&w.project(), true).unwrap(), 3);
        assert_eq!(w.progress(), (0, 3));
        w.analyse(|| {});
        assert_eq!(w.progress(), (3, 3));
        assert!(w.current().is_some());
        assert!(w.pick(Some("ALPHA")).is_ok());
        assert!(w.pick(Some("other/beta.exe")).is_ok());
        let e = w.pick(Some("beta")).err().unwrap().to_string();
        assert!(e.contains("several"), "{e}");
        assert_eq!(w.project_files(10), [(PathBuf::from("notes.md"), 5)]);
        assert!(w.write(&w.resolve("bin/alpha.exe"), vec![1]).is_err());
    }
}

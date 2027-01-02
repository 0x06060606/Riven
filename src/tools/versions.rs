//! Comparing two versions of a file, and taking notes along to the new one.

use super::{Args, Output, Workspace};
use crate::re::Binary;
use crate::re::notes::Notes;
use crate::re::prints::{self, Match, Print};
use anyhow::{Result, anyhow, bail};
use std::collections::HashMap;
use std::fmt::Write;

/// Notes of an earlier file with the same name: (hash, notes). The latest ones.
pub fn earlier(b: &Binary) -> Option<(String, Notes)> {
    let dir = crate::config::data_dir().join("projects");
    let own = &b.img.sha256[..32];
    let name = b.img.file_name().to_lowercase();
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    v.sort_by_key(|x| std::cmp::Reverse(x.0));
    v.into_iter().find_map(|(_, p)| {
        let id = p.file_stem()?.to_string_lossy().into_owned();
        let n = (id != own && id.len() == 32).then(|| Notes::load(&id))?;
        (n.source.to_lowercase() == name && !n.is_empty()).then_some((id, n))
    })
}

struct Old {
    title: String,
    prints: Vec<Print>,
    notes: Notes,
}

fn old(ws: &Workspace, b: &Binary, a: &Args) -> Result<Old> {
    if let Some(o) = a.opt("old") {
        let o = ws.pick(Some(&o))?;
        if o.img.sha256 == b.img.sha256 {
            bail!("both are the same file; `old` is the earlier version and `file` the new one");
        }
        if o.img.arch_name != b.img.arch_name {
            bail!("one is for {} and the other for {}; functions cannot be compared", o.img.arch_name, b.img.arch_name);
        }
        let notes = o.notes.read().unwrap().clone();
        return Ok(Old { title: o.img.path.display().to_string(), prints: prints::take(&o), notes });
    }
    let (id, notes) = earlier(b).ok_or_else(|| {
        anyhow!(
            "Riven has no notes on an earlier {}. If the old file still exists, add it to the workspace and name it in `old`.",
            b.img.file_name()
        )
    })?;
    let prints = prints::load(&id, &b.img.arch_name)?;
    Ok(Old { title: format!("the earlier {} ({})", notes.source, &id[..12]), prints, notes })
}

impl Old {
    fn label(&self, i: usize) -> String {
        let p = &self.prints[i];
        let given = self.notes.names.get(&p.addr).or(p.name.as_ref());
        given.cloned().unwrap_or_else(|| format!("sub_{:x}", p.addr))
    }
}

pub fn compare(ws: &Workspace, b: &Binary, a: Args) -> Result<Output> {
    let o = old(ws, b, &a)?;
    let new = prints::take(b);
    let m = prints::compare(&o.prints, &new);
    let changed: Vec<&(usize, usize)> = m.pairs.iter().filter(|(x, y)| o.prints[*x].exact != new[*y].exact).collect();
    let mut t = format!(
        "{} compared with {}:\n{} functions the same, {} changed, {} added, {} removed\n",
        b.img.file_name(),
        o.title,
        m.pairs.len() - changed.len(),
        changed.len(),
        m.added.len(),
        m.gone.len()
    );
    let what = a.opt("show").unwrap_or_else(|| "changed".into());
    let mut rows: Vec<(u32, String)> = match what.as_str() {
        "changed" => changed
            .iter()
            .map(|(x, y)| {
                let (p, q) = (&o.prints[*x], &new[*y]);
                let was = o.label(*x);
                let is = b.label(q.addr).unwrap_or_default();
                let name = if was == is || was.starts_with("sub_") { is } else { format!("{is}  (was {was})") };
                let uses = if p.uses != q.uses { "  strings or imports differ" } else { "" };
                (
                    p.size.abs_diff(q.size).max(1) + q.size / 8,
                    format!("{:#x} -> {:#x}  {} -> {} bytes  {name}{uses}", p.addr, q.addr, p.size, q.size),
                )
            })
            .collect(),
        "added" => m
            .added
            .iter()
            .map(|i| &new[*i])
            .map(|p| (p.size, format!("{:#x}  {} bytes  {}", p.addr, p.size, b.label(p.addr).unwrap_or_default())))
            .collect(),
        "removed" => m
            .gone
            .iter()
            .map(|i| (o.prints[*i].size, format!("{:#x}  {} bytes  {}", o.prints[*i].addr, o.prints[*i].size, o.label(*i))))
            .collect(),
        x => bail!("`show` must be changed, added or removed, not `{x}`"),
    };
    rows.sort_by_key(|r| std::cmp::Reverse(r.0));
    let (off, lim) = (a.num("offset", 0), a.num("limit", 60).clamp(1, 500));
    let _ = writeln!(t, "\n{what}, the largest first:");
    for r in rows.iter().skip(off).take(lim) {
        let _ = writeln!(t, "{}", r.1);
    }
    let end = (off + lim).min(rows.len());
    let _ = write!(
        t,
        "[{} of {}{}]",
        end.saturating_sub(off),
        rows.len(),
        if end < rows.len() { format!("; next offset {end}") } else { String::new() }
    );
    t.push_str("\nMatched by code, strings and calls. A function that was split, merged or heavily rewritten can show up as removed and added.");
    Ok(Output::text(t))
}

pub fn carry(ws: &Workspace, b: &Binary, a: Args) -> Result<Output> {
    let o = old(ws, b, &a)?;
    if o.notes.is_empty() {
        bail!("there are no notes on {}", o.title);
    }
    let new = prints::take(b);
    let m = prints::compare(&o.prints, &new);
    let r = apply(b, &o, &new, &m)?;
    prints::keep(b)?;
    Ok(Output::text(r))
}

fn apply(b: &Binary, o: &Old, new: &[Print], m: &Match) -> Result<String> {
    // Old function address -> (new print, whether the code is the same).
    let to: HashMap<u64, (&Print, bool)> =
        m.pairs.iter().map(|(x, y)| (o.prints[*x].addr, (&new[*y], o.prints[*x].exact == new[*y].exact))).collect();
    // An address inside a function, or of data that one refers to, can only be
    // found again through an instruction that is still the same one.
    let find = |va: u64| -> Option<(u64, bool)> {
        if let Some((p, same)) = to.get(&va) {
            return Some((p.addr, *same));
        }
        let (f, nth) = o.notes.spots.get(&va)?;
        let (p, _) = to.get(f).filter(|x| x.1)?;
        let i = b.disasm_fn(b.function(p.addr)?).into_iter().nth(*nth as usize)?;
        let inside = o.prints.iter().any(|q| (q.addr..q.addr + q.size as u64).contains(&va));
        Some((if inside { i.addr } else { i.target? }, true))
    };
    // Looking them up reads the notes, so it has to be done before changing them.
    let n = &o.notes;
    let about = n.names.keys().chain(n.comments.keys()).chain(n.ports.keys()).copied().chain(n.typed.iter().map(|t| t.at));
    let found: HashMap<u64, Option<(u64, bool)>> =
        about.chain(n.findings.iter().filter_map(|f| f.addr)).map(|va| (va, find(va))).collect();
    let place = |va: u64| found.get(&va).copied().flatten();
    let (mut names, mut comments, mut findings, mut ports) = (0, 0, 0, 0);
    let (mut check, mut lost) = (vec![], vec![]);
    let spots: Vec<(u64, Option<(u64, u32)>)> = o
        .notes
        .names
        .keys()
        .chain(o.notes.comments.keys())
        .filter_map(|a| place(*a))
        .map(|p| (p.0, prints::spot(b, p.0)))
        .collect();
    let mut n = b.notes.write().unwrap();
    for (va, s) in spots {
        if let Some(s) = s {
            n.spots.insert(va, s);
        }
    }
    for (va, name) in &o.notes.names {
        match place(*va) {
            None => lost.push(format!("{name} ({va:#x})")),
            // What was noted on the new file counts more.
            Some((at, _)) if n.names.contains_key(&at) || n.names.values().any(|x| x == name) => {}
            Some((at, same)) => {
                n.names.insert(at, name.clone());
                names += 1;
                if !same {
                    check.push(format!("{name} ({at:#x})"));
                }
            }
        }
    }
    for (va, c) in &o.notes.comments {
        if let Some((at, same)) = place(*va) {
            let c = if same { c.clone() } else { format!("{c} [from an earlier version; the code changed]") };
            n.comments.entry(at).or_insert(c);
            comments += 1;
        } else {
            lost.push(format!("comment at {va:#x}"));
        }
    }
    for f in &o.notes.findings {
        if n.findings.iter().any(|x| x.title == f.title) {
            continue;
        }
        let at = f.addr.map(place);
        let mut f = f.clone();
        if !matches!(at, None | Some(Some((_, true)))) {
            // Nobody has looked at the new code yet.
            f.confidence = "inferred".into();
            f.detail = format!(
                "{}\n[From an earlier version. The code it is about changed or was not found; check it again.]",
                f.detail
            )
            .trim()
            .into();
        }
        f.addr = at.flatten().map(|x| x.0);
        n.findings.push(f);
        findings += 1;
    }
    for (va, p) in &o.notes.ports {
        if let Some((at, same)) = place(*va) {
            let mut p = p.clone();
            if !same {
                p.status = "partial".into();
                check.push(format!("the rewrite in {} ({at:#x})", p.path));
            }
            n.ports.entry(at).or_insert(p);
            ports += 1;
        }
    }
    // Layouts can change with a version as well, but are a good start.
    let mut structs = 0;
    for (name, s) in &o.notes.structs {
        if !n.structs.contains_key(name) {
            n.structs.insert(name.clone(), s.clone());
            structs += 1;
        }
    }
    for t in &o.notes.typed {
        if let Some((at, _)) = place(t.at)
            && !n.typed.iter().any(|x| x.at == at && x.reg == t.reg)
        {
            n.typed.push(crate::re::types::Typed { at, ..t.clone() });
        }
    }
    n.save()?;
    drop(n);
    let list = |v: &[String]| {
        let more = if v.len() > 40 { format!(" … {} more", v.len() - 40) } else { String::new() };
        format!("{}{more}", v[..v.len().min(40)].join(", "))
    };
    let mut t = format!(
        "from {}: {names} names, {comments} comments, {findings} findings and {ports} rewrite marks carried over to {}",
        o.title,
        b.img.file_name()
    );
    if structs > 0 {
        let _ = write!(t, "\n{structs} structs came along; `structs` lists offsets that no longer fit");
    }
    if !check.is_empty() {
        let _ = write!(t, "\nthe code behind these changed, so check that they still fit ({}): {}", check.len(), list(&check));
    }
    if !lost.is_empty() {
        let _ = write!(t, "\nnot found in the new version ({}): {}", lost.len(), list(&lost));
    }
    Ok(t)
}

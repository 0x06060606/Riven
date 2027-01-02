//! Tools for structs.

use super::{Args, Output};
use crate::re::Binary;
use crate::re::types::{self, Field, Structs, Typed, Unknown};
use anyhow::{Result, anyhow, bail};
use std::collections::BTreeMap;
use std::fmt::Write;

fn pointer(b: &Binary) -> u32 {
    b.img.arch.bits() / 8
}

fn identifier(s: &str) -> Result<String> {
    let s = s.trim().trim_start_matches("struct ").trim();
    let ok = s.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | ':' | '<' | '>' | ','));
    if s.is_empty() || !ok || s.len() > 100 || s.starts_with(|c: char| c.is_ascii_digit()) {
        bail!("`{s}` is not a usable name");
    }
    Ok(s.into())
}

/// A struct as C would write it.
pub fn show(name: &str, all: &Structs, ptr: u32) -> String {
    let Some(s) = all.get(name) else { return String::new() };
    let size = if s.size > 0 { format!("  // {:#x} bytes", s.size) } else { String::new() };
    let mut o = format!("struct {name} {{{size}\n");
    let mut at = 0;
    for (off, f) in &s.fields {
        if *off > at {
            let _ = writeln!(o, "  /* {at:#x}: {:#x} bytes unknown */", off - at);
        }
        let ty = if f.ty.is_empty() { "?" } else { &f.ty };
        let (ty, dims) = ty.find('[').map_or((ty, ""), |i| (ty[..i].trim_end(), &ty[i..]));
        let note = if f.comment.is_empty() { String::new() } else { format!("  {}", f.comment) };
        let _ = writeln!(o, "  {ty} {}{dims};  // {off:#x}{note}", f.name);
        at = off + types::size_of(&f.ty, all, ptr).unwrap_or(1);
    }
    if s.size > at {
        let _ = writeln!(o, "  /* {at:#x}: {:#x} bytes unknown */", s.size - at);
    }
    o.push_str("};");
    o
}

pub fn define(b: &Binary, a: Args) -> Result<Output> {
    let name = identifier(&a.str("name")?)?;
    let ptr = pointer(b);
    let mut n = b.notes.write().unwrap();
    if a.flag("remove") {
        n.structs.remove(&name).ok_or_else(|| anyhow!("there is no struct `{name}`"))?;
        n.typed.retain(|t| t.name != name);
        n.save()?;
        return Ok(Output::text(format!("removed {name}")));
    }
    // On a copy, so that a mistake in one field leaves everything as it was.
    let mut all = n.structs.clone();
    let mut s = all.get(&name).cloned().unwrap_or_default();
    if !a.0["size"].is_null() {
        s.size = u32::try_from(a.num("size", 0))?;
    }
    for f in a.0["fields"].as_array().into_iter().flatten() {
        let x = Args(f);
        if f["offset"].is_null() {
            bail!("every field needs an `offset`");
        }
        let off = u32::try_from(x.num("offset", usize::MAX)).map_err(|_| anyhow!("`{}` is not an offset", f["offset"]))?;
        match x.opt("name") {
            None => drop(s.fields.remove(&off)),
            Some(field) => {
                let old = s.fields.get(&off).cloned().unwrap_or_default();
                let ty = x.opt("type").unwrap_or(old.ty);
                let comment = x.opt("comment").unwrap_or(old.comment).replace(['\n', '\r'], " ");
                let field = identifier(&field)?;
                if let Some((o, _)) = s.fields.iter().find(|(o, f)| **o != off && f.name == field) {
                    bail!("`{field}` already names the field at {o:#x}");
                }
                s.fields.insert(off, Field { name: field, ty: ty.trim().into(), comment });
            }
        }
    }
    all.insert(name.clone(), s.clone());
    // Overlaps are nearly always a wrong type or offset.
    let v: Vec<(&u32, &Field)> = s.fields.iter().collect();
    for w in v.windows(2) {
        let end = w[0].0 + types::size_of(&w[0].1.ty, &all, ptr).unwrap_or(1);
        if end > *w[1].0 {
            bail!("`{}` at {:#x} ends at {end:#x}, after `{}` begins at {:#x}", w[0].1.name, w[0].0, w[1].1.name, w[1].0);
        }
    }
    if let Some((o, f)) = v.last()
        && s.size > 0
        && **o + types::size_of(&f.ty, &all, ptr).unwrap_or(1) > s.size
    {
        bail!("`{}` at {o:#x} does not fit into {:#x} bytes", f.name, s.size);
    }
    n.structs = all;
    n.source = b.img.file_name();
    n.save()?;
    let text = show(&name, &n.structs, ptr);
    drop(n);
    crate::re::prints::keep(b)?;
    Ok(Output::text(text))
}

pub fn apply(b: &Binary, a: Args) -> Result<Output> {
    let at = b.resolve(&a.str("target")?)?;
    let f = b.function_at(at).ok_or_else(|| anyhow!("{at:#x} is not inside a known function"))?;
    let reg = a.str("register")?.trim().to_lowercase();
    if types::register(b, &reg).is_none() {
        bail!("`{reg}` is not a register that can hold a pointer here; use a whole one, such as {}", types::register_name(b, 1));
    }
    let same = |t: &Typed| t.at == at && t.reg == reg;
    if a.flag("remove") {
        let mut n = b.notes.write().unwrap();
        let before = n.typed.len();
        n.typed.retain(|t| !same(t));
        if n.typed.len() == before {
            bail!("nothing is known about {reg} at {at:#x}");
        }
        n.save()?;
        return Ok(
            Output::text("removed; what followed from it in other functions stays until it is removed there").at(f.addr, f.end)
        );
    }
    let name = identifier(a.str("name")?.trim_end_matches('*'))?;
    let (typed, all) = {
        let mut n = b.notes.write().unwrap();
        // Saying that something is a struct comes first; its fields follow.
        n.structs.entry(name.clone()).or_default();
        n.typed.retain(|t| !same(t));
        n.typed.push(Typed { at, reg: reg.clone(), name: name.clone(), derived: false });
        n.source = b.img.file_name();
        (n.typed.clone(), n.structs.clone())
    };
    let more = if a.0["follow_calls"] == false { vec![] } else { types::spread(b, at, &typed, &all) };
    {
        let mut n = b.notes.write().unwrap();
        n.typed.extend(more.iter().cloned());
        n.save()?;
    }
    crate::re::prints::keep(b)?;
    let mut o = format!("{reg} is a {name}* at {}", b.place(at));
    if !more.is_empty() {
        let l: Vec<String> = more.iter().take(30).map(|t| format!("{} ({} is a {}*)", b.place(t.at), t.reg, t.name)).collect();
        let rest = if more.len() > 30 { format!(" … {} more", more.len() - 30) } else { String::new() };
        let _ = write!(o, "\nand so, through calls, in {}{rest}", l.join(", "));
    }
    let _ = write!(o, "\n\n{}", used(b, Some(&name)));
    Ok(Output::text(o).at(f.addr, f.end))
}

pub fn list(b: &Binary, a: Args) -> Result<Output> {
    let name = a.opt("name").map(|n| identifier(&n)).transpose()?;
    let all = b.notes.read().unwrap().structs.clone();
    if let Some(n) = &name
        && !all.contains_key(n)
    {
        bail!("there is no struct `{n}`. There are: {}", all.keys().cloned().collect::<Vec<_>>().join(", "));
    }
    if all.is_empty() {
        return Ok(Output::text(
            "no structs yet. use_struct says where a register points at one; define_struct gives it fields.",
        ));
    }
    let mut o = String::new();
    for n in all.keys().filter(|n| name.as_ref().is_none_or(|x| x == *n)) {
        let _ = writeln!(o, "{}\n", show(n, &all, pointer(b)));
    }
    o.push_str(&used(b, name.as_deref()));
    Ok(Output::text(o))
}

/// Where a struct is used, and what of it is still unknown.
fn used(b: &Binary, name: Option<&str>) -> String {
    let (typed, all) = {
        let n = b.notes.read().unwrap();
        (n.typed.clone(), n.structs.clone())
    };
    let mut functions: Vec<_> = typed.iter().filter_map(|t| b.function_at(t.at)).collect();
    functions.sort_by_key(|f| f.addr);
    functions.dedup_by_key(|f| f.addr);
    let mut unknown: BTreeMap<Unknown, Vec<u64>> = BTreeMap::new();
    let mut count = 0;
    for f in functions {
        let r = types::follow(b, f, &typed, &all);
        count += usize::from(typed.iter().any(|t| (f.addr..f.end).contains(&t.at) && name.is_none_or(|n| t.name == n)));
        for (u, at) in r.unknown.into_iter().filter(|(u, _)| name.is_none_or(|n| u.name == n)) {
            unknown.entry(u).or_default().push(at);
        }
    }
    let mut o = format!("known in {count} functions");
    if unknown.is_empty() {
        o.push_str("; every access there falls on a known field");
        return o;
    }
    let _ = write!(o, "\naccessed there, but not defined yet (offset, size, where):");
    for (u, at) in unknown.iter().take(120) {
        let l: Vec<String> =
            at.iter().take(4).map(|a| format!("{a:#x} in {}", b.place(b.function_at(*a).map_or(*a, |f| f.addr)))).collect();
        let more = if at.len() > 4 { format!(" … +{}", at.len() - 4) } else { String::new() };
        let _ = write!(o, "\n  {}+{:#x}  {}  {}{more}", u.name, u.offset, u.size, l.join(", "));
    }
    if unknown.len() > 120 {
        let _ = write!(o, "\n  … {} more", unknown.len() - 120);
    }
    o
}

//! Pointers to structs, followed through compiled code of several platforms.

use riven::tools::{Workspace, native};
use serde_json::{Value, json};
use std::path::Path;

#[test]
fn a_struct_is_followed_through_registers_stack_and_calls() {
    let d = tempfile::tempdir().unwrap();
    unsafe { std::env::set_var("RIVEN_HOME", d.path()) };
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples");
    for (file, reg) in [
        ("object-elf-x64-O1.so", "rdi"),
        ("object-elf-x64-O0.so", "rdi"),
        ("object-pe-x64-O1.dll", "rcx"),
        ("object-pe-x64-O0.dll", "rcx"),
        ("object-elf-arm64-O1.so", "x0"),
        ("object-elf-arm64-O0.so", "x0"),
    ] {
        let ws = Workspace::new(d.path().into());
        ws.open(&dir.join(file)).unwrap();
        let go = |n: &str, a: Value| native::run(&ws, n, &a).map(|o| o.text).unwrap_or_else(|e| panic!("{file} {n}: {e:#}"));
        // Before anything is defined, the offsets in use are the clue.
        let o = go("use_struct", json!({"target": "object_damage", "register": reg, "name": "Player"}));
        assert!(o.contains("through calls") && o.contains("Player+0x14  4") && o.contains("Player+0x18  8"), "{file}: {o}");
        // Found only in the function that is called.
        assert!(o.contains("Player+0x30"), "{file}: {o}");
        go(
            "define_struct",
            json!({"name": "Vec3", "size": 12, "fields": [
            {"offset": 0, "name": "x", "type": "float"}, {"offset": 4, "name": "y", "type": "float"}, {"offset": "8", "name": "z", "type": "float"}]}),
        );
        go(
            "define_struct",
            json!({"name": "Weapon", "fields": [{"offset": 0, "name": "ammo", "type": "int"}, {"offset": 4, "name": "max", "type": "int"}]}),
        );
        let o = go(
            "define_struct",
            json!({"name": "Player", "fields": [
            {"offset": 0, "name": "vtable", "type": "void*"}, {"offset": "0x8", "name": "pos", "type": "Vec3"},
            {"offset": "0x14", "name": "health", "type": "int", "comment": "dead at 0"}, {"offset": 24, "name": "weapon", "type": "Weapon*"},
            {"offset": 32, "name": "kills", "type": "int[4]"}]}),
        );
        assert!(o.contains("int kills[4];  // 0x20") && o.contains("dead at 0"), "{o}");
        let code = go("function", json!({"target": "object_damage"}));
        for want in ["Player.health", "Player.weapon", "Weapon.ammo", "Player.kills[2]"] {
            assert!(code.contains(want), "{file}: no {want} in\n{code}");
        }
        let o = go("structs", json!({"name": "Player"}));
        assert!(o.contains("Player+0x30") && !o.contains("Player+0x14"), "{file}: only `next` is left: {o}");
        go("define_struct", json!({"name": "Player", "fields": [{"offset": 48, "name": "next", "type": "Player*"}]}));
        go("use_struct", json!({"target": "object_total", "register": reg, "name": "Player"}));
        let code = go("function", json!({"target": "object_total"}));
        for want in ["Player.next", "Player.health", "Weapon.max"] {
            assert!(code.contains(want), "{file}: no {want} in\n{code}");
        }
        assert!(go("structs", json!({})).contains("every access there falls on a known field"), "{file}");
        // Mistakes change nothing.
        for bad in [
            json!({"name": "Player", "fields": [{"offset": 2, "name": "odd", "type": "int"}]}),
            json!({"name": "Player", "size": 16}),
            json!({"name": "Player", "fields": [{"offset": 100, "name": "health"}]}),
            json!({"name": "9x"}),
        ] {
            assert!(native::run(&ws, "define_struct", &bad).is_err(), "{bad}");
        }
        assert!(go("structs", json!({})).contains("every access"));
        assert!(
            native::run(&ws, "use_struct", &json!({"target": "object_total", "register": "eflags", "name": "Player"})).is_err()
        );
    }
}

#[test]
fn exports_hold_what_was_found() {
    use riven::re::export::{Tool, script};
    use riven::re::types::{Field, Struct, Typed};
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples");
    let b = riven::re::Binary::open(&dir.join("object-elf-x64-O1.so")).unwrap();
    let at = b.resolve("object_damage").unwrap();
    {
        // Only in memory, so that no other test finds them.
        let mut n = b.notes.write().unwrap();
        *n = Default::default();
        assert!(n.is_empty());
    }
    assert!(script(&b, Tool::Ida).is_err(), "nothing to export");
    {
        let mut n = b.notes.write().unwrap();
        n.comments.insert(at, "a \"quote\", a \\ and a\ttab – ü".into());
        let f = |name: &str, ty: &str| Field { name: name.into(), ty: ty.into(), ..Default::default() };
        // An unknown type takes the place up to the next field.
        let fields = [(0, f("odd", "Mystery")), (20, f("health", "int")), (24, f("self_", "P*"))].into();
        n.structs.insert("P".into(), Struct { size: 0, fields });
        n.typed.push(Typed { at, reg: "rdi".into(), name: "P".into(), derived: false });
        // More than fits into one Java string.
        for f in &b.an.functions {
            n.names.insert(f.addr, format!("{}_{:x}", "x".repeat(20_000), f.addr));
        }
    }
    let java = script(&b, Tool::Ghidra).unwrap();
    assert!(java.contains("a \\\"quote\\\", a \\\\ and a tab \\u2013 \\u00fc"), "the text is escaped");
    assert!(java.contains("M\\t0\\tbytes\\t20\\t1\\t\\todd") && java.contains(&format!("P\\t{at:x}\\t0\\tP")));
    assert!(java.contains("data1()") && java.lines().all(|l| l.len() < 65_000) && !java.contains("@PARTS@"));
    let ida = script(&b, Tool::Ida).unwrap();
    assert!(ida.contains("P.health") && !ida.contains("@DATA@") && !ida.contains("@BASE@"));
}

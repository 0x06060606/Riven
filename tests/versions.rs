//! Work that goes on with the next version of a file.

use riven::re::Binary;
use riven::tools::{Output, Workspace, native};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

fn sample(n: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/samples").join(n)
}

fn run(ws: &Workspace, name: &str, args: Value) -> Output {
    native::run(ws, name, &args).unwrap_or_else(|e| panic!("{name}: {e:#}"))
}

/// Notes are kept by hash in one place, so this is one test.
#[test]
fn notes_survive_an_update_that_replaces_the_file() {
    let d = tempfile::tempdir().unwrap();
    unsafe { std::env::set_var("RIVEN_HOME", d.path().join("home")) };
    for arch in ["x64", "arm64"] {
        // The same path before and after, as with any program that updates.
        let f = d.path().join(format!("lib{arch}.so"));
        std::fs::copy(sample(&format!("elf-{arch}-stripped.so")), &f).unwrap();
        let ws = Workspace::new(d.path().into());
        let b = ws.open(&f).unwrap();
        let sym = Binary::open(&sample(&format!("elf-{arch}.so"))).unwrap();
        let at = |n: &str| format!("{:#x}", sym.resolve(n).unwrap());
        let find = |b: &Binary, n: &str| b.resolve(n).unwrap();
        run(&ws, "annotate", json!({"target": at("mix"), "name": "tea_mix"}));
        run(&ws, "annotate", json!({"target": at("twice"), "name": "double_it"}));
        run(&ws, "annotate", json!({"target": at("sample_check"), "name": "check_licence"}));
        // A comment inside a function.
        let mix = b.function(find(&b, "tea_mix")).unwrap();
        let third = b.disasm_fn(mix)[2].addr;
        run(&ws, "annotate", json!({"target": format!("{third:#x}"), "comment": "third instruction"}));
        run(&ws, "record_finding", json!({"title": "weak hash", "target": "tea_mix", "confidence": "confirmed"}));
        run(
            &ws,
            "record_finding",
            json!({"title": "check can be skipped", "target": "check_licence", "confidence": "confirmed"}),
        );
        drop((ws, b));

        std::fs::copy(sample(&format!("elf-{arch}-v2-stripped.so")), &f).unwrap();
        let ws = Workspace::new(d.path().into());
        let b = ws.open(&f).unwrap();
        let o = native::overview(&b);
        assert!(o.contains("new version: Riven has 3 names and 2 findings"), "{o}");
        let c = run(&ws, "compare_versions", json!({})).text;
        assert!(c.contains("1 changed, 1 added, 0 removed") && c.contains("was check_licence"), "{c}");
        assert!(run(&ws, "compare_versions", json!({"show": "added"})).text.contains("sample_added"));
        let c = run(&ws, "carry_notes", json!({})).text;
        assert!(c.contains("3 names, 1 comments, 2 findings") && c.contains("still fit (1): check_licence"), "{c}");
        assert_ne!(format!("{:#x}", find(&b, "tea_mix")), at("mix"), "it has moved");
        assert!(run(&ws, "function", json!({"target": "tea_mix"})).text.contains("0x9e3779b9") || arch == "arm64");
        assert!(run(&ws, "function", json!({"target": "double_it"})).text.contains("address taken"));
        let mix = b.function(find(&b, "tea_mix")).unwrap();
        assert_eq!(b.disasm_fn(mix)[2].comment.as_deref(), Some("third instruction"));
        let n = b.notes.read().unwrap();
        let sure = |t: &str| n.findings.iter().find(|f| f.title == t).unwrap().confidence.clone();
        assert_eq!((sure("weak hash").as_str(), sure("check can be skipped").as_str()), ("confirmed", "inferred"));
        drop(n);
        // Again changes nothing, and the new file has notes of its own now.
        assert!(run(&ws, "carry_notes", json!({})).text.contains("0 names, "));
        assert!(!native::overview(&b).contains("new version: "));
        // With the old file at hand.
        run(&ws, "add_to_workspace", json!({"paths": [sample(&format!("elf-{arch}.so"))]}));
        let c = run(&ws, "compare_versions", json!({"old": format!("elf-{arch}.so")})).text;
        assert!(c.contains("1 changed, 1 added"), "{c}");
    }
}

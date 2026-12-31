//! The built-in engine against small programs whose contents are known: one C
//! file built for each platform (see `samples/build.sh`).

use riven::re::Binary;
use riven::re::analysis::XKind;
use std::path::PathBuf;
use std::sync::OnceLock;

fn open(name: &str) -> Binary {
    // Notes would come from, and go to, the user's own folder.
    static HOME: OnceLock<tempfile::TempDir> = OnceLock::new();
    HOME.get_or_init(|| {
        let d = tempfile::tempdir().unwrap();
        unsafe { std::env::set_var("RIVEN_HOME", d.path()) };
        d
    });
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/samples").join(name);
    Binary::open(&p).unwrap()
}

struct Sample {
    file: &'static str,
    kind: &'static str,
    /// Addresses as `llvm-nm` prints them: check, mix, scale, twice, run.
    at: [u64; 5],
    /// Whether the file names its local functions.
    names: bool,
}

const NAMES: [&str; 5] = ["sample_check", "mix", "sample_scale", "twice", "sample_run"];

const fn sample(file: &'static str, kind: &'static str, at: [u64; 5], names: bool) -> Sample {
    Sample { file, kind, at, names }
}

const ELF_X64: [u64; 5] = [0x15a0, 0x1600, 0x1640, 0x1660, 0x1670];
const ELF_X86: [u64; 5] = [0x1440, 0x14b0, 0x14f0, 0x1520, 0x1530];
const ELF_ARM: [u64; 5] = [0x105ac, 0x10624, 0x10658, 0x10680, 0x10688];
const MACHO_X64: [u64; 5] = [0x540, 0x5b0, 0x600, 0x620, 0x630];
const MACHO_ARM: [u64; 5] = [0x548, 0x5c0, 0x5f4, 0x61c, 0x624];

const SAMPLES: [Sample; 12] = [
    sample("elf-x64.so", "ELF x64 shared object", ELF_X64, true),
    sample("elf-x64-stripped.so", "ELF x64 shared object", ELF_X64, false),
    sample("elf-x86.so", "ELF x86 shared object", ELF_X86, true),
    sample("elf-x86-stripped.so", "ELF x86 shared object", ELF_X86, false),
    sample("elf-arm64.so", "ELF arm64 shared object", ELF_ARM, true),
    sample("elf-arm64-stripped.so", "ELF arm64 shared object", ELF_ARM, false),
    sample("macho-x64.dylib", "Mach-O x64 dylib", MACHO_X64, true),
    sample("macho-x64-stripped.dylib", "Mach-O x64 dylib", MACHO_X64, false),
    sample("macho-arm64.dylib", "Mach-O arm64 dylib", MACHO_ARM, true),
    sample("macho-arm64-stripped.dylib", "Mach-O arm64 dylib", MACHO_ARM, false),
    // Each section of an object gets an address of its own, from 0x10000.
    sample("object-x64.o", "ELF x64 object", [0x10000, 0x10060, 0x100a0, 0x100c0, 0x100d0], true),
    sample("pe-arm64.dll", "PE arm64 DLL", PE_ARM, false),
];
const PE_ARM: [u64; 5] = [0x1_8000_1000, 0x1_8000_1074, 0x1_8000_10a8, 0x1_8000_10cc, 0x1_8000_10d4];

/// The function calls through a thunk or a slot that carries this name.
fn calls(b: &Binary, from: u64, name: &str) -> bool {
    b.callees(b.function(from).unwrap()).iter().any(|c| b.name(*c).as_deref() == Some(name))
}

#[test]
fn functions_are_found_where_they_are() {
    for s in SAMPLES {
        let b = open(s.file);
        assert_eq!(b.img.kind, s.kind, "{}", s.file);
        for (i, (at, name)) in s.at.iter().zip(NAMES).enumerate() {
            let f = b.function(*at).unwrap_or_else(|| panic!("{}: no function {name} at {at:#x}", s.file));
            let next = s.at.get(i + 1).copied().unwrap_or(u64::MAX);
            assert!(f.end > *at && f.end <= next, "{}: {name} ends at {:#x}", s.file, f.end);
            let exported = name.starts_with("sample_");
            if s.names || exported {
                assert_eq!(b.name(*at).as_deref(), Some(name), "{}", s.file);
                assert_eq!(b.resolve(name).unwrap(), *at, "{}", s.file);
            } else {
                assert_eq!(b.name(*at), None, "{}", s.file);
            }
        }
    }
}

#[test]
fn calls_strings_and_tables_are_connected() {
    for s in SAMPLES {
        let (b, file) = (open(s.file), s.file);
        let [check, mix, scale, twice, run] = s.at;
        assert_eq!(b.callers(mix), [check, scale], "{file}: callers of mix");
        assert!(b.callers(check).contains(&run), "{file}: callers of sample_check");
        assert!(calls(&b, check, "puts"), "{file}: the call to puts");
        let slot = b.resolve("puts").unwrap();
        assert!(b.callers(slot).contains(&check), "{file}: references to puts");
        let text: Vec<String> = b.strings_of(b.function(check).unwrap()).iter().map(|x| b.text(x.1)).collect();
        for t in ["sample: key accepted", "sample: key refused"] {
            assert!(text.iter().any(|x| x == t), "{file}: {t} in {text:?}");
        }
        let tea = b.signals.iter().find(|x| x.name.starts_with("TEA/XTEA")).unwrap_or_else(|| panic!("{file}: no constant"));
        assert!(tea.at.iter().all(|a| b.function_at(*a).unwrap().addr == mix), "{file}");
        if s.kind.ends_with("object") {
            continue; // its tables are filled in by relocations that stay as they are
        }
        for (what, to) in [("sample_scale", scale), ("twice", twice)] {
            assert!(b.xrefs_to(to, to + 1).iter().any(|x| x.kind == XKind::Ptr), "{file}: the pointer to {what}");
        }
        let ops = b.resolve("sample_ops").unwrap();
        assert!(b.refs(ops).iter().any(|x| b.function_at(x.from).is_some_and(|f| f.addr == run)) || file.starts_with("elf"));
    }
}

#[test]
fn the_entry_point_always_answers_to_its_name() {
    // On Linux the symbols call it `_start`, on macOS `main`.
    let b = Binary::open(&std::env::current_exe().unwrap()).unwrap();
    assert_eq!(b.resolve("entry").unwrap(), b.img.entry.unwrap());
}

#[test]
fn modules_are_described() {
    for s in SAMPLES.iter().filter(|s| !s.kind.ends_with("object")) {
        let b = open(s.file);
        let mut ex: Vec<&str> = b.img.exports.iter().map(|e| e.0.as_str()).collect();
        ex.sort();
        assert_eq!(ex, ["sample_check", "sample_names", "sample_ops", "sample_run", "sample_scale"], "{}", s.file);
        let puts = b.img.imports.iter().find(|i| i.name == "puts" && i.slot != 0).expect(s.file);
        let from = match s.kind.split(' ').next().unwrap() {
            "PE" => "host.exe",
            "Mach-O" => "/usr/lib/libSystem.B.dylib",
            _ => "", // ELF does not say
        };
        assert_eq!(puts.lib, from, "{}", s.file);
        let on = |n: &str| b.img.hardening.iter().find(|h| h.0 == n).map(|h| h.1);
        assert_eq!(on("PIE").or(on("ASLR")), Some(true), "{}", s.file);
    }
}

#[test]
fn disassembly_reads_like_the_source() {
    for (file, want) in [
        ("elf-x64.so", ["call mix", "call puts", "0x9e3779b9"]),
        ("elf-x86.so", ["call mix", "call puts", "0x9e3779b9"]),
        ("macho-x64.dylib", ["call mix", "call puts", "0x9e3779b9"]),
        ("elf-arm64.so", ["bl mix", "bl puts", "#0x9e37"]),
        ("macho-arm64.dylib", ["bl mix", "bl puts", "#0x9e37"]),
    ] {
        let b = open(file);
        let all: Vec<String> = ["sample_check", "mix"]
            .iter()
            .flat_map(|n| b.disasm_fn(b.function(b.resolve(n).unwrap()).unwrap()))
            .map(|i| format!("{} ; {}", i.text, i.comment.unwrap_or_default()))
            .collect();
        let all = all.join("\n");
        for w in want {
            assert!(all.contains(w), "{file}: `{w}` in\n{all}");
        }
        assert!(all.contains("sample: key refused"), "{file}: the string beside the code\n{all}");
        assert!(!all.contains("(bad)") && !all.contains(".word"), "{file}\n{all}");
    }
}

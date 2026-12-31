//! Small, fast colouring for assembly, C-like code and tool output.

use super::theme::Theme;
use ratatui::style::{Modifier, Style};
use ratatui::text::Span;

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

const REGS: &[&str] = &[
    "al", "ah", "ax", "bl", "bh", "bx", "cl", "ch", "cx", "dl", "dh", "dx", "si", "di", "bp", "sp", "sil", "dil", "bpl", "spl",
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "eip",
    "cs", "ds", "es", "fs", "gs", "ss", "xzr", "wzr", "lr", "pc",
];

fn is_reg(w: &str) -> bool {
    if REGS.contains(&w) {
        return true;
    }
    let digits = w.trim_start_matches(|c: char| c.is_ascii_lowercase());
    let head = &w[..w.len() - digits.len()];
    let n = digits.trim_end_matches(['d', 'w', 'b']);
    !n.is_empty()
        && n.len() <= 2
        && n.chars().all(|c| c.is_ascii_digit())
        && matches!(head, "r" | "x" | "w" | "v" | "q" | "d" | "s" | "xmm" | "ymm" | "zmm" | "st" | "mm" | "k")
}

pub fn mnemonic_style(m: &str, t: &Theme) -> Style {
    let c = if m.starts_with("call") || m == "bl" || m == "blr" || m == "syscall" || m == "svc" {
        t.accent
    } else if m.starts_with("ret") || matches!(m, "int3" | "ud2" | "hlt" | "brk" | "(bad)") {
        t.err
    } else if m.starts_with('j') || m == "b" || m.starts_with("b.") || matches!(m, "br" | "cbz" | "cbnz" | "tbz" | "tbnz") {
        t.warn
    } else if matches!(m, "nop" | "endbr64" | "endbr32") {
        t.faint
    } else {
        return t.t();
    };
    t.fg(c).add_modifier(Modifier::BOLD)
}

/// One instruction, without its address.
pub fn asm(s: &str, t: &Theme) -> Vec<Span<'static>> {
    let (code, comment) = match s.find("  ; ") {
        Some(i) => (&s[..i], Some(&s[i..])),
        None => (s, None),
    };
    let mut out = Vec::new();
    let end = code.find(' ').unwrap_or(code.len());
    out.push(Span::styled(code[..end].to_string(), mnemonic_style(&code[..end], t)));
    scan(&code[end..], &mut out, t, |w| {
        if is_reg(w) {
            t.d()
        } else if matches!(w, "ptr" | "byte" | "word" | "dword" | "qword" | "xmmword" | "ymmword" | "short") {
            t.f()
        } else {
            t.fg(t.symbol)
        }
    });
    if let Some(c) = comment {
        out.push(Span::styled(c.to_string(), t.fg(if c.contains('"') { t.string } else { t.faint })));
    }
    out
}

/// Split into words, numbers, strings and punctuation.
fn scan(s: &str, out: &mut Vec<Span<'static>>, t: &Theme, word: impl Fn(&str) -> Style) {
    let mut it = s.char_indices().peekable();
    while let Some((i, ch)) = it.next() {
        let mut j = i + ch.len_utf8();
        let mut take = |f: &dyn Fn(char) -> bool| {
            while let Some((k, c)) = it.peek()
                && f(*c)
            {
                j = k + c.len_utf8();
                it.next();
            }
            j
        };
        if ch.is_ascii_digit() {
            let j = take(&|c| c.is_ascii_alphanumeric() || c == '.');
            let w = &s[i..j];
            out.push(Span::styled(w.to_string(), t.fg(if w.len() > 6 && w.starts_with("0x") { t.addr } else { t.number })));
        } else if is_word(ch) {
            let j = take(&is_word);
            out.push(Span::styled(s[i..j].to_string(), word(&s[i..j])));
        } else if ch == '"' || ch == '\'' {
            let mut esc = false;
            for (k, c) in it.by_ref() {
                j = k + c.len_utf8();
                if !esc && c == ch {
                    break;
                }
                esc = !esc && c == '\\';
            }
            out.push(Span::styled(s[i..j].to_string(), t.fg(t.string)));
        } else {
            let j = take(&|c| !is_word(c) && c != '"' && c != '\'');
            out.push(Span::styled(s[i..j].to_string(), t.f()));
        }
    }
}

const KEYWORDS: &[&str] = &[
    "if",
    "else",
    "for",
    "while",
    "do",
    "return",
    "break",
    "continue",
    "switch",
    "case",
    "default",
    "goto",
    "struct",
    "union",
    "enum",
    "typedef",
    "static",
    "const",
    "extern",
    "volatile",
    "sizeof",
    "fn",
    "let",
    "mut",
    "pub",
    "use",
    "impl",
    "match",
    "loop",
    "in",
    "def",
    "import",
    "from",
    "as",
    "class",
    "try",
    "except",
    "finally",
    "with",
    "lambda",
    "yield",
    "async",
    "await",
    "function",
    "var",
    "new",
    "this",
    "self",
    "null",
    "NULL",
    "None",
    "nullptr",
    "true",
    "false",
    "True",
    "False",
    "and",
    "or",
    "not",
    "rule",
    "strings",
    "condition",
    "meta",
    "foreach",
    "param",
    "end",
    "then",
    "fi",
    "elif",
    "public",
    "private",
    "namespace",
    "using",
];
const TYPES: &[&str] = &[
    "void",
    "int",
    "char",
    "long",
    "short",
    "float",
    "double",
    "unsigned",
    "signed",
    "bool",
    "auto",
    "u8",
    "u16",
    "u32",
    "u64",
    "i8",
    "i16",
    "i32",
    "i64",
    "usize",
    "isize",
    "str",
    "String",
    "Vec",
    "BYTE",
    "WORD",
    "DWORD",
    "QWORD",
    "HANDLE",
    "BOOL",
    "LPVOID",
    "PVOID",
    "uint",
    "ulong",
    "undefined",
    "undefined4",
    "undefined8",
    "code",
    "size_t",
    "wchar_t",
];

/// The language of a file, by its name.
pub fn lang_of(p: &std::path::Path) -> &'static str {
    match p.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase().as_str() {
        "py" => "python",
        "sh" | "ps1" | "bash" | "cmake" => "sh",
        "toml" | "yaml" | "yml" | "ini" | "cfg" | "conf" => "toml",
        "rb" => "ruby",
        "yar" | "yara" => "yara",
        "asm" | "s" | "nasm" => "asm",
        "diff" | "patch" => "diff",
        "txt" | "md" | "log" | "csv" | "json" | "def" | "" => "text",
        _ => "c",
    }
}

pub fn code(lang: &str, s: &str, t: &Theme) -> Vec<Span<'static>> {
    match lang {
        "asm" | "nasm" | "x86asm" | "assembly" | "armasm" | "arm" | "disasm" => return listing(s, t),
        "" | "text" | "txt" | "plain" | "hex" | "output" | "console" => return output(s, t),
        "diff" => {
            let c = match s.chars().next() {
                Some('+') => t.ok,
                Some('-') => t.err,
                Some('@') => t.addr,
                _ => t.text,
            };
            return vec![Span::styled(s.to_string(), t.fg(c))];
        }
        _ => {}
    }
    let hash = matches!(lang, "python" | "py" | "sh" | "bash" | "powershell" | "ps1" | "yaml" | "toml" | "ruby" | "yara");
    let trimmed = s.trim_start();
    let cut = if trimmed.starts_with("/*") || trimmed.starts_with("* ") || (hash && trimmed.starts_with('#')) {
        Some(s.len() - trimmed.len())
    } else if hash {
        s.find(" # ")
    } else {
        // `//` in a string, such as a URL, is not a comment.
        s.match_indices("//").map(|m| m.0).find(|i| s[..*i].matches('"').count().is_multiple_of(2))
    };
    let (body, comment) = s.split_at(cut.unwrap_or(s.len()));
    let mut out = Vec::new();
    scan(body, &mut out, t, |w| {
        if KEYWORDS.contains(&w) {
            t.a().add_modifier(Modifier::BOLD)
        } else if TYPES.contains(&w) || w.ends_with("_t") {
            t.fg(t.number)
        } else {
            t.t()
        }
    });
    // A word right before `(` is a call.
    for i in 0..out.len().saturating_sub(1) {
        if out[i + 1].content.starts_with('(') && out[i].style == t.t() {
            out[i].style = t.fg(t.symbol);
        }
    }
    if !comment.is_empty() {
        out.push(Span::styled(comment.to_string(), t.f().add_modifier(Modifier::ITALIC)));
    }
    out
}

/// `0x1400  mov eax, 1` or a label.
fn listing(s: &str, t: &Theme) -> Vec<Span<'static>> {
    let body = s.trim_start();
    let pad = s.len() - body.len();
    let mut out = vec![Span::raw(" ".repeat(pad))];
    if body.ends_with(':') && !body.contains(' ') {
        out.push(Span::styled(body.to_string(), t.fg(t.warn)));
        return out;
    }
    if body.starts_with(';') || body.starts_with('#') {
        out.push(Span::styled(body.to_string(), t.f()));
        return out;
    }
    let first = body.split([' ', ':']).next().unwrap_or("");
    let is_addr = first.len() >= 4
        && first.trim_start_matches("0x").chars().all(|c| c.is_ascii_hexdigit())
        && first.chars().any(|c| c.is_ascii_digit());
    if is_addr {
        let rest = body[first.len()..].trim_start_matches(':');
        let code = rest.trim_start();
        out.push(Span::styled(first.to_string(), t.fg(t.addr)));
        out.push(Span::raw(" ".repeat((rest.len() - code.len()).max(1))));
        if !code.is_empty() {
            out.extend(asm(code, t));
        }
    } else if !body.is_empty() {
        out.extend(asm(body, t));
    }
    out
}

/// Tool output: disassembly where it looks like it, otherwise just addresses,
/// strings and headings.
pub fn output(s: &str, t: &Theme) -> Vec<Span<'static>> {
    if s.starts_with("loc_") && s.ends_with(':') {
        return vec![Span::styled(s.to_string(), t.fg(t.warn))];
    }
    if s.starts_with('[') && s.ends_with(']') || s.starts_with('…') {
        return vec![Span::styled(s.to_string(), t.f())];
    }
    if !s.starts_with(' ')
        && let Some((k, v)) = s.split_once(':')
        && k.len() < 48
        && !k.starts_with("0x")
        && !v.starts_with('\\')
    {
        let mut out = vec![Span::styled(format!("{k}:"), t.d())];
        scan(v, &mut out, t, |_| t.t());
        return out;
    }
    let mut out = Vec::new();
    scan(s, &mut out, t, |w| if w.starts_with("sub_") || w.starts_with("loc_") { t.fg(t.symbol) } else { t.t() });
    out
}

/// Output of a tool that prints instructions.
pub fn tool_line(tool: &str, s: &str, t: &Theme) -> Vec<Span<'static>> {
    let code = matches!(tool, "function" | "disassemble")
        && s.starts_with("0x")
        && s.split_once("  ").is_some_and(|(_, r)| r.starts_with(|c: char| c.is_ascii_lowercase() || c == '('));
    if code { listing(s, t) } else { output(s, t) }
}

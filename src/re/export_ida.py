# Names, comments and structs that Riven collected. Run it in IDA on the same
# binary: File > Script file.
import re
import ida_bytes
import ida_idaapi
import ida_kernwin
import ida_nalt
import ida_name
import idc

HASH = "@HASH@"
BASE = @BASE@
DATA = [
@DATA@]


def ident(s):
    s = re.sub(r"[^0-9A-Za-z_]", "_", s)
    return "_" + s if s[:1].isdigit() else s


def declarations(structs):
    """C text for all structs, each after those it contains."""
    ints = {1: "char", 2: "short", 4: "int", 8: "__int64"}
    out = ["#pragma pack(push, 1)"] + ["struct %s;" % ident(n) for n in structs]
    done = set()

    def add(name):
        if name in done:
            return
        done.add(name)
        size, fields = structs[name]
        for f in fields:
            if f["kind"] == "struct":
                add(f["about"])
        lines, at = [], 0
        for f in fields:
            if f["at"] > at:
                lines.append("  unsigned char gap_%x[%d];" % (at, f["at"] - at))
            kind, each, count = f["kind"], f["each"], f["count"]
            if kind == "ptr":
                ty = ("struct %s *" % ident(f["about"])) if f["about"] else "void *"
            elif kind == "struct":
                ty = "struct " + ident(f["about"])
            elif kind == "float" and each in (4, 8):
                ty = "float" if each == 4 else "double"
            elif kind in ("int", "uint") and each in ints:
                ty = ("unsigned " if kind == "uint" else "") + ints[each]
            else:
                ty, count = "unsigned char", each * count
            dims = "[%d]" % count if count > 1 else ""
            lines.append("  %s %s%s;" % (ty, ident(f["name"]), dims))
            at = f["at"] + each * f["count"]
        if size > at:
            lines.append("  unsigned char gap_%x[%d];" % (at, size - at))
        if lines:
            out.append("struct %s {\n%s\n};" % (ident(name), "\n".join(lines)))

    for n in structs:
        add(n)
    return "\n".join(out + ["#pragma pack(pop)"])


def main():
    have = ida_nalt.retrieve_input_file_sha256()
    have = have.hex() if isinstance(have, bytes) else (have or "")
    if have and have.lower() != HASH:
        if ida_kernwin.ask_yn(0, "This is not the file Riven analysed. Apply the notes anyway?") != 1:
            return
    delta = ida_nalt.get_imagebase() - BASE
    structs, last, done, failed = {}, None, 0, 0
    for line in DATA:
        p = line.split("\t")
        if p[0] in "FNCB":
            at = int(p[1], 16) + delta
        if p[0] in "FN":
            flags = ida_name.SN_NOCHECK | ida_name.SN_NOWARN | ida_name.SN_FORCE
            if p[0] == "F" and not ida_bytes.is_code(ida_bytes.get_flags(at)):
                idc.add_func(at)
            ok = ida_name.set_name(at, p[2], flags)
        elif p[0] == "C":
            old = idc.get_cmt(at, 0)
            ok = True if old and p[2] in old else idc.set_cmt(at, old + " | " + p[2] if old else p[2], 0)
        elif p[0] == "B":
            old = idc.get_cmt(at, 1) or ""
            ok = True if p[2] in old else idc.set_cmt(at, (old + "\n" if old else "") + p[2], 1)
        elif p[0] == "S":
            last = structs.setdefault(p[1], (int(p[2]), []))[1]
            continue
        elif p[0] == "M":
            keys = ("kind", "count", "each", "about", "name")
            f = dict(zip(keys, p[2:7]), at=int(p[1]))
            f["count"], f["each"] = int(f["count"]), int(f["each"])
            last.append(f)
            continue
        else:
            continue
        done, failed = done + bool(ok), failed + (not ok)
    errors = idc.parse_decls(declarations(structs), 0) if structs else 0
    print("Riven: %d notes applied, %d failed, %d structs, %d errors in them" % (done, failed, len(structs), errors))


main()

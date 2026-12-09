"""Sextant's command line (headless use, scripts).

    python -m sextant info      <file>
    python -m sextant functions <file>
    python -m sextant disasm    <file> [where]            the listing of a function (or of the whole image)
    python -m sextant decompile <file> <where> [--raw]    the function's C (or Ghidra's p-code)
    python -m sextant refine    <file> <where>... | --all  structures and arrays from pointer parameters
    python -m sextant strings | imports | exports | segments <file>
    python -m sextant xrefs     <file> <where>
    python -m sextant rename    <file> <where> <name>
    python -m sextant comment   <file> <where> <text>
    python -m sextant script    <file> <script.py> [args...]   runs a script with `program` (and `sextant`) defined
    python -m sextant gui       [file]

<where> is an address (hex, 0x optional) or a name. Options for every command: --db <project.sxdb>,
--language <Ghidra language id> and --base <hex> for a raw image, --languages to list the processors.
"""
from __future__ import annotations

import argparse
import os
import re
import runpy
import sys

from . import loader, typesys
from .program import Program


def parse_where(program: Program, where: str) -> int:
    a = program.address_of(where)
    if a is not None:
        return a
    try:
        return int(where, 16)
    except ValueError:
        raise SystemExit(f"unknown address or name: {where}")


def _open(args) -> Program:
    base = int(args.base, 16) if args.base else None
    return Program.open(args.file, database=args.db, language=args.language, base=base)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sextant", description="Sextant: disassembler and decompiler")
    ap.add_argument("--languages", action="store_true", help="list the processors (Ghidra language ids)")
    sub = ap.add_subparsers(dest="command")

    def command(name, *extra, help=""):
        p = sub.add_parser(name, help=help)
        if name != "gui":
            p.add_argument("file")
        else:
            p.add_argument("file", nargs="?")
        for e in extra:
            p.add_argument(*e[0], **e[1])
        p.add_argument("--db", help="the project file (default: <file>.sxdb)")
        p.add_argument("--language", help="load a raw image of this processor (see --languages)")
        p.add_argument("--base", help="the raw image's address (hex)")
        return p

    command("info", help="format, processor, segments, counts")
    command("functions", (["--json"], {"action": "store_true",
                                       "help": "as JSON: address, size, name, named (not sub_...), prototype, "
                                               "comment, and the image base"}),
            help="the functions: address, size, name")
    command("segments", help="the segments and their rights")
    command("strings", help="the strings found")
    command("imports", help="the imported functions and their slots")
    command("exports", help="the exported names")
    command("disasm", (["where"], {"nargs": "?"}), help="the listing of a function or address (all without one)")
    command("decompile", (["where"], {}), (["--raw"], {"action": "store_true"}),
            (["--no-inline"], {"action": "store_true",
                               "help": "a variable for every call's result (as Ghidra prints them)"}),
            help="the C of a function (--raw: the p-code)")
    command("refine", (["where"], {"nargs": "*", "help": "the functions (all of them with --all)"}),
            (["--all"], {"action": "store_true", "help": "every function of the program"}),
            (["--param"], {"type": int, "metavar": "N", "help": "only this parameter (1 = the first)"}),
            (["--no-propagate"], {"action": "store_true",
                                  "help": "only these functions, not those the pointers go through"}),
            (["--dry-run"], {"action": "store_true", "help": "show the types and prototypes, change nothing"}),
            (["--show"], {"action": "store_true", "help": "print the functions' C afterwards"}),
            help="recover structures and arrays from how pointer parameters are used, give them to every "
                 "function the pointers go through (saved in the project)")
    command("xrefs", (["where"], {}), help="the references to an address")
    command("rename", (["where"], {}), (["name"], {}), help="name an address (saved in the project)")
    command("comment", (["where"], {}), (["text"], {}), help="comment an address (saved in the project)")
    command("types", (["--set"], {"metavar": "HEADER", "help": "replace the project's types with this C file"}),
            (["--add"], {"metavar": "HEADER", "help": "add the declarations of this C file"}),
            help="the project's C types (struct, union, enum, typedef)")
    command("settype", (["where"], {}), (["type"], {}), help="the type of the data at an address (\"\" removes it)")
    command("field", (["struct"], {}), (["old"], {}), (["new"], {}),
            help="rename a field of one of the project's structures (\"struct x\" or x)")
    command("prototype", (["where"], {}), (["decl"], {}), help="a function's C prototype (\"\" removes it)")
    command("sigapply", (["sigs"], {"nargs": "*", "metavar": "SIGFILE"}),
            (["--bundled"], {"action": "store_true", "help": "the signatures shipped with Sextant for this binary, "
                                                             "and those of the Visual C++ installed here"}),
            (["--all-toolchains"], {"action": "store_true", "help": "with --bundled: every toolchain's signatures, "
                                                                    "not only those the file points to"}),
            (["--dry-run"], {"action": "store_true", "help": "show the matches without renaming"}),
            help="name the functions that signature files (.sxsig) recognize")
    df = sub.add_parser("diff", help="compare two versions of a program (patch diffing): the functions "
                                      "matched, changed, added, removed")
    df.add_argument("old")
    df.add_argument("new")
    df.add_argument("--function", "-f", metavar="WHERE", help="a function of the old version: its instructions "
                                                                "side by side and its decompiled C diff")
    df.add_argument("--html", metavar="FILE", help="write a report (an HTML page)")
    df.add_argument("--json", metavar="FILE", help="write the matches as JSON")
    df.add_argument("--no-c", action="store_true", help="the report without decompiled C (faster)")
    df.add_argument("--port", action="store_true",
                    help="give the new version (its project) the old one's names, comments and prototypes")
    df.add_argument("--all", action="store_true", help="list the identical functions too")
    df.add_argument("--db-old", help="the old version's project file")
    df.add_argument("--db-new", help="the new version's project file")
    sub.add_parser("sigupdate", help="download the latest pack of library signatures (the installer has it)")
    ms = sub.add_parser("sigmsvc", help="make the signatures of the Visual C++ runtime installed here "
                                        "(also done when a Visual C++ program first needs them)")
    ms.add_argument("--force", action="store_true", help="make them again")
    ms.add_argument("--list", action="store_true", help="only list the toolsets found")
    mk = sub.add_parser("sigmake", help="make a signature file from binaries that have names")
    mk.add_argument("output", help="the .sxsig file to write")
    mk.add_argument("files", nargs="+", help="binaries with symbols (their .sxdb names count too)")
    mk.add_argument("--name", default="", help="the library's name (shown on the functions found)")
    mk.add_argument("--prefix", action="append", help="only the functions whose names start with this")
    mk.add_argument("--add", action="store_true", help="add to the signatures already in the output file")
    command("debug", (["--break", "-b"], {"action": "append", "default": [], "metavar": "WHERE",
                                           "help": "a breakpoint (name or address in the file); repeatable"}),
            (["--hw"], {"action": "append", "default": [], "metavar": "KIND:WHERE[:SIZE]",
                        "help": "a hardware breakpoint: x, w or rw (x:main, w:counter:4)"}),
            (["--regs"], {"action": "store_true", "help": "print the registers at each stop"}),
            (["--max"], {"type": int, "default": 100, "help": "stop after this many breakpoint hits"}),
            (["--remote"], {"metavar": "HOST:PORT", "help": "debug through a GDB server already listening"}),
            (["--qemu"], {"metavar": "PATH", "help": "run the program under this QEMU user-mode emulator"}),
            (["--wsl"], {"action": "store_true", "help": "run a Linux program under gdbserver in WSL"}),
            (["--args"], {"nargs": argparse.REMAINDER, "default": [], "help": "the program's arguments"}),
            help="run a program under the debugger (Windows; Linux through WSL, QEMU or a GDB server), "
                 "printing each stop")
    command("script", (["script"], {}), (["args"], {"nargs": argparse.REMAINDER}),
            help="run a Python script with `program` (the opened binary)")
    command("gui", (["--goto"], {"metavar": "WHERE", "help": "an address or a name to show (its C too)"}),
            help="open the window")
    args = ap.parse_args(argv)

    if args.languages:
        for lang in loader.languages():
            print(lang)
        return 0
    if args.command is None:
        ap.print_help()
        return 1
    if args.command == "diff":
        return _diff(args)
    if args.command == "sigupdate":
        from . import signatures
        signatures.download_pack(print)
        return 0
    if args.command == "sigmsvc":
        from . import msvc
        found = msvc.toolsets()
        if not found:
            print("no Visual Studio or Build Tools with the C++ libraries found")
            return 1
        for t in found:
            state = "made" if msvc.made(t) else "not made"
            print(f"Visual C++ {t.version} {t.arch} ({state}): {t.folder}" + (f", UCRT {t.sdk}" if t.sdk else ""))
        if not args.list:
            msvc.make_all(progress=print, force=args.force)
        print(f"signatures in {msvc.cache_dir()}")
        return 0
    if args.command == "sigmake":
        from . import signatures
        programs = [Program.open(f) for f in args.files]
        try:
            include = (lambda n: any(n.startswith(x) for x in args.prefix)) if args.prefix else None
            sigs = signatures.make(programs, name=args.name or os.path.splitext(os.path.basename(args.output))[0],
                                   include=include)
        finally:
            for prog in programs:
                prog.close()
        if args.add and os.path.exists(args.output):
            old = signatures.SignatureSet.load(args.output)
            old.merge(sigs)
            sigs = old
        sigs.save(args.output)
        print(f"{args.output}: {len(sigs)} signatures ({sigs.processor})")
        return 0
    if args.command == "gui":
        from .gui.app import run
        return run(args.file, db=args.db, language=args.language, base=int(args.base, 16) if args.base else None,
                   goto=args.goto)

    p = _open(args)
    try:
        c = args.command
        b = p.binary
        if c == "info":
            print(f"file      {b.path}\nformat    {b.format}\nprocessor {b.language} ({b.compiler})\nbase      {b.base:#x}")
            print(f"entries   {', '.join(f'{n} {a:#x}' for a, n in b.entries)}")
            print(f"segments  {len(b.segments)}   functions {len(p.analysis.functions)}   instructions {len(p.analysis.insns)}"
                  f"   strings {len(p.analysis.strings)}   imports {len(b.imports)}   exports {len(b.exports)}")
        elif c == "functions":
            if args.json:
                import json
                rows = []
                for f in p.functions():
                    name = p.name_of(f.start) or f.name
                    proto = p.prototype(f.start)
                    rows.append({"address": f.start, "size": f.end - f.start, "name": name,
                                 "named": not re.match(r"(sub|FUN|thunk)_[0-9a-fA-F]+$", name),
                                 "prototype": proto.c(name) if proto is not None else None,
                                 "comment": p.comment(f.start, "func")})
                print(json.dumps({"base": b.base, "functions": rows}, indent=1))
            else:
                for f in p.functions():
                    print(f"{f.start:#x}  {f.end - f.start:6x}  {p.name_of(f.start)}" + (f"  -> {f.thunk_of}" if f.thunk_of else ""))
        elif c == "segments":
            for s in b.segments:
                r = ("R" if s.read else "-") + ("W" if s.write else "-") + ("X" if s.execute else "-")
                print(f"{s.start:#x}-{s.end:#x}  {r}  {s.name}")
        elif c == "strings":
            for s in p.strings():
                print(f"{s.address:#x}  {'W' if s.wide else 'A'}  {s.text!r}")
        elif c == "imports":
            for imp in b.imports:
                print(f"{imp.slot:#x}  {imp.library}!{imp.name}" if imp.library else f"{imp.slot:#x}  {imp.name}")
        elif c == "exports":
            for a, n in sorted(b.exports.items()):
                print(f"{a:#x}  {n}")
        elif c == "disasm":
            L = p.listing()
            if args.where:
                a = parse_where(p, args.where)
                f = p.function_at(a)
                lo, hi = (f.start, f.end) if f else (a, a + 0x40)
                rows = [r for r in L.rows if lo <= r.address < hi]
            else:
                rows = L.rows
            for r in rows:
                print(L.text(r))
        elif c == "decompile":
            if args.no_inline:
                p.decompiler.inline_calls = False
            print(p.decompile(parse_where(p, args.where), "raw" if args.raw else ""))
        elif c == "refine":
            from . import refine
            if args.all:
                where = sorted(p.analysis.functions)
            elif args.where:
                where = []
                for w in args.where:
                    f = p.function_at(parse_where(p, w))
                    if f is None:
                        raise SystemExit(f"{w}: not in a function")
                    where.append(f.start)
            else:
                raise SystemExit("refine: name functions, or --all")
            rec = refine.recover(p, where, param=args.param - 1 if args.param else None,
                                 propagate=not args.no_propagate, apply=not args.dry_run)
            if rec.types:
                print(rec.types)
                print()
            for a, decl in sorted(rec.prototypes.items()):
                print(f"{a:#x}  {decl}")
            for a, decl in sorted(rec.call_types.items()):
                print(f"{a:#x}  call: {decl}")
            print(f"{len(rec.structures)} structure(s), {len(rec.prototypes)} prototype(s), "
                  f"{len(rec.call_types)} call type(s)"
                  + (" (dry run: nothing changed)" if args.dry_run else ""))
            if args.show and not args.dry_run:
                for a in where:
                    print(p.decompile(a))
        elif c == "xrefs":
            a = parse_where(p, args.where)
            for frm, kind in p.xrefs_to(a):
                print(f"{frm:#x}  {kind:5}  {p.describe(frm)}")
        elif c == "rename":
            p.set_name(parse_where(p, args.where), args.name)
        elif c == "comment":
            p.set_comment(parse_where(p, args.where), args.text)
        elif c == "types":
            if args.set or args.add:
                with open(args.set or args.add, encoding="utf-8", errors="replace") as f:
                    source = f.read()
                (p.set_local_types if args.set else p.add_local_types)(source)
            for t in p.types.user_types():
                if isinstance(t, typesys.Struct) and t.complete and not t.anonymous:
                    print(t.definition())
                elif isinstance(t, typesys.Enum) and not t.anonymous:
                    print(f"enum {t.tag} {{ " + ", ".join(f"{k} = {v}" for k, v in t.values.items()) + " };")
                elif isinstance(t, typesys.Typedef):
                    print(f"typedef {t.target.c(t.name)};")
        elif c == "field":
            from . import refine
            try:
                refine.rename_field(p, args.struct, args.old, args.new)
            except (ValueError, typesys.CParseError) as e:
                raise SystemExit(str(e))
        elif c == "settype":
            p.set_data_type(parse_where(p, args.where), args.type or None)
        elif c == "prototype":
            f = p.function_at(parse_where(p, args.where))
            if f is None:
                raise SystemExit(f"{args.where}: not in a function")
            p.set_prototype(f.start, args.decl or None)
        elif c == "sigapply":
            if args.bundled:
                from . import signatures
                found = p.apply_bundled_signatures(rename=not args.dry_run, progress=print,
                                                   all_toolchains=args.all_toolchains)
                for a, name in sorted(found.items()):
                    print(f"{a:#x}  {name}")
                names = ", ".join(f["name"] for f in signatures.bundled(b, args.all_toolchains)) or                     "none for this binary" + ("" if signatures.bundled() else ": no signature pack, see sigupdate")
                similar = sum(1 for a in found if "similar code" in (p.comment(a, "func") or ""))
                print(f"Sextant's signatures ({names}): {len(found)} function(s) recognized"
                      + (f", {similar} of them by similar code" if similar else ""))
            for path in args.sigs:
                found = p.apply_signatures(path, rename=not args.dry_run)
                for a, name in sorted(found.items()):
                    print(f"{a:#x}  {name}")
                print(f"{path}: {len(found)} function(s) recognized")
        elif c == "debug":
            entry = b.entries[0][0] if b.entries else None
            if args.remote or args.qemu or args.wsl or b.format != "PE":
                from . import remote
                if args.remote:
                    host, port = args.remote.rsplit(":", 1)
                    d = remote.RemoteDebugger.connect(host or "localhost", int(port), b.language, path=b.path,
                                                      entry=entry)
                elif args.qemu or (not args.wsl and not b.language.startswith("x86")):
                    qemu = args.qemu or remote.find_qemu(b.language)
                    if not qemu:
                        raise SystemExit(f"no QEMU emulator for {b.language} (--qemu, or SEXTANT_QEMU)")
                    d = remote.RemoteDebugger.launch_qemu(qemu, b.path, args.args, language=b.language, entry=entry)
                else:
                    d = remote.RemoteDebugger.launch_wsl(b.path, args.args, language=b.language, entry=entry)
                delta = d.base
            else:
                from .debugger import Debugger
                d = Debugger.launch(b.path, args.args, new_console=False)
                delta = d.base - b.base
            for w in args.__dict__["break"] + [x for x, _ in p.breakpoints().items()]:
                a = parse_where(p, w) if isinstance(w, str) else w
                d.add_breakpoint(a + delta)
            for spec in args.hw:
                kind, where, *size = spec.split(":")
                d.add_breakpoint(parse_where(p, where) + delta, hardware=kind, size=int(size[0]) if size else 1)

            def show(ev):
                ip = d.ip() if not d.exited else 0
                where = p.describe(ip - delta) if ip and b.is_mapped(ip - delta) else d.describe(ip)
                print(f"{ev}  {where}" if not d.exited else str(ev))
                if args.regs and not d.exited:
                    regs = d.registers()
                    print("  " + "  ".join(f"{k}={v:x}" for k, v in regs.items()))
            show(d.last)
            hits = 0
            while not d.exited and hits < args.max:
                ev = d.cont()
                show(ev)
                hits += 1
            if not d.exited:
                d.kill()
        elif c == "script":
            sys.argv = [args.script] + list(args.args or [])
            import sextant
            runpy.run_path(args.script, init_globals={"program": p, "sextant": sextant}, run_name="__main__")
    finally:
        p.close()
    return 0


def _diff(args) -> int:
    import json
    from . import diff
    old = Program.open(args.old, database=args.db_old)
    new = Program.open(args.new, database=args.db_new)
    try:
        d = diff.compare(old, new, lambda t: print(t, file=sys.stderr))
        if args.function:
            a = parse_where(old, args.function)
            f = old.function_at(a)
            m = d.by_old(f.start if f else a)
            if m is None:
                print(f"{args.function}: no match in the new version (removed)")
                return 1
            print(f"{m.old_name} {m.old:#x} -> {m.new_name} {m.new:#x}   {m.similarity:.0%} ({m.stage})")
            marks = {"same": " ", "changed": "~", "removed": "-", "added": "+"}
            for kind, o, n, oa, na in d.instruction_diff(m):
                left = f"{oa:x}  {o}" if o is not None else ""
                right = f"{na:x}  {n}" if n is not None else ""
                print(f"{marks[kind]} {left:<56} {right}")
            try:
                lines = d.c_diff(m)
                print()
                print("\n".join(lines) if lines else "(the decompiled C is the same)")
            except Exception as e:
                print(f"(no decompiled C: {e})")
            return 0
        s = d.summary()
        print(f"similarity {s['similarity']:.1%}: {s['identical']} identical, {s['changed']} changed, "
              f"{s['removed']} removed, {s['added']} added ({s['old functions']} / {s['new functions']} functions)")
        print("\nchanged (least alike first):")
        for m in d.changed():
            print(f"  {m.similarity:5.0%}  {m.old:#x} {m.old_name:<32} -> {m.new:#x} {m.new_name:<32} {m.stage}")
        if d.removed:
            print("\nremoved:")
            for a in d.removed:
                print(f"  {a:#x} {d.old_info[a].name}")
        if d.added:
            print("\nadded:")
            for a in d.added:
                print(f"  {a:#x} {d.new_info[a].name}")
        if args.all:
            print("\nidentical:")
            for m in d.identical():
                print(f"  {m.old:#x} {m.old_name:<32} -> {m.new:#x} {m.new_name:<32} {m.stage}")
        if args.json:
            with open(args.json, "w", encoding="utf-8") as fh:
                json.dump(d.to_json(), fh, indent=1)
        if args.html:
            with open(args.html, "w", encoding="utf-8") as fh:
                fh.write(diff.html_report(d, decompile=not args.no_c))
            print(f"\nreport: {args.html}")
        if args.port:
            n = d.port_names()
            print(f"\n{n} function(s) of the new version got names, comments or prototypes from the old one")
    finally:
        old.close()
        new.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

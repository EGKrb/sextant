"""Builds a system type library (.sxtl): the prototypes of a platform's functions and the types they use, taken
from C headers by clang (libclang) and written as declarations Sextant's C parser reads. Every structure is
checked: Sextant's layout must give clang's size and offsets, or the structure is kept as opaque bytes.

    python tools/make_typelib.py windows-x64 out.sxtl --include <mingw-w64 include> --resource <clang include>
    python tools/make_typelib.py libc-x86_64 out.sxtl --include <glibc /usr/include> --resource <clang include>
"""
from __future__ import annotations

import argparse
import ctypes
import gzip
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import clang.cindex as ci  # noqa: E402

from sextant import typesys  # noqa: E402

# kinds a newer libclang reports that these bindings do not name
for _i in range(0, 400):
    for _cls in (ci.TypeKind, ci.CursorKind):
        try:
            _cls.from_id(_i)
        except ValueError:
            try:
                _cls(_i)
            except Exception:
                pass

WINDOWS_HEADERS = """
#define WIN32_WINNT 0x0A00
#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A000000
#define WINVER 0x0A00
#define UNICODE_STRING_DEFINED
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <ntstatus.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <dbghelp.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <commctrl.h>
#include <commdlg.h>
#include <wininet.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <iphlpapi.h>
#include <userenv.h>
#include <wtsapi32.h>
#include <setupapi.h>
#include <winsvc.h>
#include <lm.h>
#include <objbase.h>
#include <oleauto.h>
#include <mmsystem.h>
#include <winver.h>
#include <sddl.h>
#include <aclapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <math.h>
#include <time.h>
#include <ctype.h>
#include <locale.h>
#include <signal.h>
#include <setjmp.h>
#include <errno.h>
#include <fcntl.h>
#include <io.h>
#include <process.h>
#include <direct.h>
#include <malloc.h>
#include <conio.h>
#include <sys/stat.h>
#include <sys/types.h>
"""

LIBC_HEADERS = """
#define _GNU_SOURCE 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>
#include <math.h>
#include <time.h>
#include <locale.h>
#include <signal.h>
#include <setjmp.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <dlfcn.h>
#include <pthread.h>
#include <semaphore.h>
#include <sched.h>
#include <poll.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <termios.h>
#include <pwd.h>
#include <grp.h>
#include <glob.h>
#include <fnmatch.h>
#include <getopt.h>
#include <syslog.h>
#include <iconv.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/resource.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ptrace.h>
#include <sys/prctl.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/sysinfo.h>
#include <sys/statvfs.h>
#include <sys/random.h>
"""

TARGETS = {
    "windows-x64": ("x86_64-w64-windows-gnu", WINDOWS_HEADERS,
                    typesys.DataModel(pointer=8, long=4, wchar=2, long_double=8, windows=True)),
    "windows-x86": ("i686-w64-windows-gnu", WINDOWS_HEADERS,
                    typesys.DataModel(pointer=4, long=4, wchar=2, long_double=8, windows=True)),
    "libc-x86_64": ("x86_64-linux-gnu", LIBC_HEADERS, typesys.DataModel(pointer=8, long=8, wchar=4)),
}

BUILTIN = {
    ci.TypeKind.VOID: "void", ci.TypeKind.BOOL: "_Bool", ci.TypeKind.CHAR_S: "char", ci.TypeKind.CHAR_U: "char",
    ci.TypeKind.SCHAR: "signed char", ci.TypeKind.UCHAR: "unsigned char", ci.TypeKind.SHORT: "short",
    ci.TypeKind.USHORT: "unsigned short", ci.TypeKind.INT: "int", ci.TypeKind.UINT: "unsigned int",
    ci.TypeKind.LONG: "long", ci.TypeKind.ULONG: "unsigned long", ci.TypeKind.LONGLONG: "long long",
    ci.TypeKind.ULONGLONG: "unsigned long long", ci.TypeKind.FLOAT: "float", ci.TypeKind.DOUBLE: "double",
    ci.TypeKind.LONGDOUBLE: "long double", ci.TypeKind.WCHAR: "wchar_t", ci.TypeKind.CHAR16: "char16_t",
    ci.TypeKind.CHAR32: "char32_t", ci.TypeKind.INT128: "__int128", ci.TypeKind.UINT128: "unsigned __int128",
}
VA_LIST = {"va_list", "__builtin_va_list", "__gnuc_va_list", "__va_list_tag", "__isoc_va_list"}
STANDARD_NAMES = {"size_t", "ssize_t", "ptrdiff_t", "intptr_t", "uintptr_t"}
CONV = {2: "__stdcall", 3: "__fastcall", 4: "__thiscall", 12: "__vectorcall"}


def _calling_conv(t) -> int:
    f = ci.conf.lib.clang_getFunctionTypeCallingConv
    f.restype = ctypes.c_int
    return f(t)


def _modified(t):
    f = ci.conf.lib.clang_Type_getModifiedType
    f.restype = ci.Type
    f.errcheck = ci.Type.from_result
    return f(t)


def _anonymous(decl) -> bool:
    try:
        if decl.is_anonymous():
            return True
    except Exception:
        pass
    return not decl.spelling or "(unnamed" in decl.spelling or "(anonymous" in decl.spelling


class Deps(dict):
    """name -> level: 0 to load as well (a structure behind a pointer), 1 to declare before (a typedef name
    behind a pointer), 2 complete before (used by value)"""

    def need(self, name, level=2):
        self[name] = max(self.get(name, 0), level)


class Renderer:
    def __init__(self, x86: bool):
        self.x86 = x86
        self.types: dict[str, dict] = {}         # name -> {"decl", "deps", "kind", "check"}
        self.functions: dict[str, dict] = {}
        self.pending: list = []                  # declarations to render (cursors)
        self.seen: set = set()

    # ------------------------------------------------------------------------------- declarators ---
    def render(self, t, name: str, deps, weak: bool = False) -> str:
        k = t.kind
        if k == ci.TypeKind.ELABORATED:
            return self.render(t.get_named_type(), name, deps, weak)
        if k == ci.TypeKind.TYPEDEF:
            tn = t.get_typedef_name() or t.spelling
            tn = tn.replace("const ", "").replace("volatile ", "").strip()
            if tn in VA_LIST:
                return f"char *{name}".rstrip()
            decl = t.get_declaration()
            self.want(decl)
            deps.need(tn, 1 if weak else 2)
            return f"{tn} {name}".rstrip()
        if k in BUILTIN:
            return f"{BUILTIN[k]} {name}".rstrip()
        if k == ci.TypeKind.POINTER:
            p = t.get_pointee()
            pc = p.get_canonical()
            if pc.kind in (ci.TypeKind.FUNCTIONPROTO, ci.TypeKind.FUNCTIONNOPROTO):
                return self.render_function(self._function_type(p), f"(*{name})", deps)
            inner = f"*{name}"
            if p.kind in (ci.TypeKind.CONSTANTARRAY, ci.TypeKind.INCOMPLETEARRAY):
                inner = f"(*{name})"
            return self.render(p, inner, deps, True)
        if k == ci.TypeKind.CONSTANTARRAY:
            return self.render(t.element_type, f"{name}[{t.element_count}]", deps, weak)
        if k in (ci.TypeKind.INCOMPLETEARRAY, ci.TypeKind.VARIABLEARRAY):
            return self.render(t.element_type, f"{name}[]", deps, weak)
        if k in (ci.TypeKind.FUNCTIONPROTO, ci.TypeKind.FUNCTIONNOPROTO):
            return self.render_function(t, name, deps)
        if k == ci.TypeKind.RECORD:
            decl = t.get_declaration()
            kw = "union" if decl.kind == ci.CursorKind.UNION_DECL else "struct"
            if _anonymous(decl):
                return f"{self.record_body(decl, kw, deps)} {name}".rstrip()
            self.want(decl)
            deps.need(f"{kw} {decl.spelling}", 0 if weak else 2)
            return f"{kw} {decl.spelling} {name}".rstrip()
        if k == ci.TypeKind.ENUM:
            decl = t.get_declaration()
            if _anonymous(decl):
                return self.render(decl.enum_type, name, deps)
            self.want(decl)
            deps.need(f"enum {decl.spelling}", 1 if weak else 2)
            return f"enum {decl.spelling} {name}".rstrip()
        # other sugar (attributed types, size_t as clang 21+ predefines it...)
        sp = t.spelling.replace("const ", "").replace("volatile ", "").strip()
        if sp in STANDARD_NAMES:
            return f"{sp} {name}".rstrip()
        m = _modified(t)
        if m.kind != ci.TypeKind.INVALID and m.spelling != t.spelling:
            return self.render(m, name, deps)
        c = t.get_canonical()
        if c.spelling != t.spelling or c.kind != k:
            return self.render(c, name, deps)
        size = t.get_size()
        if size > 0:
            return f"unsigned char {name}[{size}]"
        return f"void {name}".rstrip()

    def _function_type(self, t):
        if t.kind in (ci.TypeKind.FUNCTIONPROTO, ci.TypeKind.FUNCTIONNOPROTO):
            return t
        if t.kind == ci.TypeKind.ELABORATED:
            return self._function_type(t.get_named_type())
        if t.kind == ci.TypeKind.TYPEDEF:
            return self._function_type(t.get_declaration().underlying_typedef_type)
        m = _modified(t)
        if m.kind != ci.TypeKind.INVALID and m.spelling != t.spelling:
            return self._function_type(m)
        return t.get_canonical()

    def render_function(self, t, name: str, deps: set, params=None) -> str:
        cc = _calling_conv(t) if self.x86 else 0
        conv = CONV.get(cc, "")
        args = []
        if t.kind == ci.TypeKind.FUNCTIONPROTO:
            for i, a in enumerate(t.argument_types()):
                pname = params[i] if params and i < len(params) and params[i] else f"p{i + 1}"
                args.append(self.render(a, pname, deps, True))
            if t.is_function_variadic():
                args.append("...")
        text = ", ".join(args) if args else "void"
        inner = f"{conv} {name}({text})" if conv else f"{name}({text})"
        return self.render(t.get_result(), inner, deps, True)

    def record_body(self, decl, kw: str, deps: set) -> str:
        fields = []
        for c in decl.get_children():
            if c.kind == ci.CursorKind.FIELD_DECL:
                text = self.render(c.type, c.spelling or "", deps)
                if c.is_bitfield():
                    text += f" : {c.get_bitfield_width()}"
                fields.append(text + ";")
            elif c.kind in (ci.CursorKind.STRUCT_DECL, ci.CursorKind.UNION_DECL) and _anonymous(c) and \
                    not any(f.kind == ci.CursorKind.FIELD_DECL and f.type.get_declaration() == c
                            for f in decl.get_children()):
                sub = "union" if c.kind == ci.CursorKind.UNION_DECL else "struct"
                fields.append(self.record_body(c, sub, deps) + ";")
        return f"{kw} {{ {' '.join(fields)} }}"

    # ------------------------------------------------------------------------------ declarations ---
    def want(self, decl):
        if decl is None or decl.kind == ci.CursorKind.NO_DECL_FOUND:
            return
        key = (decl.kind, decl.spelling)
        if key in self.seen:
            return
        self.seen.add(key)
        self.pending.append(decl)

    def define(self, decl):
        deps = Deps()
        k = decl.kind
        if k == ci.CursorKind.TYPEDEF_DECL:
            name = decl.spelling
            if name in VA_LIST:
                return
            under = decl.underlying_typedef_type
            text = "typedef " + self.render(under, name, deps, True) + ";"
            deps.pop(name, None)
            entry = {"decl": text, "deps": deps, "kind": "typedef"}
            c = under.get_canonical()
            if c.kind in (ci.TypeKind.RECORD, ci.TypeKind.ENUM, ci.TypeKind.CONSTANTARRAY) or                     c.kind in BUILTIN:
                # an alias of a structure (or of an array of them): what uses it by value needs it complete
                direct = [n for n in deps if n.startswith(("struct ", "union ", "enum "))]
                direct += [n for n, lvl in deps.items() if not n.startswith(("struct ", "union ", "enum "))]
                if direct:
                    entry["direct"] = direct
            self.types[name] = entry
        elif k in (ci.CursorKind.STRUCT_DECL, ci.CursorKind.UNION_DECL):
            kw = "union" if k == ci.CursorKind.UNION_DECL else "struct"
            key = f"{kw} {decl.spelling}"
            definition = decl.get_definition()
            if definition is None:
                self.types[key] = {"decl": f"{key};", "deps": Deps(), "kind": "opaque"}
                return
            body = self.record_body(definition, kw, deps)
            text = body.replace(f"{kw} {{", f"{kw} {decl.spelling} {{", 1) + ";"
            t = definition.type
            check = {"size": t.get_size(), "fields": {}}
            for c in definition.get_children():
                if c.kind == ci.CursorKind.FIELD_DECL and c.spelling and not c.is_bitfield():
                    off = t.get_offset(c.spelling)
                    if off >= 0:
                        check["fields"][c.spelling] = off // 8
            deps.pop(key, None)
            self.types[key] = {"decl": text, "deps": deps, "kind": kw, "check": check}
        elif k == ci.CursorKind.ENUM_DECL:
            key = f"enum {decl.spelling}"
            values = []
            for c in decl.get_children():
                if c.kind == ci.CursorKind.ENUM_CONSTANT_DECL:
                    values.append(f"{c.spelling} = {c.enum_value}")
            size = decl.type.get_size()
            under = "" if size == 4 else f" : {'long long' if size == 8 else 'short' if size == 2 else 'char'}"
            self.types[key] = {"decl": f"enum {decl.spelling}{under} {{ {', '.join(values)} }};", "deps": Deps(),
                               "kind": "enum"}

    def function(self, cur):
        deps = Deps()
        params = [c.spelling for c in cur.get_children() if c.kind == ci.CursorKind.PARM_DECL]
        t = self._function_type(cur.type)
        text = self.render_function(t, cur.spelling, deps, params) + ";"
        self.functions[cur.spelling] = {"decl": text, "deps": deps}

    def drain(self):
        while self.pending:
            self.define(self.pending.pop())


# ----------------------------------------------------------------------------------------- checking ---
def order(types: dict) -> list[str]:
    out, state = [], {}

    def visit(n):
        if state.get(n) or n not in types:
            return
        state[n] = 1
        for d, level in types[n]["deps"].items():
            if level >= 1 and state.get(d) != 1:
                visit(d)
            if level == 2 and d in types:
                for x in _direct(types, d):
                    if state.get(x) != 1:
                        visit(x)
        state[n] = 2
        out.append(n)
    for n in sorted(types):
        visit(n)
    return out


def _direct(types, name, seen=None):
    """what a typedef stands for, through other typedefs"""
    seen = seen if seen is not None else set()
    out = []
    for x in types.get(name, {}).get("direct", []):
        if x in seen:
            continue
        seen.add(x)
        out.append(x)
        out += _direct(types, x, seen)
    return out


def check(types: dict, model) -> tuple[int, int]:
    """parse everything in dependency order; structures whose layout differs from clang's are repacked or made
    opaque. Returns (kept, made opaque)."""
    opaque = 0
    for _ in range(3):
        lib = typesys.TypeLibrary(model)
        bad = []
        for name in order(types):
            entry = types[name]
            try:
                lib.parse(entry["decl"])
            except typesys.CParseError as e:
                bad.append((name, f"parse: {e}"))
                continue
            chk = entry.get("check")
            if chk:
                t = lib.lookup(name)
                if not _same(t, chk):
                    bad.append((name, "layout"))
        if not bad:
            break
        for name, why in bad:
            entry = types[name]
            if why == "layout" and "pack" not in entry:
                # try the packings headers use
                for pack in (1, 2, 4, 8):
                    candidate = f"#pragma pack(push, {pack})\n{entry['decl']}\n#pragma pack(pop)"
                    trial = typesys.TypeLibrary(model)
                    try:
                        for dep in order({k: types[k] for k in _closure(types, name)}):
                            trial.parse(types[dep]["decl"] if dep != name else candidate)
                        if _same(trial.lookup(name), entry["check"]):
                            entry["decl"] = candidate
                            entry["pack"] = pack
                            break
                    except typesys.CParseError:
                        continue
                else:
                    entry["pack"] = 0
                if entry["pack"]:
                    continue
            # opaque, of clang's size
            size = (entry.get("check") or {}).get("size", 0)
            kw = entry["kind"] if entry["kind"] in ("struct", "union") else None
            if kw and size > 0:
                tag = name.split(" ", 1)[1]
                entry["decl"] = f"{kw} {tag} {{ unsigned char _data[{size}]; }};"
                entry["deps"] = Deps()
                entry.pop("check", None)
            elif entry["kind"] == "typedef":
                entry["decl"] = f"typedef unsigned char {name}[{max(size, 1)}];" if size else \
                    f"typedef void *{name};"
                entry["deps"] = Deps()
            else:
                entry["decl"] = f"{name};" if kw else entry["decl"]
            opaque += 1
    return len(types) - opaque, opaque


def _closure(types, name, seen=None):
    seen = seen if seen is not None else set()
    if name in seen or name not in types:
        return seen
    seen.add(name)
    for d in types[name]["deps"]:
        _closure(types, d, seen)
    return seen


def _same(t, chk) -> bool:
    r = t.resolved
    if not isinstance(r, typesys.Struct) or r.size != chk["size"]:
        return False
    offsets = {}

    def collect(s, base):
        for f in s.fields:
            if f.name:
                offsets.setdefault(f.name, base + f.offset)
            elif isinstance(f.type.resolved, typesys.Struct):
                collect(f.type.resolved, base + f.offset)
    collect(r, 0)
    return all(offsets.get(k) == v for k, v in chk["fields"].items())


# ------------------------------------------------------------------------------------------------ main ---
def _entry(v):
    """decl, deps (name -> level), direct (what a typedef stands for)"""
    out = {"decl": v["decl"]}
    if v["deps"]:
        out["deps"] = dict(sorted(v["deps"].items()))
    if v.get("direct"):
        out["direct"] = v["direct"]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", choices=sorted(TARGETS))
    ap.add_argument("output")
    ap.add_argument("--include", action="append", default=[])
    ap.add_argument("--resource", required=True, help="clang's own include folder (stddef.h...)")
    ap.add_argument("--libclang", help="libclang.dll to use")
    args = ap.parse_args()
    if args.libclang:
        ci.Config.set_library_file(args.libclang)
    triple, source, model = TARGETS[args.target]
    flags = [f"--target={triple}", "-x", "c", "-std=gnu11", "-nostdinc", "-isystem", args.resource,
             "-Wno-everything", "-fms-extensions"]
    for inc in args.include:
        flags += ["-isystem", inc]
    index = ci.Index.create()
    tu = index.parse("sextant_typelib.c", args=flags, unsaved_files=[("sextant_typelib.c", source)],
                     options=ci.TranslationUnit.PARSE_SKIP_FUNCTION_BODIES)
    errors = [d for d in tu.diagnostics if d.severity >= ci.Diagnostic.Error]
    for d in errors[:10]:
        print("clang:", d, file=sys.stderr)
    r = Renderer(x86=triple.startswith("i686"))
    for cur in tu.cursor.get_children():
        if cur.kind == ci.CursorKind.FUNCTION_DECL and not cur.spelling.startswith("__builtin"):
            if cur.spelling not in r.functions:
                r.function(cur)
        elif cur.kind == ci.CursorKind.TYPEDEF_DECL:
            r.want(cur)
    r.drain()
    kept, opaque = check(r.types, model)
    # functions whose declarations no longer read are left out
    lib = typesys.TypeLibrary(model)
    for name in order(r.types):
        try:
            lib.parse(r.types[name]["decl"])
        except typesys.CParseError:
            pass
    bad = []
    for name, f in list(r.functions.items()):
        try:
            lib.parse_prototype(f["decl"])
        except typesys.CParseError as e:
            bad.append((name, str(e)))
            del r.functions[name]
    for name in list(r.types):
        if name in ("struct _GUID",):
            continue
    data = {"format": "sextant-typelib", "version": 1, "name": args.target, "triple": triple,
            "model": {"pointer": model.pointer, "long": model.long, "wchar": model.wchar,
                      "long_double": model.long_double, "windows": model.windows},
            "types": {k: _entry(v) for k, v in r.types.items()},
            "functions": {k: _entry(v) for k, v in sorted(r.functions.items())}}
    with gzip.open(args.output, "wt", encoding="utf-8") as f:
        json.dump(data, f, separators=(",", ":"))
    print(f"{args.output}: {len(r.functions)} functions, {len(r.types)} types "
          f"({opaque} made opaque), {len(bad)} functions left out")
    for name, why in bad[:15]:
        print("  left out:", name, why)


if __name__ == "__main__":
    main()

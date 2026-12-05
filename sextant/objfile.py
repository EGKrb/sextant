"""Object files and static libraries, read to make signatures: COFF objects (.obj, including /bigobj), ELF
relocatable objects (.o), and the archives that hold them (.a, .lib). For each function: its bytes, the bytes
the relocations will change (masked), and the names of the functions it calls.

    for f in functions("libz.a"): print(f.name, len(f.data), f.calls)
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field


@dataclass
class ObjFunction:
    name: str
    data: bytes
    mask: bytearray                   # 1 where the byte is fixed
    calls: list[tuple[int, str]] = field(default_factory=list)   # (offset of the instruction, callee)
    language: str = ""                # Ghidra language id ("x86:LE:64:default")
    member: str = ""                  # the archive member it came from
    origin: tuple = ()                # (member, section, offset): names with the same origin are aliases
    refs: list[tuple[int, str]] = field(default_factory=list)    # (offset in the function, vtable named there)
    origin: tuple = ()                # (member, section, offset): names with the same origin are aliases
    refs: list[tuple[int, str]] = field(default_factory=list)    # (offset in the function, vtable named there)


# ------------------------------------------------------------------------------------------------ archives ---
def archive_members(data: bytes):
    """(name, bytes) of the members of an ar archive (GNU, BSD and Microsoft naming)"""
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    pos = 8
    longnames = b""
    while pos + 60 <= len(data):
        head = data[pos:pos + 60]
        name = head[:16].decode("latin-1").rstrip()
        size = int(head[48:58].decode("latin-1").strip() or 0)
        body = data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)
        if name in ("/", "/SYM64/", "__.SYMDEF", "__.SYMDEF SORTED") or name.startswith("__.SYMDEF"):
            continue
        if name == "//":
            longnames = body
            continue
        if name.startswith("#1/"):                         # BSD: the name precedes the data
            n = int(name[3:])
            name, body = body[:n].rstrip(b"\0").decode("latin-1"), body[n:]
        elif name.startswith("/") and name[1:].isdigit():   # GNU / Microsoft long name
            off = int(name[1:])
            end = longnames.find(b"\n", off)
            end2 = longnames.find(b"\0", off)
            end = min(x for x in (end, end2, len(longnames)) if x >= 0)
            name = longnames[off:end].decode("latin-1").rstrip("/")
        else:
            name = name.rstrip("/")
        yield name, body


# ---------------------------------------------------------------------------------------------------- COFF ---
VTABLE_PREFIXES = ("??_7", "_ZTV")       # virtual function tables (Microsoft, Itanium): they tell look-alikes apart
COFF_MACHINES = {0x8664: "x86:LE:64:default", 0x14C: "x86:LE:32:default", 0xAA64: "AARCH64:LE:64:v8A",
                 0x1C4: "ARM:LE:32:v8T"}
BIGOBJ_CLASS = bytes.fromhex("c7a1bad1eebaa94baf20faf66aa4dcb8")


def _coff_reloc_size(machine: int, rtype: int) -> tuple[int, int]:
    """(bytes before the offset, bytes from it) a relocation changes"""
    if machine == 0x8664:
        return 0, {1: 8, 0xA: 2, 0xC: 1}.get(rtype, 4)
    if machine == 0x14C:
        return 0, {0xA: 2, 0xD: 1}.get(rtype, 4)
    return 0, 4               # ARM, ARM64: the instruction


def coff_functions(data: bytes, member: str = "") -> list[ObjFunction]:
    if len(data) < 20:
        return []
    sig1, sig2 = struct.unpack_from("<HH", data, 0)
    if sig1 == 0 and sig2 == 0xFFFF:
        version = struct.unpack_from("<H", data, 4)[0]
        if version < 2 or data[12:28] != BIGOBJ_CLASS:
            return []                                     # import object or LTCG bitcode
        machine = struct.unpack_from("<H", data, 6)[0]
        nsec, symptr, nsym = struct.unpack_from("<III", data, 44)
        sechdr, symsize, secfmt = 56, 20, "<i"
    else:
        machine, nsec, _, symptr, nsym, opt, _ = struct.unpack_from("<HHIIIHH", data, 0)
        sechdr, symsize, secfmt = 20 + opt, 18, "<h"
    language = COFF_MACHINES.get(machine)
    if language is None or not symptr:
        return []
    strtab = symptr + nsym * symsize

    def sym_name(raw: bytes) -> str:
        if raw[:4] == b"\0\0\0\0":
            off = struct.unpack_from("<I", raw, 4)[0]
            end = data.find(b"\0", strtab + off)
            return data[strtab + off:end].decode("latin-1")
        return raw.rstrip(b"\0").decode("latin-1")

    sections = []
    for i in range(nsec):
        o = sechdr + i * 40
        name = data[o:o + 8].rstrip(b"\0").decode("latin-1")
        vsize, vaddr, rsize, rptr, relptr, _, nrel, _, chars = struct.unpack_from("<IIIIIIHHI", data, o + 8)
        if name.startswith("/") and name[1:].isdigit():
            end = data.find(b"\0", strtab + int(name[1:]))
            name = data[strtab + int(name[1:]):end].decode("latin-1")
        sections.append((name, rsize, rptr, relptr, nrel, chars))
    symbols = []
    i = 0
    while i < nsym:
        o = symptr + i * symsize
        raw = data[o:o + 8]
        value = struct.unpack_from("<I", data, o + 8)[0]
        secnum = struct.unpack_from(secfmt, data, o + 12)[0]
        p = o + 12 + (4 if symsize == 20 else 2)
        stype, sclass, naux = struct.unpack_from("<HBB", data, p)
        symbols.append((sym_name(raw), value, secnum, stype, sclass))
        for _ in range(naux):
            symbols.append(None)
        i += 1 + naux
    by_section: dict[int, list] = {}
    for s in symbols:
        if s is None:
            continue
        name, value, secnum, stype, sclass = s
        if secnum <= 0 or secnum > len(sections):
            continue
        sec = sections[secnum - 1]
        if not sec[5] & 0x20:                              # not code
            continue
        if sclass in (2, 3) and (stype & 0x30) == 0x20 or (sclass == 2 and name != sec[0]):
            by_section.setdefault(secnum, []).append((value, name))
    out = []
    for secnum, funcs in by_section.items():
        name, rsize, rptr, relptr, nrel, chars = sections[secnum - 1]
        body = data[rptr:rptr + rsize]
        mask = bytearray([1]) * len(body)
        callers = {}
        vtables = {}
        for k in range(nrel):
            ro = relptr + k * 10
            va, symidx, rtype = struct.unpack_from("<IIH", data, ro)
            before, size = _coff_reloc_size(machine, rtype)
            if machine in (0xAA64, 0x1C4):
                va &= ~3
            for j in range(max(va - before, 0), min(va + size, len(mask))):
                mask[j] = 0
            target = symbols[symidx] if symidx < len(symbols) else None
            if target is not None and target[0].startswith(VTABLE_PREFIXES):
                vtables[va] = target[0]
            if target is not None and machine in (0x8664, 0x14C):
                tname = target[0]
                if va >= 1 and body[va - 1] in (0xE8, 0xE9):
                    callers[va - 1] = _clean(tname, machine)
                elif va >= 2 and body[va - 2:va] in (b"\xff\x15", b"\xff\x25"):
                    callers[va - 2] = _clean(tname.removeprefix("__imp_"), machine)
        funcs = sorted(set(funcs))
        for idx, (value, fname) in enumerate(funcs):
            end = funcs[idx + 1][0] if idx + 1 < len(funcs) else len(body)
            if end <= value:
                continue
            calls = sorted((o - value, n) for o, n in callers.items() if value <= o < end)
            refs = sorted((o - value, n) for o, n in vtables.items() if value <= o < end)
            out.append(ObjFunction(_clean(fname, machine), body[value:end], mask[value:end], calls, language, member,
                                   (member, secnum, value), refs))
    return out


def _clean(name: str, machine: int) -> str:
    """the C name of a symbol: 32-bit Windows adds "_" to C names, "@n" to __stdcall ones and writes
    __fastcall ones "@name@n"; C++ names ("?...") stay as they are"""
    if machine == 0x14C:
        return undecorate_x86(name)
    return name


def undecorate_x86(name: str) -> str:
    if name.startswith("?"):
        return name
    if name.startswith("@") and "@" in name[1:]:
        base, n = name[1:].rsplit("@", 1)
        return base if n.isdigit() else name
    if name.startswith("_"):
        name = name[1:]
        if "@" in name and name.rsplit("@", 1)[1].isdigit():
            name = name.rsplit("@", 1)[0]
    return name


# ----------------------------------------------------------------------------------------------------- ELF ---
def _lief_takes_bytes() -> bool:
    try:
        import lief
        lief.ELF.parse(b"ELF")
        return True
    except TypeError:
        return False
    except Exception:
        return True


_LIEF_BYTES = _lief_takes_bytes()
ELF_MACHINES = {62: ("x86:LE:64:default", None), 3: ("x86:LE:32:default", None), 183: ("AARCH64:LE:64:v8A", None)}


def elf_functions(data: bytes, member: str = "") -> list[ObjFunction]:
    import lief
    b = lief.ELF.parse(memoryview(data).tolist() if False else data) if _LIEF_BYTES else lief.ELF.parse(list(data))
    if b is None or b.header.file_type != lief.ELF.Header.FILE_TYPE.REL:
        return []
    machine = int(b.header.machine_type.value) if hasattr(b.header.machine_type, "value") else int(b.header.machine_type)
    lang = ELF_MACHINES.get(machine)
    if lang is None:
        return []
    language = lang[0]
    sections = list(b.sections)
    position = {(s.name, s.offset, s.size): i for i, s in enumerate(sections)}
    contents: dict[int, bytes] = {}
    masks = {}
    callers: dict[int, dict] = {}
    for r in b.relocations:
        sec = r.section
        if sec is None:
            continue
        idx = position.get((sec.name, sec.offset, sec.size))
        if idx is None:
            continue
        body = contents.get(idx)
        if body is None:
            body = contents[idx] = bytes(sec.content)
        m = masks.setdefault(idx, bytearray([1]) * len(body))
        off = r.address
        size = max((r.size or 32) // 8, 1)
        before = 0
        rtype = int(r.type.value) if hasattr(r.type, "value") else int(r.type)
        if machine == 62 and (rtype & 0xFFFF) in (41, 42, 9, 22, 19, 20, 23, 34):   # GOT / TLS: rewritten
            before = 3
        if machine == 183:
            off &= ~3
            size = 4
        for j in range(max(off - before, 0), min(off + size, len(m))):
            m[j] = 0
        if machine in (62, 3) and r.has_symbol and off >= 1 and body[off - 1:off] in (b"\xe8", b"\xe9"):
            callers.setdefault(idx, {})[off - 1] = r.symbol.name
        elif machine == 183 and r.has_symbol and (rtype & 0xFFFF) in (282, 283):          # CALL26 / JUMP26
            callers.setdefault(idx, {})[off] = r.symbol.name
    out = []
    for sym in b.symtab_symbols:
        if sym.type != lief.ELF.Symbol.TYPE.FUNC or not sym.name or sym.size == 0 or sym.shndx == 0:
            continue
        if sym.shndx >= len(sections):
            continue
        sec = sections[sym.shndx]
        body = contents.get(sym.shndx)
        if body is None:
            body = contents[sym.shndx] = bytes(sec.content)
        start, end = sym.value, min(sym.value + sym.size, len(body))
        if end <= start:
            continue
        m = masks.get(sym.shndx, bytearray([1]) * len(body))
        calls = sorted((o - start, n) for o, n in callers.get(sym.shndx, {}).items() if start <= o < end)
        out.append(ObjFunction(sym.name, body[start:end], m[start:end], calls, language, member,
                               (member, sym.shndx, start)))
    return out


# --------------------------------------------------------------------------------------------------- files ---
def functions(path: str) -> list[ObjFunction]:
    """the functions of an object file or a static library"""
    with open(path, "rb") as f:
        data = f.read()
    return functions_of(data, os.path.basename(path))


def functions_of(data: bytes, name: str = "") -> list[ObjFunction]:
    if data.startswith(b"!<arch>\n"):
        out = []
        for member, body in archive_members(data):
            out += functions_of(body, member)
        return out
    if data.startswith(b"\x7fELF"):
        try:
            return elf_functions(data, name)
        except Exception:
            return []
    if data[:4] == b"!<th":          # thin archive: not supported
        return []
    try:
        return coff_functions(data, name)
    except (struct.error, IndexError):
        return []


def is_object(path: str) -> bool:
    with open(path, "rb") as f:
        head = f.read(20)
    if head.startswith(b"!<arch>\n"):
        return True
    if head.startswith(b"\x7fELF"):
        return len(head) >= 18 and head[16] == 1          # ET_REL
    if len(head) >= 2 and struct.unpack_from("<H", head, 0)[0] in COFF_MACHINES:
        return True
    return head[:4] == b"\0\0\xff\xff"

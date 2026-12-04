"""The linear listing of the whole image, as IDA-style tools show it: segments, functions with their header,
labels, instructions with names in their operands and cross-reference comments, strings, pointers, undefined
bytes, uninitialized areas.

    for row in program.listing().rows: print(program.listing().text(row))
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass

from . import typesys
from .disasm import Insn


@dataclass(slots=True)
class Row:
    kind: str          # segment, blank, function, label, insn, string, pointer, bytes, uninit, comment,
                       # struct (a typed structure's head line), typed (a typed value), array
    address: int
    size: int = 0
    value: object = None


_HEX = re.compile(r"\b0x([0-9a-fA-F]+)\b")


class Listing:
    BYTES_PER_ROW = 16
    XREFS_SHOWN = 2

    def __init__(self, program):
        self.p = program
        self.rows: list[Row] = []
        self.index: list[int] = []      # address of each row
        self._build()

    # ------------------------------------------------------------------------------------------ build ---
    def _build(self):
        p, a = self.p, self.p.analysis
        b = p.binary
        comments = p.comments()
        typed = {}
        for addr in p.data_types():
            t = p.data_type(addr)
            if t is not None and t.size > 0:
                typed[addr] = t
        marks = set(a.insns) | set(a.strings) | set(a.xrefs_to) | set(b.symbols) | set(a.names) | set(typed)
        marks |= {imp.slot for imp in b.imports}
        marks = sorted(x for x in marks if b.is_mapped(x))
        psize = p.proc.pointer_size
        slots = {imp.slot for imp in b.imports}
        for seg in b.segments:
            self._add(Row("segment", seg.start, seg.size, seg))
            cursor = seg.start
            file_end = seg.start + min(seg.size, seg.filesize)
            while cursor < seg.end:
                if (cursor, "pre") in comments:
                    self._add(Row("comment", cursor, 0, comments[(cursor, "pre")]))
                f = a.functions.get(cursor)
                if f is not None:
                    self._add(Row("blank", cursor))
                    self._add(Row("function", cursor, 0, f))
                    if (cursor, "func") in comments:
                        self._add(Row("comment", cursor, 0, comments[(cursor, "func")]))
                    self._add(Row("label", cursor, 0, p.name_of(cursor) or f.name))
                elif cursor in a.xrefs_to or (cursor in b.symbols) or (cursor in p.user_names()):
                    name = p.name_of(cursor)
                    if name and cursor not in a.strings:
                        self._add(Row("label", cursor, 0, name))
                t = typed.get(cursor)
                if t is not None:
                    self._typed(cursor, t, "", 0)
                    cursor += t.size
                    continue
                insn = a.insns.get(cursor)
                if insn is not None:
                    self._add(Row("insn", cursor, insn.length or insn.size, insn))
                    nxt = cursor + (insn.length or insn.size)
                    if insn.delay and insn.delay == nxt:
                        f2 = a.function_at(cursor)
                        slot = p.proc.decode(insn.delay, f2.thumb if f2 else None)
                        if slot is not None:
                            self._add(Row("insn", insn.delay, slot.length or slot.size, slot))
                            nxt = insn.delay + (slot.length or slot.size)
                    cursor = nxt
                    continue
                s = a.strings.get(cursor)
                if s is not None:
                    self._add(Row("string", cursor, s.size, s))
                    cursor += s.size
                    continue
                if cursor in slots or (cursor in a.xrefs_to and cursor % psize == 0 and cursor + psize <= file_end
                                       and b.is_mapped(b.read_pointer(cursor))):
                    self._add(Row("pointer", cursor, psize, b.read_pointer(cursor)))
                    cursor += psize
                    continue
                # undefined bytes up to the next item
                i = bisect.bisect_right(marks, cursor)
                nxt = min(marks[i] if i < len(marks) else seg.end, seg.end)
                if cursor >= file_end:
                    self._add(Row("uninit", cursor, nxt - cursor))
                    cursor = nxt
                    continue
                stop = min(nxt, file_end, (cursor // self.BYTES_PER_ROW + 1) * self.BYTES_PER_ROW)
                self._add(Row("bytes", cursor, stop - cursor, b.read(cursor, stop - cursor)))
                cursor = stop
            self._add(Row("blank", seg.end))

    MAX_ELEMENTS = 4096      # array elements shown one by one at most

    def _typed(self, address: int, t, name: str, depth: int):
        """the rows of a typed item: a structure opens on its fields, arrays group their elements"""
        r = t.resolved
        if isinstance(r, typesys.Struct):
            self._add(Row("struct", address, r.size, (t, name, depth)))
            done = set()
            for f in r.fields:
                if f.bits is not None:          # bit fields: their storage unit, once
                    key = (f.offset, f.type.size)
                    if key in done:
                        continue
                    done.add(key)
                    names = ", ".join(g.name for g in r.fields if g.bits is not None and g.offset == f.offset)
                    self._add(Row("typed", address + f.offset, f.type.size, (f.type, names, depth + 1)))
                    continue
                if r.union and f is not r.fields[0]:
                    continue                    # a union shows its first member
                self._typed(address + f.offset, f.type, f.name, depth + 1)
            return
        if isinstance(r, typesys.Array):
            e = r.elem.resolved
            if _is_char(e) or isinstance(e, typesys.Prim) and e.meta == "w":
                self._add(Row("typed", address, r.size, (t, name, depth)))
                return
            if isinstance(e, (typesys.Struct, typesys.Array)):
                for i in range(min(r.count, self.MAX_ELEMENTS)):
                    self._typed(address + i * r.elem.size, r.elem, f"{name}[{i}]", depth)
                return
            per = max(1, 16 // max(r.elem.size, 1)) if not isinstance(e, typesys.Pointer) else 1
            for i in range(0, min(r.count, self.MAX_ELEMENTS), per):
                n = min(per, r.count - i)
                self._add(Row("array", address + i * r.elem.size, n * r.elem.size,
                              (r.elem, f"{name}[{i}]" if r.count > per else name, depth)))
            return
        self._add(Row("typed", address, max(t.size, 1), (t, name, depth)))

    def _add(self, row: Row):
        self.rows.append(row)
        self.index.append(row.address)

    # ------------------------------------------------------------------------------------------ query ---
    def row_of(self, address: int) -> int:
        """the row that shows address (its item, not its labels)"""
        i = bisect.bisect_left(self.index, address)
        if i >= len(self.index) or self.index[i] != address:
            return max(bisect.bisect_right(self.index, address) - 1, 0)      # inside an item
        # the first row at that address that shows the item itself (not its labels)
        j = i
        while j + 1 < len(self.rows) and self.index[j + 1] == address and                 self.rows[j].kind in ("blank", "function", "label", "comment", "segment"):
            j += 1
        return j

    # ------------------------------------------------------------------------------------------- text ---
    def operands(self, insn: Insn) -> str:
        """the operands with the names of the addresses they hold"""
        p = self.p

        def repl(m):
            v = int(m.group(1), 16)
            name = p.name_of(v) if p.binary.is_mapped(v) else None
            if name and (v in p.analysis.functions or v in p.analysis.xrefs_to or v in p.binary.symbols
                         or v in p.analysis.names or v in p.user_names()):
                return name
            return m.group(0)
        return _HEX.sub(repl, insn.operands)

    def xref_comment(self, address: int) -> str:
        refs = self.p.xrefs_to(address)
        if not refs:
            return ""
        kinds = {k for _, k in refs}
        label = "CODE XREF" if kinds & {"call", "jump"} else "DATA XREF"
        shown = ", ".join(self.p.describe(a) for a, _ in refs[:self.XREFS_SHOWN])
        more = "..." if len(refs) > self.XREFS_SHOWN else ""
        return f"; {label}: {shown}{more}"

    def _value(self, t, address: int) -> str:
        """a scalar's value as the listing shows it"""
        p = self.p
        b = p.binary
        r = t.resolved
        size = max(r.size, 1)
        raw = b.read(address, size)
        if len(raw) < size or not p.binary.segment_at(address) or \
                address - p.binary.segment_at(address).start >= p.binary.segment_at(address).filesize:
            return "?"
        order = "big" if b.big_endian else "little"
        if isinstance(r, typesys.Pointer):
            v = int.from_bytes(raw, order)
            name = p.name_of(v) if v and b.is_mapped(v) else None
            return f"offset {name}" if name else f"{v:X}h"
        if isinstance(r, typesys.Prim) and r.meta == "f" and size in (4, 8):
            import struct
            return repr(struct.unpack((">" if b.big_endian else "<") + ("f" if size == 4 else "d"), raw)[0])
        signed = isinstance(r, (typesys.Enum,)) or isinstance(r, typesys.Prim) and r.meta in ("i",)
        v = int.from_bytes(raw, order, signed=signed)
        if isinstance(r, typesys.Enum):
            n = r.name_of(v)
            if n:
                return n
        if _is_char(r) and 0x20 <= v < 0x7f:
            return repr(chr(v))
        return str(v) if -10 < v < 10 else (f"-{-v:X}h" if v < 0 else f"{v:X}h")

    def _typed_text(self, row: Row) -> str:
        t, name, depth = row.value
        indent = "    " * depth
        lead = f"{indent}{name} " if name and depth else indent
        a = row.address
        r = t.resolved
        if row.kind == "struct":
            return f"{lead}{t} <...>    ; size {r.size:#x}"
        kw = {1: "db", 2: "dw", 4: "dd", 8: "dq", 10: "dt", 16: "do"}
        if row.kind == "array":
            count = row.size // max(t.size, 1)
            values = ", ".join(self._value(t, a + i * t.size) for i in range(count))
            return f"{lead}{kw.get(t.size, 'db')} {values}"
        if isinstance(r, typesys.Array):           # a character array: its text
            e = r.elem.resolved
            raw = self.p.binary.read(a, r.size)
            if e.size == 2:
                text = raw.decode("utf-16-be" if self.p.binary.big_endian else "utf-16-le", "replace")
            else:
                text = raw.decode("latin-1")
            text = text.split("\0")[0]
            return f"{lead}{'du' if e.size == 2 else 'db'} {text!r}, 0    ; {t.c()}"
        return f"{lead}{kw.get(r.size, 'db')} {self._value(t, a)}    ; {t.c()}"

    def text(self, row: Row) -> str:
        p = self.p
        a = row.address
        seg = p.binary.segment_at(a)
        prefix = f"{seg.name if seg else '?'}:{a:0{max(8, p.binary.bits // 4)}X}"
        k = row.kind
        if k == "segment":
            s = row.value
            rights = ("R" if s.read else "-") + ("W" if s.write else "-") + ("X" if s.execute else "-")
            return f"{prefix} ; segment {s.name} {s.start:X}-{s.end:X} {rights}"
        if k == "blank":
            return prefix
        if k == "comment":
            return f"{prefix} ; {row.value}"
        if k == "function":
            f = row.value
            name = p.name_of(a) or f.name
            proto = p.prototypes().get(a)
            head = f"{prefix} ; ===== {proto or name} ====="
            if f.thunk_of:
                head += f" (thunk to {f.thunk_of})"
            return head
        if k == "label":
            xc = self.xref_comment(a)
            return f"{prefix} {row.value}:" + (f"    {xc}" if xc else "")
        comment = p.comment(a) or p.comment(a, "repeat")
        if k == "insn":
            insn = row.value
            raw = p.binary.read(a, row.size).hex(" ")
            line = f"{prefix}  {raw[:23]:<23}  {insn.mnemonic:<8} {self.operands(insn)}"
            extra = []
            for r in insn.refs:
                s = p.analysis.strings.get(r)
                if s:
                    extra.append(repr(s.text)[:60])
                rc = p.comment(r, "repeat")
                if rc:
                    extra.append(rc)
            if comment:
                extra.insert(0, comment)
            return line + (f"    ; {' ; '.join(extra)}" if extra else "")
        if k == "string":
            s = row.value
            name = p.name_of(a)
            lead = f"{name} " if name else ""
            kw = "du" if s.wide else "db"
            xc = self.xref_comment(a)
            line = f"{prefix}  {lead}{kw} {s.text!r}, 0"
            return line + (f"    {xc}" if xc else "") + (f" ; {comment}" if comment else "")
        if k == "pointer":
            v = row.value
            kw = {2: "dw", 4: "dd", 8: "dq"}.get(row.size, "dq")
            target = p.name_of(v) or f"{v:X}"
            imp = next((i for i in p.binary.imports if i.slot == a), None)
            if imp:
                proto = p.system_prototype(imp.name)
                notes = [x for x in (imp.library, proto.c(imp.name) if proto else "") if x]
                target = f"{imp.name}" + (f"    ; {' ; '.join(notes)}" if notes else "")
            return f"{prefix}  {kw} offset {target}" + (f" ; {comment}" if comment else "")
        if k == "bytes":
            data = row.value
            return f"{prefix}  db " + ", ".join(f"{x:02X}h" for x in data) + (f" ; {comment}" if comment else "")
        if k in ("struct", "typed", "array"):
            return prefix + "  " + self._typed_text(row) + (f" ; {comment}" if comment else "")
        if k == "uninit":
            return f"{prefix}  db {row.size:X}h dup(?)"
        return prefix


def _is_char(t) -> bool:
    return isinstance(t, typesys.Prim) and (t.meta == "c" or t.size == 1 and t.meta in ("i", "u") and "char" in t.name)

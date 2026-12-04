"""The linear listing of the whole image, as IDA-style tools show it: segments, functions with their header,
labels, instructions with names in their operands and cross-reference comments, strings, pointers, undefined
bytes, uninitialized areas.

    for row in program.listing().rows: print(program.listing().text(row))
"""
from __future__ import annotations

import bisect
import re
from dataclasses import dataclass

from .disasm import Insn


@dataclass(slots=True)
class Row:
    kind: str          # segment, blank, function, label, insn, string, pointer, bytes, uninit, comment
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
        marks = set(a.insns) | set(a.strings) | set(a.xrefs_to) | set(b.symbols) | set(a.names)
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

    def _add(self, row: Row):
        self.rows.append(row)
        self.index.append(row.address)

    # ------------------------------------------------------------------------------------------ query ---
    def row_of(self, address: int) -> int:
        """the row that shows address (its item, not its labels)"""
        i = bisect.bisect_right(self.index, address) - 1
        while i > 0 and self.rows[i].kind in ("blank", "function", "label", "comment") and self.index[i - 1] == address:
            i -= 1
        # move to the item row at that address
        j = max(i, 0)
        while j + 1 < len(self.rows) and self.index[j + 1] == self.index[j] and self.rows[j].kind in ("blank", "function", "label", "comment", "segment"):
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
                target = f"{imp.name}" + (f"    ; {imp.library}" if imp.library else "")
            return f"{prefix}  {kw} offset {target}" + (f" ; {comment}" if comment else "")
        if k == "bytes":
            data = row.value
            return f"{prefix}  db " + ", ".join(f"{x:02X}h" for x in data) + (f" ; {comment}" if comment else "")
        if k == "uninit":
            return f"{prefix}  db {row.size:X}h dup(?)"
        return prefix

"""Auto-analysis: functions found by recursive descent from the entry points, exports, symbols, the exception
directory and every call target; their basic blocks and control flow graph; cross-references between code and
data; thunks to imports named after them; strings.
"""
from __future__ import annotations

import bisect
import re
from collections import defaultdict
from dataclasses import dataclass, field

from . import disasm
from .disasm import CALL, CJUMP, ICALL, IJUMP, JUMP, RET

# functions that do not return: a call to them ends the flow
NORETURN = {
    "exit", "_exit", "_Exit", "abort", "quick_exit", "__assert_fail", "__stack_chk_fail", "longjmp", "_longjmp",
    "siglongjmp", "__cxa_throw", "__cxa_rethrow", "__cxa_bad_cast", "__cxa_bad_typeid", "pthread_exit",
    "ExitProcess", "ExitThread", "FreeLibraryAndExitThread", "RaiseFailFastException", "TerminateProcess_noreturn",
    "_invalid_parameter_noinfo_noreturn", "_CxxThrowException", "__std_terminate", "terminate", "_amsg_exit",
    "__fastfail", "__report_gsfailure", "__report_rangecheckfailure", "err", "errx", "verr", "verrx",
    "__libc_start_main", "_ZSt9terminatev", "__chk_fail", "panic", "runtime.throw", "runtime.gopanic",
}

XREF_CALL, XREF_JUMP, XREF_DATA = "call", "jump", "data"


@dataclass
class Block:
    start: int
    end: int                          # past its last instruction
    insns: list[int] = field(default_factory=list)
    succs: list[int] = field(default_factory=list)


@dataclass
class Function:
    start: int
    name: str
    blocks: dict[int, Block] = field(default_factory=dict)
    thumb: bool = False
    thunk_of: str | None = None       # an import this function only jumps to
    noreturn: bool = False

    @property
    def end(self):
        return max((b.end for b in self.blocks.values()), default=self.start + 1)

    def contains(self, address: int) -> bool:
        return any(b.start <= address < b.end for b in self.blocks.values())


@dataclass
class String:
    address: int
    text: str
    size: int                         # bytes, with the terminator
    wide: bool = False


class Analysis:
    def __init__(self, binary, processor: disasm.Processor | None = None):
        self.binary = binary
        self.proc = processor or disasm.Processor(binary)
        self.functions: dict[int, Function] = {}
        self.insns: dict[int, disasm.Insn] = {}         # decoded code, by address
        self.owner: dict[int, int] = {}                 # instruction -> the function that reached it first
        self.xrefs_to: dict[int, set[tuple[int, str]]] = defaultdict(set)
        self.xrefs_from: dict[int, set[tuple[int, str]]] = defaultdict(set)
        self.imports = {imp.slot: imp for imp in binary.imports}
        self.strings: dict[int, String] = {}
        self.names: dict[int, str] = {}                 # automatic names (user names live in the database)
        self._sorted: list[int] = []
        self.known: set[int] = set()                    # starts declared by the binary (entries, exports...)

    # ------------------------------------------------------------------------------------------- run ---
    def run(self, progress=None):
        b = self.binary
        for imp in b.imports:
            self.names[imp.slot] = "__imp_" + imp.name
        queue: list[tuple[int, str | None]] = []
        for a, n in b.entries:
            queue.append((a, n))
        for a, n in sorted(b.exports.items()):
            queue.append((a, n))
        for a in sorted(b.functions):
            queue.append((a, b.symbols.get(a)))
        thumb_funcs = getattr(b, "thumb", set())
        mask = ~1 if b.processor == "ARM" else ~0
        self.known = {a & mask for a, _ in queue}
        # a name the binary gives (symbol, then export) over the generic entry point name
        known = {a: n for a, n in b.entries}
        known.update(b.exports)
        known.update({a: n for a, n in b.symbols.items() if a in known or a in b.functions})
        seen = set()
        count = 0
        while queue:
            a, name = queue.pop()
            if a in seen:
                continue
            seen.add(a)
            if a in self.functions or not b.is_code(a & ~1 if b.processor == "ARM" else a):
                continue
            thumb = bool(b.processor == "ARM" and (a & 1 or a in thumb_funcs))
            a &= ~1 if b.processor == "ARM" else ~0
            f = self._function(a, known.get(a) or name, thumb, queue)
            count += 1
            if progress and count % 200 == 0:
                progress(count)
        self._thunks()
        self.classes: dict[int, str] = {}          # vtable -> class name (C++ run-time type information)
        if self.binary.format == "PE":
            self._msvc_rtti()
        self._strings()
        self._sorted = sorted(self.insns)
        return self

    def _function(self, start: int, name: str | None, thumb: bool, queue) -> Function:
        f = Function(start, name or f"sub_{start:x}", thumb=thumb)
        self.functions[start] = f
        visited: dict[int, disasm.Insn] = {}
        leaders = {start}
        work = [start]
        while work:
            a = work.pop()
            while a not in visited:
                if a != start and (a in self.functions or a in self.known):   # flowed into another function
                    break
                insn = self.proc.decode(a, thumb)
                if insn is None:
                    break
                visited[a] = insn
                self.insns.setdefault(a, insn)
                self.owner.setdefault(a, start)
                if insn.delay:
                    self.owner.setdefault(insn.delay, start)
                for r in insn.refs:
                    kind = XREF_DATA
                    self.xrefs_to[r].add((a, kind))
                    self.xrefs_from[a].add((r, kind))
                kind = insn.kind
                if kind in (CALL, ICALL):
                    for t in insn.targets:
                        self.xrefs_to[t].add((a, XREF_CALL))
                        self.xrefs_from[a].add((t, XREF_CALL))
                        queue.append((self.binary.local_entries.get(t, t), None))
                    if self._noreturn_call(insn):
                        break
                elif kind in (JUMP, CJUMP):
                    for t in insn.targets:
                        self.xrefs_to[t].add((a, XREF_JUMP))
                        self.xrefs_from[a].add((t, XREF_JUMP))
                        if t != start and (t in self.functions or t in self.known or not self.binary.is_code(t)):
                            continue                         # a tail call to another function
                        leaders.add(t)
                        work.append(t)
                    if kind == CJUMP:
                        leaders.add(insn.end)
                if insn.conditional:
                    leaders.add(insn.end)
                elif kind == IJUMP:
                    for t in self._jump_table(insn):
                        self.xrefs_to[t].add((a, XREF_JUMP))
                        self.xrefs_from[a].add((t, XREF_JUMP))
                        leaders.add(t)
                        work.append(t)
                if not insn.falls_through:
                    break
                a = insn.end
        self._blocks(f, visited, leaders)
        return f

    def _blocks(self, f: Function, visited: dict[int, disasm.Insn], leaders: set[int]):
        order = sorted(visited)
        block = None
        for a in order:
            insn = visited[a]
            if block is None or a in leaders or a != block.end:
                if block is not None and block.end == a and a in leaders:
                    prev = visited[block.insns[-1]]
                    if prev.falls_through:
                        block.succs.append(a)
                block = Block(a, a)
                f.blocks[a] = block
            block.insns.append(a)
            block.end = insn.end
            if insn.kind in (JUMP, CJUMP, IJUMP, RET) or (insn.kind in (CALL, ICALL) and self._noreturn_call(insn)):
                for t in insn.targets if insn.kind in (JUMP, CJUMP) else self._jump_table(insn) if insn.kind == IJUMP else []:
                    if t in visited and t not in block.succs:
                        block.succs.append(t)
                if (insn.kind == CJUMP or insn.conditional) and insn.end in visited:
                    block.succs.append(insn.end)
                block = None
        f.blocks = {b.start: b for b in f.blocks.values()}

    def _noreturn_call(self, insn: disasm.Insn) -> bool:
        for t in insn.targets:
            name = self.function_name(t)
            if name and self._is_noreturn_name(name):
                return True
        if insn.kind == ICALL:
            for r in insn.refs:
                imp = self.imports.get(r)
                if imp and self._is_noreturn_name(imp.name):
                    return True
        return False

    @staticmethod
    def _is_noreturn_name(name: str) -> bool:
        n = name.split("@")[0].lstrip("_") if name not in NORETURN else name
        return name in NORETURN or n in NORETURN or name.split("@")[0] in NORETURN

    def _jump_table(self, insn: disasm.Insn) -> list[int]:
        """the targets of a switch's indirect jump: a table of code pointers the instruction names"""
        out = []
        b = self.binary
        size = self.proc.pointer_size
        for r in insn.refs:
            if r in self.imports:
                continue
            seg = b.segment_at(r)
            if not seg or seg.execute and seg.write:
                continue
            for i in range(512):
                t = b.read_pointer(r + i * size)
                if not b.is_code(t) or (i and r + i * size in self.xrefs_to and i > 0):
                    break
                out.append(t)
            if len(out) >= 2:
                return out
            out = []
        return out

    def _thunks(self):
        """functions that only jump through an import's slot (PE thunks, ELF PLT stubs, Mach-O stubs)"""
        for f in self.functions.values():
            insns = [self.insns[a] for blk in f.blocks.values() for a in blk.insns]
            if not insns or len(insns) > 4:
                continue
            last = insns[-1]
            if last.kind != IJUMP:
                continue
            # x86: a thunk is the jump alone (a function that first loads an argument is a wrapper)
            if self.binary.processor == "x86" and any(
                    i.mnemonic.split(".")[0] not in ("endbr64", "endbr32", "nop", "bnd") for i in insns[:-1]):
                continue
            for r in [r for i in insns for r in i.refs]:
                imp = self.imports.get(r)
                if imp:
                    f.thunk_of = imp.name
                    if f.name.startswith("sub_"):
                        f.name = imp.name if self.binary.format == "PE" else f"{imp.name}@plt" if self.binary.format == "ELF" else imp.name
                    f.noreturn = self._is_noreturn_name(imp.name)
                    break

    # ------------------------------------------------------------------------------------------- RTTI ---
    def _msvc_rtti(self):
        """Visual C++ run-time type information: the type descriptors (".?AVname@@"), the complete object
        locators that point to them, and the virtual function tables after a pointer to a locator. They get
        the names Microsoft's compiler gives them (??_R0, ??_R4, ??_7)."""
        b = self.binary
        psize = b.bits // 8
        order = "little"
        data_segments = [s for s in b.segments if s.read and s.filesize and not s.execute and s.name != "HEADER"]
        descriptors = {}                                 # address -> class name ("bad_alloc@std@@")
        for seg in data_segments:
            raw = b.data[seg.offset:seg.offset + min(seg.size, seg.filesize)]
            for marker in (b".?AV", b".?AU"):
                start = 0
                while True:
                    i = raw.find(marker, start)
                    if i < 0:
                        break
                    start = i + 4
                    end = raw.find(b"\x00", i)
                    if end < 0 or end - i > 512:
                        continue
                    name = raw[i + 4:end].decode("latin-1")
                    td = seg.start + i - 2 * psize
                    if name.endswith("@@") and b.is_mapped(td):
                        descriptors[td] = name
        if not descriptors:
            return
        locators = {}                                    # address -> (class name, offset in the object)
        for seg in data_segments:
            raw = b.data[seg.offset:seg.offset + min(seg.size, seg.filesize)]
            for i in range(0, len(raw) - 24, 4):
                sig = int.from_bytes(raw[i:i + 4], order)
                if psize == 8:
                    if sig != 1:
                        continue
                    td = b.base + int.from_bytes(raw[i + 12:i + 16], order)
                    self_rva = int.from_bytes(raw[i + 20:i + 24], order)
                    if td not in descriptors or b.base + self_rva != seg.start + i:
                        continue
                else:
                    if sig != 0:
                        continue
                    td = int.from_bytes(raw[i + 12:i + 16], order)
                    if td not in descriptors:
                        continue
                offset = int.from_bytes(raw[i + 4:i + 8], order)
                locators[seg.start + i] = (descriptors[td], offset)
        for td, name in descriptors.items():
            self.names.setdefault(td, f"??_R0?AV{name}@8")
        for col, (name, offset) in locators.items():
            if offset == 0:
                self.names.setdefault(col, f"??_R4{name}6B@")
        for seg in data_segments:
            raw = b.data[seg.offset:seg.offset + min(seg.size, seg.filesize)]
            for i in range(0, len(raw) - psize + 1, psize):
                v = int.from_bytes(raw[i:i + psize], order)
                if v in locators:
                    vtable = seg.start + i + psize
                    name, offset = locators[v]
                    self.classes[vtable] = name
                    if offset == 0:
                        self.names.setdefault(vtable, f"??_7{name}6B@")
                    else:
                        self.names.setdefault(vtable, f"??_7{name}6B@_{offset:x}")

    # ---------------------------------------------------------------------------------------- strings ---
    _ascii = re.compile(rb"[\x20-\x7e\t\r\n]{4,}\x00")
    _wide = re.compile(rb"(?:[\x20-\x7e\t\r\n]\x00){4,}\x00\x00")

    def _strings(self):
        b = self.binary
        marks = sorted(set(b.symbols) | set(self.xrefs_to))

        def start_of(a, length, unit):
            """a string starts at the last named or referenced address inside the run of characters (what
            precedes it is other data that happens to be printable)"""
            i = bisect.bisect_right(marks, a)
            last = None
            while i < len(marks) and marks[i] < a + length - unit:
                if (marks[i] - a) % unit == 0:
                    last = marks[i]
                i += 1
            return last if last is not None else a
        for seg in b.segments:
            if not seg.read or not seg.filesize or seg.name == "HEADER":
                continue
            data = b.data[seg.offset:seg.offset + min(seg.size, seg.filesize)]
            code = seg.execute
            for m in self._ascii.finditer(data):
                a = seg.start + m.start()
                a2 = start_of(a, len(m.group()), 1)
                raw = m.group()[a2 - a:]
                a = a2
                if code and (a in self.owner or a not in self.xrefs_to):
                    continue
                self.strings[a] = String(a, raw[:-1].decode("latin-1"), len(raw))
            for m in self._wide.finditer(data):
                if m.start() % 2:
                    continue
                a = seg.start + m.start()
                a2 = start_of(a, len(m.group()), 2)
                raw = m.group()[a2 - a:]
                a = a2
                if code and (a in self.owner or a not in self.xrefs_to):
                    continue
                self.strings[a] = String(a, raw[:-2].decode("utf-16-le", "replace"), len(raw), True)

    # ------------------------------------------------------------------------------------------ query ---
    def function_name(self, address: int) -> str | None:
        f = self.functions.get(address)
        if f:
            return f.name
        return self.binary.symbols.get(address) or self.names.get(address)

    def function_at(self, address: int) -> Function | None:
        """the function that contains address"""
        start = self.owner.get(address)
        if start is not None:
            return self.functions.get(start)
        f = self.functions.get(address)
        if f:
            return f
        for f in self.functions.values():
            if f.start <= address < f.end and f.contains(address):
                return f
        return None

    def instruction_at(self, address: int) -> disasm.Insn | None:
        """the decoded instruction that covers address"""
        i = bisect.bisect_right(self._sorted, address) - 1
        if i >= 0:
            insn = self.insns[self._sorted[i]]
            if insn.address <= address < insn.end:
                return insn
        return None

    def string_name(self, s: String) -> str:
        words = re.sub(r"[^A-Za-z0-9]+", " ", s.text).title().replace(" ", "")[:24]
        return ("a" if not s.wide else "aW") + (words or f"_{s.address:x}")

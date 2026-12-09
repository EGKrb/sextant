"""Client of sextant-decomp, Ghidra's decompiler as a server (native/decomp_server.cpp).

The image is described to the server as the loader maps it: its segments (read-only ones are constants for the
decompiler), the names of the functions, and the imports: each import's slot (IAT, GOT, Mach-O pointer) is filled
with the address of a stand-in in an "external" area named after the import, so calls through it read as calls
to the import.
"""
from __future__ import annotations

import os
import bisect
import subprocess
import sys
import threading

from . import typesys


def _root():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def find_server() -> tuple[str, str]:
    """(sextant-decomp executable, specs folder): %SEXTANT_DECOMP% / %SEXTANT_SPECS%, a release's bin\\ and specs\\,
    or the source tree's build\\"""
    exe = os.environ.get("SEXTANT_DECOMP")
    specs = os.environ.get("SEXTANT_SPECS")
    root = _root()
    name = "sextant-decomp.exe" if sys.platform == "win32" else "sextant-decomp"
    for folder, spec in ((os.path.join(root, "bin"), os.path.join(root, "specs")),
                         (os.path.join(root, "build"), os.path.join(root, "build", "specs"))):
        if not exe and os.path.isfile(os.path.join(folder, name)):
            exe = os.path.join(folder, name)
        if not specs and os.path.isdir(spec):
            specs = spec
    if not exe or not specs:
        raise FileNotFoundError("sextant-decomp not found (build.ps1, or set SEXTANT_DECOMP and SEXTANT_SPECS)")
    return exe, specs


class DecompilerError(Exception):
    pass


# (processor, bits, big endian) -> registers set to the function's address by the caller
ENTRY_REGISTERS = {
    ("MIPS", 32, True): ("t9",), ("MIPS", 32, False): ("t9",),
    ("MIPS", 64, True): ("t9",), ("MIPS", 64, False): ("t9",),
    ("PowerPC", 64, False): ("r12",),       # ELFv2: global entry points compute the TOC from r12
}


class Decompiler:
    def __init__(self, program):
        self.program = program
        self.proc = None
        self.lock = threading.Lock()
        self.loaded = False
        self.extern: dict[int, str] = {}     # stand-in address -> import name
        self.inline_calls = True              # a call's result used once, right after: inside that expression

    # ------------------------------------------------------------------------------------- server ---
    def _start(self):
        exe, specs = find_server()
        flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        self.proc = subprocess.Popen([exe, specs], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, creationflags=flags)

    def _command(self, line: str) -> str:
        if self.proc is None or self.proc.poll() is not None:
            self._start()
            self.loaded = False
            if not line.startswith("load"):
                self._load()
        self.proc.stdin.write((line + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        head = self.proc.stdout.readline().decode("ascii", "replace").split()
        if len(head) != 2:
            err = self.proc.stderr.read().decode("utf-8", "replace") if self.proc.poll() is not None else ""
            raise DecompilerError(f"the decompiler stopped ({err.strip() or 'no answer'})")
        body = self.proc.stdout.read(int(head[1])).decode("utf-8", "replace")
        if head[0] != "ok":
            raise DecompilerError(body)
        return body

    def _load(self):
        p = self.program
        b = p.binary
        self._command(f"load {b.language}:{b.compiler}")
        self._command(f"option inlinecalls {int(self.inline_calls)}")
        for s in b.segments:
            self._command(f"map {s.start:x} {s.size:x} {0 if s.write else 1} {s.offset:x} {s.filesize:x} {b.path}")
        # the user's patches over the file's bytes
        for a, d in p.patches.items():
            self._command(f"poke {a:x} {d.hex()}")
        # the imports: an external area after the image, one stand-in per import
        size = b.bits // 8
        end = max((s.end for s in b.segments), default=0)
        base = (end + 0xFFFF) & ~0xFFF
        self.extern = {}
        order = "big" if b.big_endian else "little"
        for i, imp in enumerate(b.imports):
            stand_in = base + i * 16
            self.extern[stand_in] = imp.name
            self._command(f"poke {imp.slot:x} {stand_in.to_bytes(size, order).hex()}")
            self._command(f"sym {stand_in:x} {imp.name}")
        if b.imports:
            self._command(f"map {base:x} {len(b.imports) * 16:x} 1 0 0 -")
        for a, name in p.function_names().items():
            self._command(f"sym {a:x} {name}")
        # writable ranges that do not change once the binary is loaded
        for start, size in b.constant:
            self._command(f"constant {start:x} {size:x}")
        # the prototypes (the user's, then the system's for imports and known functions), then the types they use
        protos = {}
        for slot, f in p.import_prototypes().items():
            stand_in = next((a for a, n in self.extern.items() if n == next(i.name for i in b.imports
                                                                          if i.slot == slot)), None)
            if stand_in is not None:
                protos[stand_in] = f
        for a in list(p.analysis.functions) + list(p.prototypes()):
            f = p.prototype(a)
            if f is not None:
                protos[a] = f
        for line in typesys.definitions(p.types):
            self._command(line)
        for a, f in protos.items():
            self._command(f"proto {a:x} {typesys.encode_func(f)}")
        for a in p.call_types():                       # the prototypes given to single calls
            f = p.call_type(a)
            if f is not None:
                self._command(f"callproto {a:x} {typesys.encode_func(f)}")
        globals_ = self._globals()
        for a in p.data_types():
            t = p.data_type(a)
            if t is None:
                continue
            self._command(f"gtype {a:x} {typesys.encode(t)}")
            size, kind, name = globals_.get(a, (0, "u", p.name_of(a) or f"DAT_{a:x}"))
            globals_[a] = (t.size, "u", name)
        # named globals and strings
        for a, (size, kind, name) in globals_.items():
            self._command(f"data {a:x} {size:x} {kind} {name}")
        # Thumb code: ARM's TMode context over each Thumb function (merged when they touch)
        ranges = []
        for f in sorted((f for f in p.analysis.functions.values() if f.thumb), key=lambda f: f.start):
            lo, hi = min([f.start] + list(f.blocks)), f.end
            if ranges and lo <= ranges[-1][1]:
                ranges[-1][1] = max(ranges[-1][1], hi)
            else:
                ranges.append([lo, hi])
        for lo, hi in ranges:
            self._command(f"context TMode 1 {lo:x} {hi:x}")
        # registers that hold the function's own address on entry (position-independent code)
        for reg in ENTRY_REGISTERS.get((b.processor, b.bits, b.big_endian), ()):
            self._command(f"entryreg {reg}")
        self.loaded = True

    def _globals(self) -> dict[int, tuple[int, str, str]]:
        """address -> (size, kind, name) of the named data: symbols, strings, the user's names"""
        p = self.program
        a, b = p.analysis, p.binary
        code = set(a.functions) | b.functions
        slots = {imp.slot for imp in b.imports}
        out = {}

        def add(address, name):
            if address in code or address in slots or not b.is_mapped(address) or b.is_code(address) and address in a.insns:
                return
            s = a.strings.get(address)
            if s:
                out[address] = (s.size, "w" if s.wide else "s", name)
            else:
                out[address] = (b.sizes.get(address) or guess_size(address), "u", name)

        marks = sorted(set(b.symbols) | set(a.strings) | set(a.xrefs_to) | {sg.end for sg in b.segments})

        def guess_size(address):
            """no size given (Mach-O): up to the next named or referenced address, at most a pointer, aligned"""
            i = bisect.bisect_right(marks, address)
            room = (marks[i] - address) if i < len(marks) else p.proc.pointer_size
            size = p.proc.pointer_size
            while size > 1 and (size > room or address % size):
                size //= 2
            return size
        for address, name in b.symbols.items():
            add(address, name)
        for address in a.strings:
            if address in a.xrefs_to and address not in out:
                add(address, p.name_of(address))
        for address, name in p.user_names().items():
            add(address, name)
        return out

    def invalidate(self):
        """names changed: the next decompilation loads the image again"""
        self.loaded = False

    def decompile(self, address: int, mode: str = "") -> str:
        """the C of the function at address (mode "raw": Ghidra's p-code listing; "xml": its token markup)"""
        with self.lock:
            if not self.loaded:
                if self.proc is None or self.proc.poll() is not None:
                    self._start()
                self._load()
            return self._command(f"decompile {address:x} {mode}".strip())

    def close(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.stdin.write(b"quit\n")
                self.proc.stdin.flush()
                self.proc.wait(5)
            except Exception:
                self.proc.kill()
        self.proc = None

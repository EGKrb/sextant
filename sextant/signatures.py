"""Function signatures: recognize the functions of known libraries in a binary without symbols.

A signature file (.sxsig, gzip-compressed JSON) is made from binaries that have names (symbols, exports, a project
where functions were named). Each named function gives its bytes, with the bytes that depend on where the code
was linked masked (relative branches and calls that leave the function, addresses, data between instructions),
and the names of the functions it calls. Applying the file to another binary of the same processor compares
each unnamed function with the signatures that share its first bytes; when several signatures match, the
functions called at the same places decide, and the passes repeat while names are found.

    sigs = signatures.make([Program.open("libdemo-debug.so")], name="libdemo")
    sigs.save("libdemo.sxsig")
    found = program.apply_signatures("libdemo.sxsig")      # {address: name}
"""
from __future__ import annotations

import gzip
import json
import re
from dataclasses import dataclass, field

FORMAT = "sextant-signatures"
VERSION = 1
MAX_SIZE = 4096            # bytes of a function kept in its signature
MIN_SIZE = 12              # shorter functions are too common to recognize
MIN_FIXED = 10             # unmasked bytes a signature needs
KEY = 4                    # the first bytes that index the signatures

_AUTO = re.compile(r"^(sub|loc|unk|off|byte|word|dword|qword|nullsub|j|FUN|DAT|LAB|thunk)_[0-9a-fA-F]+$")


def is_auto_name(name: str | None) -> bool:
    return not name or bool(_AUTO.match(name))


@dataclass
class Signature:
    name: str
    pattern: bytes                    # the function's bytes (masked ones are 0)
    mask: bytes                       # 1 where the byte is significant
    calls: list[tuple[int, str]] = field(default_factory=list)   # (offset of the call, name of the callee)
    decl: str | None = None           # its C prototype, when the source project had one
    library: str = ""

    @property
    def size(self):
        return len(self.pattern)

    @property
    def fixed(self):
        return sum(self.mask)

    def matches(self, data: bytes) -> bool:
        if len(data) < len(self.pattern):
            return False
        p, m = self.pattern, self.mask
        for i in range(len(p)):
            if m[i] and data[i] != p[i]:
                return False
        return True

    # ------------------------------------------------------------------------------------- encoding ---
    def to_json(self) -> dict:
        text = "".join(f"{b:02x}" if k else ".." for b, k in zip(self.pattern, self.mask))
        out = {"name": self.name, "bytes": text}
        if self.calls:
            out["calls"] = [[o, n] for o, n in self.calls]
        if self.decl:
            out["decl"] = self.decl
        return out

    @classmethod
    def from_json(cls, d: dict, library: str = "") -> "Signature":
        text = d["bytes"]
        pattern = bytearray()
        mask = bytearray()
        for i in range(0, len(text), 2):
            pair = text[i:i + 2]
            if pair == "..":
                pattern.append(0)
                mask.append(0)
            else:
                pattern.append(int(pair, 16))
                mask.append(1)
        return cls(d["name"], bytes(pattern), bytes(mask), [(o, n) for o, n in d.get("calls", [])], d.get("decl"),
                   library)


class SignatureSet:
    def __init__(self, processor: str, name: str = "", signatures: list[Signature] | None = None):
        self.processor = processor            # "x86:LE:64": processor, endianness, size (variant left out)
        self.name = name
        self.signatures: list[Signature] = signatures or []
        self._index = None

    def __len__(self):
        return len(self.signatures)

    def save(self, path: str):
        data = {"format": FORMAT, "version": VERSION, "name": self.name, "processor": self.processor,
                "signatures": [s.to_json() for s in self.signatures]}
        with gzip.open(path, "wt", encoding="utf-8") as f:
            json.dump(data, f, separators=(",", ":"))

    @classmethod
    def load(cls, path: str) -> "SignatureSet":
        with gzip.open(path, "rt", encoding="utf-8") as f:
            data = json.load(f)
        if data.get("format") != FORMAT:
            raise ValueError(f"{path}: not a Sextant signature file")
        if data.get("version", 0) > VERSION:
            raise ValueError(f"{path}: made by a newer Sextant (version {data['version']})")
        name = data.get("name", "")
        return cls(data["processor"], name, [Signature.from_json(d, name) for d in data["signatures"]])

    def merge(self, other: "SignatureSet"):
        if other.processor != self.processor:
            raise ValueError(f"signatures for {other.processor}, not {self.processor}")
        seen = {(s.name, s.pattern, s.mask) for s in self.signatures}
        for s in other.signatures:
            if (s.name, s.pattern, s.mask) not in seen:
                self.signatures.append(s)
        self._index = None

    def candidates(self, data: bytes) -> list[Signature]:
        if self._index is None:
            self._index = ({}, [])
            for s in self.signatures:
                if all(s.mask[:KEY]):
                    self._index[0].setdefault(s.pattern[:KEY], []).append(s)
                else:
                    self._index[1].append(s)
        return self._index[0].get(data[:KEY], []) + self._index[1]


def bundled_dir() -> str:
    import os
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "sigs")


def bundled(binary=None) -> list[dict]:
    """the signature files shipped with Sextant ({"name", "path", "description", ...}); with a binary, those of
    its processor and platform"""
    import os
    folder = bundled_dir()
    try:
        with open(os.path.join(folder, "index.json"), encoding="utf-8") as f:
            index = json.load(f)
    except OSError:
        return []
    out = []
    for name, info in sorted(index.items()):
        path = os.path.join(folder, name + ".sxsig")
        if not os.path.exists(path):
            continue
        if binary is not None:
            if info.get("processor") != processor_key(binary):
                continue
            platform = "windows" if binary.format == "PE" else "linux" if binary.format == "ELF" else None
            if info.get("platform") and platform and info["platform"] != platform:
                continue
        out.append(dict(info, name=name, path=path))
    return out


def load_all(paths, name: str = "") -> SignatureSet:
    """several signature files as one set (so that their ambiguities are seen); each signature keeps its
    library's name"""
    sigs = None
    for path in paths:
        s = SignatureSet.load(path)
        for x in s.signatures:
            x.library = x.library or s.name
        if sigs is None:
            sigs = SignatureSet(s.processor, name, list(s.signatures))
        elif s.processor == sigs.processor:
            sigs.signatures += s.signatures
    return sigs or SignatureSet("", name)


def processor_key(binary) -> str:
    """what signatures must share with a binary: processor, endianness and size"""
    return ":".join(binary.language.split(":")[:3])


# ------------------------------------------------------------------------------------------------- making ---

def function_bytes(program, f) -> tuple[bytes, bytearray] | None:
    """(bytes, mask) of a function from its start to its end, the bytes that depend on the link masked"""
    b = program.binary
    start, end = f.start, min(f.end, f.start + MAX_SIZE)
    if end - start < MIN_SIZE:
        return None
    data = b.read(start, end - start)
    if len(data) < end - start:
        return None
    mask = bytearray([0]) * len(data)
    order = "big" if b.big_endian else "little"
    psize = program.proc.pointer_size
    fixed_width = b.processor not in ("x86",)
    pic = getattr(b, "pic_base", None)
    # fixed-width processors build an address in several instructions (adrp + add, lui + addi, auipc...):
    # the registers an address went into make the instructions that read them depend on the link too
    tainted: set = set()
    for blk in f.blocks.values():
        tainted.clear()
        for a in blk.insns:
            insn = program.analysis.insns.get(a)
            if insn is None or a >= end:
                continue
            n = min(insn.size, end - a)
            lo = a - start
            for i in range(n):
                mask[lo + i] = 1
            outside = [t for t in insn.targets if not f.start <= t < f.end] + list(insn.refs)
            if fixed_width:
                reads, writes = program.proc.registers_used(a, f.thumb)
                if outside:
                    tainted |= writes
                elif reads & tainted:
                    for i in range(n):
                        mask[lo + i] = 0
                    tainted -= writes
                    continue
                else:
                    tainted -= writes
            if not outside:
                continue
            if fixed_width:
                # the address is spread over the instruction's fields: none of it is kept
                for i in range(n):
                    mask[lo + i] = 0
                continue
            raw = data[lo:lo + n]
            for t in outside:
                candidates = [(t, psize), (t, 4), (t - insn.end, 4), (t - (a + insn.length), 4), (t - insn.end, 1)]
                if pic is not None and t in insn.pic_refs:
                    candidates.insert(0, (t - pic, 4))
                for value, size in candidates:
                    try:
                        enc = (value & ((1 << (8 * size)) - 1)).to_bytes(size, order)
                    except OverflowError:
                        continue
                    if size == 1 and not -128 <= value < 128:
                        continue
                    pos = raw.rfind(enc)
                    if pos > 0 or (pos == 0 and size >= 4):
                        for i in range(pos, pos + size):
                            mask[lo + i] = 0
                        break
                else:
                    for i in range(n):      # not found in the encoding: the whole instruction
                        mask[lo + i] = 0
    # what lies between the instructions (literal pools, jump tables, padding) is not kept
    return data, mask


def _calls(program, f) -> list[tuple[int, str]]:
    out = []
    for blk in f.blocks.values():
        for a in blk.insns:
            insn = program.analysis.insns.get(a)
            if insn is None or insn.kind not in ("call", "jump", "cjump", "icall", "ijump"):
                continue
            for t in list(insn.targets) + list(insn.refs):
                if f.start <= t < f.end:
                    continue
                name = program.name_of(t)
                imp = next((i.name for i in program.binary.imports if i.slot == t), None)
                name = imp or name
                if name and not is_auto_name(name):
                    out.append((a - f.start, name.removeprefix("__imp_")))
                    break
    return sorted(set(out))


def make(programs, name: str = "", include=None) -> SignatureSet:
    """the signatures of the named functions of programs (include: a predicate on names)"""
    sigs = None
    for p in programs:
        key = processor_key(p.binary)
        if sigs is None:
            sigs = SignatureSet(key, name)
        elif sigs.processor != key:
            raise ValueError(f"{p.binary.path}: {key}, the others are {sigs.processor}")
        protos = p.prototypes()
        seen = set()
        for f in p.functions():
            fname = p.name_of(f.start)
            if is_auto_name(fname) or f.thunk_of or (include and not include(fname)):
                continue
            got = function_bytes(p, f)
            if got is None:
                continue
            data, mask = got
            if sum(mask) < MIN_FIXED:
                continue
            pattern = bytes(x if k else 0 for x, k in zip(data, mask))
            key2 = (fname, pattern, bytes(mask))
            if key2 in seen:
                continue
            seen.add(key2)
            sigs.signatures.append(Signature(fname, pattern, bytes(mask), _calls(p, f), protos.get(f.start), name))
    return sigs or SignatureSet("", name)


def _trim_padding(language: str, data: bytes, mask: bytearray) -> int:
    """the length of a function without the alignment padding after its last instruction"""
    if not language.startswith("x86"):
        n = len(data)
        while n >= 4 and data[n - 4:n] in (b"\0\0\0\0", b"\x1f\x20\x03\xd5", b"\xd5\x03\x20\x1f"):
            n -= 4
        return n
    import pypcode
    ctx = _contexts.get(language)
    if ctx is None:
        ctx = _contexts[language] = pypcode.Context(language)
    end = 0
    try:
        dx = ctx.disassemble(data, 0, 0, 0)
    except Exception:
        return len(data)
    pos = 0
    for ins in dx.instructions:
        pos = ins.addr.offset + ins.length
        m = ins.mnem.upper()
        if m.startswith("NOP") or m == "INT3" or data[ins.addr.offset:pos].strip(b"\0") == b"":
            continue
        end = pos
    if pos < len(data):                  # undecodable bytes (data): kept
        tail = data[pos:].rstrip(b"\xcc\x90\0")
        if tail:
            return len(data)
    return end or len(data)


_contexts: dict = {}


def make_from_objects(paths, name: str = "", include=None) -> SignatureSet:
    """the signatures of the functions of object files and static libraries (.o, .obj, .a, .lib): their
    relocations say which bytes the link changes"""
    from . import objfile
    sigs = None
    for path in paths:
        for f in objfile.functions(path):
            key = ":".join(f.language.split(":")[:3])
            if sigs is None:
                sigs = SignatureSet(key, name)
            elif key != sigs.processor:
                continue                      # another processor in the same archive: left out
            if include and not include(f.name):
                continue
            if ".cold" in f.name:             # a fragment GCC moved away from its function
                continue
            n = min(_trim_padding(f.language, f.data, f.mask), MAX_SIZE)
            if n < MIN_SIZE:
                continue
            mask = bytes(f.mask[:n])
            if sum(mask) < MIN_FIXED:
                continue
            pattern = bytes(x if k else 0 for x, k in zip(f.data[:n], mask))
            sigs.signatures.append(Signature(f.name, pattern, mask, [c for c in f.calls if c[0] < n], None, name))
    if sigs is None:
        return SignatureSet("", name)
    # the same function under several names (aliases) stays once per name; exact duplicates go
    seen = set()
    unique = []
    for s in sigs.signatures:
        k = (s.name, s.pattern, s.mask)
        if k not in seen:
            seen.add(k)
            unique.append(s)
    sigs.signatures = unique
    return sigs


def _preferred(names) -> str:
    """among aliases of one function, the name a reader expects (no leading underscores, then the shortest)"""
    return min(names, key=lambda n: (len(n) - len(n.lstrip("_")), len(n), n))


# ----------------------------------------------------------------------------------------------- applying ---

@dataclass
class Match:
    address: int
    signature: Signature
    confirmed: int = 0            # calls whose callee already had the expected name


def find(program, sigs: SignatureSet, passes: int = 4) -> dict[int, Match]:
    """the functions of program that signatures recognize (their names are not changed)"""
    if sigs.processor != processor_key(program.binary):
        raise ValueError(f"signatures for {sigs.processor}, the binary is {processor_key(program.binary)}")
    found: dict[int, Match] = {}
    names: dict[int, str] = {}           # what the earlier passes found
    for _ in range(passes):
        new = False
        for f in program.functions():
            if f.start in found or not is_auto_name(program.name_of(f.start)):
                continue
            size = min(max(f.end - f.start, MIN_SIZE), MAX_SIZE)
            data = program.binary.read(f.start, MAX_SIZE)
            if len(data) < MIN_SIZE:
                continue
            best: list[Match] = []
            for s in sigs.candidates(data):
                # a signature longer than the function can still match (the analysis may stop early)
                if s.size > len(data) or (s.size < size // 2 and s.size < MAX_SIZE) or not s.matches(data):
                    continue
                ok, confirmed = _check_calls(program, f.start, s, names)
                if not ok:
                    continue
                m = Match(f.start, s, confirmed)
                if not best or (m.confirmed, s.size) > (best[0].confirmed, best[0].signature.size):
                    best = [m]
                elif (m.confirmed, s.size) == (best[0].confirmed, best[0].signature.size):
                    best.append(m)
            if not best:
                continue
            names_ = {m.signature.name for m in best}
            same_code = len({(m.signature.pattern, m.signature.mask) for m in best}) == 1 and                 len({m.signature.library for m in best}) == 1
            if len(names_) == 1 or same_code:
                # one function, or one function under several names (aliases)
                chosen = _preferred(names_)
                found[f.start] = next(m for m in best if m.signature.name == chosen)
                names[f.start] = chosen
                new = True
        if not new:
            break
    # code no function covers (functions nothing calls, outside the exception tables): the signatures find
    # their starts too
    for a, m in _scan_gaps(program, sigs, names):
        found[a] = m
        names[a] = m.signature.name
    # functions the analysis took for the tail of another one (reached by a jump): a jump target where a
    # signature matches starts a function
    starts = set(program.analysis.functions)
    for target in sorted(program.analysis.xrefs_to):
        if target in starts or target in found or target not in program.analysis.insns:
            continue
        if not any(k == "jump" for _, k in program.analysis.xrefs_to[target]):
            continue
        data = program.binary.read(target, MAX_SIZE)
        m = _match_at(program, sigs, target, target + MAX_SIZE, data, names)
        if m is not None and m.signature.size >= 32:
            found[target] = m
            names[target] = m.signature.name
    return found


PADDING = (0xCC, 0x90, 0x00)


def _scan_gaps(program, sigs: SignatureSet, names: dict):
    b = program.binary
    covered = sorted(program.analysis.insns)
    import bisect
    for seg in b.segments:
        if not seg.execute or not seg.filesize:
            continue
        end = seg.start + min(seg.size, seg.filesize)
        data = b.read(seg.start, end - seg.start)
        pos = seg.start
        while pos < end:
            i = bisect.bisect_left(covered, pos)
            if i < len(covered) and covered[i] == pos:
                insn = program.analysis.insns[pos]
                pos += max(insn.size, 1)
                continue
            gap_end = covered[i] if i < len(covered) else end
            gap_end = min(gap_end, end)
            while pos < gap_end and data[pos - seg.start] in PADDING:
                pos += 1
            if pos >= gap_end:
                continue
            m = _match_at(program, sigs, pos, gap_end, data[pos - seg.start:pos - seg.start + MAX_SIZE], names)
            if m is not None:
                yield pos, m
                pos += m.signature.size
            else:
                pos = (pos | 0xF) + 1           # the next 16-byte boundary
            # the rest of the gap continues the loop


def _match_at(program, sigs, address, limit, data, names) -> Match | None:
    best = []
    for s in sigs.candidates(data):
        if s.size > len(data) or address + s.size > limit + 16 or not s.matches(data):
            continue
        ok, confirmed = _check_calls_raw(program, address, s, names)
        if not ok:
            continue
        m = Match(address, s, confirmed)
        if not best or (confirmed, s.size) > (best[0].confirmed, best[0].signature.size):
            best = [m]
        elif (confirmed, s.size) == (best[0].confirmed, best[0].signature.size):
            best.append(m)
    if not best:
        return None
    if len({m.signature.name for m in best}) == 1 or             (len({(m.signature.pattern, m.signature.mask) for m in best}) == 1 and
             len({m.signature.library for m in best}) == 1):
        chosen = _preferred({m.signature.name for m in best})
        return next(m for m in best if m.signature.name == chosen)
    return None


def _check_calls_raw(program, start: int, s: Signature, found: dict[int, str]) -> tuple[bool, int]:
    """_check_calls for code not yet analyzed: the instructions are decoded where the signature says"""
    confirmed = 0
    for off, callee in s.calls:
        insn = program.proc.decode(start + off)
        if insn is None:
            return False, 0
        known = None
        for t in list(insn.targets) + list(insn.refs):
            imp = next((i.name for i in program.binary.imports if i.slot == t), None)
            n = imp or found.get(t) or program.name_of(t)
            if n and not is_auto_name(n):
                known = n.removeprefix("__imp_")
                break
        if known is None:
            continue
        if known != callee and known.split("@")[0] != callee.split("@")[0]:
            return False, 0
        confirmed += 1
    return True, confirmed


def _check_calls(program, start: int, s: Signature, found: dict[int, str]) -> tuple[bool, int]:
    """whether the calls of the function agree with the signature's: (no contradiction, calls confirmed)"""
    confirmed = 0
    for off, callee in s.calls:
        insn = program.analysis.insns.get(start + off) or program.proc.decode(start + off)
        if insn is None:
            return False, 0
        targets = list(insn.targets) + list(insn.refs)
        if not targets:
            continue
        known = None
        for t in targets:
            imp = next((i.name for i in program.binary.imports if i.slot == t), None)
            n = imp or found.get(t) or program.name_of(t)
            if n and not is_auto_name(n):
                known = n.removeprefix("__imp_")
                break
        if known is None:
            continue
        if known != callee and known.split("@")[0] != callee.split("@")[0]:
            return False, 0
        confirmed += 1
    return True, confirmed

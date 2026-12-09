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

import base64
import gzip
import json
import os
import zlib
import re
from dataclasses import dataclass, field

FORMAT = "sextant-signatures"
VERSION = 1
MAX_SIZE = 4096            # bytes of a function kept in its signature
MIN_SIZE = 12              # shorter functions are too common to recognize
MIN_FIXED = 10             # unmasked bytes a signature needs
KEY = 4                    # bytes in a row that index the signatures
ANCHOR_SPAN = 48           # among the first bytes of the signature

_AUTO = re.compile(r"^(sub|loc|unk|off|byte|word|dword|qword|nullsub|j|FUN|DAT|LAB|thunk)_[0-9a-fA-F]+$")


def is_auto_name(name: str | None) -> bool:
    return not name or bool(_AUTO.match(name))


_MASK_TABLE = bytes(0 if c == ord(".") else 1 for c in range(256))


@dataclass
class Signature:
    name: str
    pattern: bytes                    # the function's bytes (masked ones are 0)
    mask: bytes                       # 1 where the byte is significant
    calls: list[tuple[int, str]] = field(default_factory=list)   # (offset of the call, name of the callee)
    decl: str | None = None           # its C prototype, when the source project had one
    library: str = ""
    alias: str = ""                   # signatures of one function under several names share it
    refs: list[tuple[int, str]] = field(default_factory=list)    # (offset, vtable the code there names)
    shape: bytes = b""                # the instructions' mnemonics, 2 bytes each (for similar code)

    @property
    def size(self):
        return len(self.pattern)

    @property
    def fixed(self):
        f = self.__dict__.get("_fixed")
        if f is None:
            f = self.__dict__["_fixed"] = sum(self.mask)
        return f

    def matches(self, data: bytes) -> bool:
        """whether data starts with the signature's bytes (the masked ones aside): one comparison of big
        integers"""
        prep = self.__dict__.get("_ints")
        if prep is None:
            n = len(self.pattern)
            m = int.from_bytes(bytes(0xFF if k else 0 for k in self.mask), "big")
            prep = self.__dict__["_ints"] = (n, m, int.from_bytes(self.pattern, "big") & m)
        n, m, p = prep
        if len(data) < n:
            return False
        return int.from_bytes(data[:n], "big") & m == p

    def anchor(self) -> int:
        """where the signature's first four fixed bytes in a row are (in its first 64 bytes), -1 if none"""
        mask = self.mask
        run = 0
        for i in range(min(len(mask), 64)):
            run = run + 1 if mask[i] else 0
            if run == KEY:
                return i - KEY + 1
        return -1

    # ------------------------------------------------------------------------------------- encoding ---
    def to_json(self) -> dict:
        text = "".join(f"{b:02x}" if k else ".." for b, k in zip(self.pattern, self.mask))
        out = {"name": self.name, "bytes": text}
        if self.calls:
            out["calls"] = [[o, n] for o, n in self.calls]
        if self.decl:
            out["decl"] = self.decl
        if self.alias:
            out["alias"] = self.alias
        if self.refs:
            out["refs"] = [[o, n] for o, n in self.refs]
        if self.shape:
            out["shape"] = base64.b64encode(self.shape).decode("ascii")
        return out

    @classmethod
    def from_json(cls, d: dict, library: str = "") -> "Signature":
        text = d["bytes"]
        pattern = bytes.fromhex(text.replace("..", "00"))
        mask = text.encode("ascii")[0::2].translate(_MASK_TABLE)
        return cls(d["name"], pattern, mask, [(o, n) for o, n in d.get("calls", [])], d.get("decl"),
                   library, d.get("alias", ""), [(o, n) for o, n in d.get("refs", [])],
                   base64.b64decode(d["shape"]) if "shape" in d else b"")


class SignatureSet:
    def __init__(self, processor: str, name: str = "", signatures: list[Signature] | None = None):
        self.processor = processor            # "x86:LE:64": processor, endianness, size (variant left out)
        self.name = name
        self.signatures: list[Signature] = signatures or []
        self._index = None
        self._grams = None

    def __len__(self):
        return len(self.signatures)

    def save(self, path: str, compression: str = "xz"):
        """write the set (compression: "xz", smaller, or "gzip"; both read back)"""
        data = {"format": FORMAT, "version": VERSION, "name": self.name, "processor": self.processor,
                "signatures": [s.to_json() for s in self.signatures]}
        text = json.dumps(data, separators=(",", ":")).encode("utf-8")
        if compression == "xz":
            import lzma
            raw = lzma.compress(text, preset=9 | lzma.PRESET_EXTREME)
        else:
            raw = gzip.compress(text, 9)
        with open(path, "wb") as f:
            f.write(raw)

    @classmethod
    def load(cls, path: str) -> "SignatureSet":
        with open(path, "rb") as f:
            raw = f.read()
        if raw[:6] == b"\xfd7zXZ\x00":
            import lzma
            raw = lzma.decompress(raw)
        elif raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        data = json.loads(raw)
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
        """the signatures data may start with: those whose first fixed four bytes in a row are in data at the
        same place"""
        if self._index is None:
            # each signature under its rarest run of four fixed bytes among its first ones (functions often
            # start alike: endbr64, the same prologue)
            places = []
            freq: dict[tuple, int] = {}
            for sig in self.signatures:
                mask, pat = sig.mask, sig.pattern
                cand = [(k, pat[k:k + KEY]) for k in range(0, min(len(mask), ANCHOR_SPAN) - KEY + 1)
                        if mask[k] and mask[k + 1] and mask[k + 2] and mask[k + 3]]
                places.append(cand)
                for c in cand:
                    freq[c] = freq.get(c, 0) + 1
            by_anchor: dict[int, dict[bytes, list]] = {}
            rest = []
            for sig, cand in zip(self.signatures, places):
                if not cand:
                    rest.append(sig)
                    continue
                k, gram = min(cand, key=lambda c: (freq[c], c[0]))
                by_anchor.setdefault(k, {}).setdefault(gram, []).append(sig)
            self._index = (sorted(by_anchor.items()), rest)
        out = []
        for k, table in self._index[0]:
            hit = table.get(data[k:k + KEY])
            if hit:
                out += hit
        return out + self._index[1] if self._index[1] else out

    def similar(self, shape: bytes, limit: int = 12) -> list[tuple[float, Signature]]:
        """the signatures whose code looks like a function's (its mnemonics, see shape_of): (ratio, signature),
        best first"""
        import difflib
        if len(shape) < 2 * MIN_SHAPE:
            return []
        if self._grams is None:
            self._grams = {}
            for i, sig in enumerate(self.signatures):
                if len(sig.shape) >= 2 * MIN_SHAPE:
                    for g in _sampled_grams(sig.shape):
                        self._grams.setdefault(g, []).append(i)
        grams = _sampled_grams(shape)
        if not grams:
            return []
        votes: dict[int, int] = {}
        for g in grams:
            for i in self._grams.get(g, ()):
                votes[i] = votes.get(i, 0) + 1
        need = max(2, int(len(grams) * 0.3))
        # a wide pool: a family of look-alikes (the printf functions) can fill a narrow one with its weaker
        # members, leaving out the best and making a weaker one look unique
        ranked = sorted((v, i) for i, v in votes.items() if v >= need)[-24 * limit:]
        a = _tokens(shape)[:600]
        out = []
        for _, i in ranked:
            sig = self.signatures[i]
            b = _tokens(sig.shape)[:600]
            if not 0.75 <= len(a) / len(b) <= 1.33:
                continue
            m = difflib.SequenceMatcher(None, a, b, autojunk=False)
            if m.quick_ratio() < SIMILAR:
                continue
            out.append((m.ratio(), sig))
        out.sort(key=lambda x: -x[0])
        return out[:limit]


MIN_SHAPE = 20          # instructions a function needs to be recognized by its look alone
SIMILAR = 0.80          # how alike: the share of instructions in common, in order


def _tokens(shape: bytes) -> list[int]:
    return [int.from_bytes(shape[i:i + 2], "little") for i in range(0, len(shape) - 1, 2)]


def _sampled_grams(shape: bytes) -> set[int]:
    """runs of four mnemonics (8 bytes of the shape), a quarter of them: the same quarter for every function and
    every run (CRC-32, not Python's hash of bytes, which changes from one process to the next: the functions
    found by their look would too)"""
    out = set()
    crc = zlib.crc32
    for i in range(0, len(shape) - 7, 2):
        h = crc(shape[i:i + 8])
        if not h & 3:
            out.add(h)
    return out


def mnemonic_token(mnemonic: str) -> int:
    return zlib.crc32(mnemonic.lower().encode()) & 0xFFFF


def shape_of(mnemonics) -> bytes:
    return b"".join(mnemonic_token(m).to_bytes(2, "little") for m in mnemonics)


def bundled_dir() -> str:
    """where the signature pack is: next to the program (installer), in the package (release archive), or
    in the user's folder (downloaded by `sextant sigupdate`) — the first that holds one"""
    for d in bundled_dirs():
        if os.path.exists(os.path.join(d, "index.json")):
            return d
    return bundled_dirs()[-1]


def bundled_dirs() -> list[str]:
    import sys
    from . import msvc
    out = []
    if getattr(sys, "frozen", False):
        out.append(os.path.join(os.path.dirname(sys.executable), "sigs"))
    out.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "sigs"))
    out.append(os.path.join(os.path.dirname(msvc.cache_dir()), "pack"))
    return out


PACK_REPOSITORY = "EGKrb/sextant"
PACK_TAG_PREFIX = "signatures-"


def download_pack(progress=None, folder: str | None = None) -> str:
    """download the latest signature pack published with Sextant's releases into the user's folder; returns
    the folder"""
    import io
    import shutil
    import urllib.request
    import zipfile
    from . import msvc
    folder = folder or os.path.join(os.path.dirname(msvc.cache_dir()), "pack")
    headers = {"User-Agent": "sextant", "Accept": "application/vnd.github+json"}
    req = urllib.request.Request(f"https://api.github.com/repos/{PACK_REPOSITORY}/releases?per_page=50",
                                 headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        releases = json.load(r)
    packs = [r for r in releases if r.get("tag_name", "").startswith(PACK_TAG_PREFIX)]
    if not packs:
        raise RuntimeError("no signature pack published")
    release = max(packs, key=lambda r: r["tag_name"])
    asset = next(a for a in release["assets"] if a["name"].endswith(".zip"))
    if progress:
        progress(f"downloading {asset['name']} ({asset['size'] // (1 << 20)} MB)...")
    req = urllib.request.Request(asset["browser_download_url"], headers={"User-Agent": "sextant"})
    with urllib.request.urlopen(req, timeout=600) as r:
        data = r.read()
    tmp = folder + ".new"
    shutil.rmtree(tmp, ignore_errors=True)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for member in z.namelist():
            name = os.path.basename(member)
            if name and (name.endswith(".sxsig") or name in ("index.json", "SOURCES.md")):
                os.makedirs(tmp, exist_ok=True)
                with open(os.path.join(tmp, name), "wb") as f:
                    f.write(z.read(member))
    os.makedirs(folder, exist_ok=True)
    for name in os.listdir(folder):
        if name.endswith(".sxsig") or name in ("index.json", "SOURCES.md"):
            os.remove(os.path.join(folder, name))
    for name in os.listdir(tmp):
        os.replace(os.path.join(tmp, name), os.path.join(folder, name))
    shutil.rmtree(tmp, ignore_errors=True)
    if progress:
        progress(f"signature pack {release['tag_name']} in {folder}")
    return folder


def toolchains(binary) -> set[str] | None:
    """what built a binary, as far as its file tells: "msvc" (Microsoft's linker leaves its "Rich" header),
    "clang64" / "ucrt64" / "mingw64" / "mingw32" (MinGW: GCC keeps .eh_frame, the C runtime is the UCRT or
    msvcrt.dll); None when nothing tells"""
    if binary.format != "PE":
        return None
    data = binary.data
    lfanew = int.from_bytes(data[0x3C:0x40], "little") if len(data) > 0x40 else 0
    if 0x40 < lfanew < 0x1000 and b"Rich" in data[0x80:lfanew]:
        return {"msvc"}
    libs = {(i.library or "").lower() for i in binary.imports}
    ucrt = any(l.startswith("api-ms-win-crt-") or l == "ucrtbase.dll" for l in libs)
    msvcrt = "msvcrt.dll" in libs
    gcc = any(s.name == ".eh_frame" for s in binary.segments) or         any(l.startswith(("libgcc_s", "libstdc++")) for l in libs)
    clang = any(l.startswith(("libc++", "libunwind")) for l in libs)
    if binary.bits == 32:
        return {"mingw32"}
    out = set()
    if gcc or not clang:
        out |= {"ucrt64"} if ucrt and not msvcrt else {"mingw64"} if msvcrt and not ucrt else {"ucrt64", "mingw64"}
    if clang or not gcc:
        if not msvcrt or ucrt:
            out.add("clang64")
    return out or None


def bundled(binary=None, all_toolchains: bool = False) -> list[dict]:
    """the signature files shipped with Sextant ({"name", "path", "description", ...}) and those made here
    (Visual C++); with a binary, those of its processor and platform, and of the toolchain that built it when
    the file tells (all_toolchains: every one)"""
    import os
    from . import msvc
    entries = []
    for folder in (bundled_dir(), msvc.cache_dir()):          # shipped, then made on this machine
        try:
            with open(os.path.join(folder, "index.json"), encoding="utf-8") as f:
                for name, info in json.load(f).items():
                    if folder == msvc.cache_dir():
                        info.setdefault("toolchain", "msvc")       # (indexes made before it was recorded)
                    entries.append((folder, name, info))
        except (OSError, ValueError):
            continue
    out = []
    for folder, name, info in sorted(entries, key=lambda e: e[1]):
        path = os.path.join(folder, name + ".sxsig")
        if not os.path.exists(path):
            continue
        if binary is not None:
            if info.get("processor") != processor_key(binary):
                continue
            platform = "windows" if binary.format == "PE" else "linux" if binary.format == "ELF" else None
            if info.get("platform") and platform and info["platform"] != platform:
                continue
            if not all_toolchains:
                built = toolchains(binary)
                made_by = info.get("toolchain")
                made_by = {made_by} if isinstance(made_by, str) else set(made_by or ())
                if built and made_by and not (made_by & built):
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
            if insn is None or a >= end or a < start:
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
            sigs.signatures.append(Signature(fname, pattern, bytes(mask), _calls(p, f), protos.get(f.start), name,
                                             shape=program_shape(p, f)))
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


def _object_shape(language: str, data: bytes) -> bytes:
    """the mnemonics of a function's bytes, decoded in order"""
    import pypcode
    ctx = _contexts.get(language)
    if ctx is None:
        ctx = _contexts[language] = pypcode.Context(language)
    try:
        dx = ctx.disassemble(data, 0, 0, 0)
    except Exception:
        return b""
    return shape_of(i.mnem for i in dx.instructions)


def program_shape(program, f) -> bytes:
    """the mnemonics of a function of a program, in address order"""
    insns = sorted(a for blk in f.blocks.values() for a in blk.insns)
    return shape_of(program.analysis.insns[a].mnemonic for a in insns if a in program.analysis.insns)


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
            sig = Signature(f.name, pattern, mask, [c for c in f.calls if c[0] < n], None, name,
                            refs=[r for r in f.refs if r[0] < n], shape=_object_shape(f.language, f.data[:n]))
            sig.origin = (path,) + tuple(f.origin)
            sigs.signatures.append(sig)
    if sigs is None:
        return SignatureSet("", name)
    # names of one function (same object, section and offset) are aliases
    import hashlib
    groups: dict = {}
    for s in sigs.signatures:
        groups.setdefault(getattr(s, "origin", None), []).append(s)
    for origin, group in groups.items():
        if origin and len({s.name for s in group}) > 1:
            tag = hashlib.sha1(repr(origin).encode()).hexdigest()[:12]
            for s in group:
                s.alias = tag
    # exact duplicates go (the same code calling other functions is another signature)
    seen = set()
    unique = []
    for s in sigs.signatures:
        k = (s.name, s.pattern, s.mask, tuple(s.calls), tuple(s.refs))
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
    similar: float = 0.0          # not the same bytes but code that looks alike: how much (0.85 to 1)


def find(program, sigs: SignatureSet, passes: int = 4, similar: bool = True) -> dict[int, Match]:
    """the functions of program that signatures recognize (their names are not changed); with similar, the
    functions whose code looks like a signature's (another version or build of the library) too"""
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
                # a signature much shorter than the function must be distinctive (the analysis may also have
                # joined several functions)
                if s.size > len(data) or (s.size < size // 2 and s.size < MAX_SIZE and s.fixed < 24) or                         not s.matches(data):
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
            same_code = len({m.signature.alias for m in best}) == 1 and best[0].signature.alias != ""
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
    if similar:
        for a, m in _find_similar(program, sigs, found, names).items():
            found[a] = m
            names[a] = m.signature.name
    return found


def _find_similar(program, sigs: SignatureSet, found: dict, names: dict) -> dict[int, Match]:
    """functions no signature matches byte for byte whose code looks like one signature's only"""
    taken = set(names.values())
    out = {}
    for f in program.functions():
        if f.start in found or not is_auto_name(program.name_of(f.start)):
            continue
        shape = program_shape(program, f)
        cands = [(r, s) for r, s in sigs.similar(shape) if r >= SIMILAR]
        if not cands or cands[0][1].name in taken:
            continue
        best_ratio, best = cands[0]
        # one candidate only (names given elsewhere count too): look-alike siblings (floor and ceil, narrow and
        # wide versions) are left alone
        rivals = [s for r, s in cands[1:] if s.name != best.name and not (s.alias and s.alias == best.alias)]
        if rivals:
            continue
        # the functions it calls, where they are known, must be the signature's
        known = set()
        for blk in f.blocks.values():
            for a in blk.insns:
                insn = program.analysis.insns.get(a)
                if insn is not None and insn.kind in ("call", "icall"):
                    n = _callee_name(program, list(insn.targets) + list(insn.refs), names, "")
                    if n:
                        known.add(n.split("@")[0])
        expected = {c.split("@")[0] for _, c in best.calls}
        if known and expected and not (known & expected) and len(known) >= 2:
            continue
        out[f.start] = Match(f.start, best, len(known & expected), best_ratio)
        taken.add(best.name)
    return out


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
                # the next place a function may start: after alignment padding or a return, or at a 16-byte
                # boundary (compilers that align functions)
                nxt = (pos | 0xF) + 1
                j = pos + 1
                while j < min(gap_end, nxt):
                    prev = data[j - 1 - seg.start]
                    if (prev in PADDING or prev == 0xC3) and data[j - seg.start] not in PADDING:
                        break
                    j += 1
                pos = min(j, nxt)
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
    if len({m.signature.name for m in best}) == 1 or             (len({m.signature.alias for m in best}) == 1 and best[0].signature.alias != ""):
        chosen = _preferred({m.signature.name for m in best})
        return next(m for m in best if m.signature.name == chosen)
    return None


def _check_calls_raw(program, start: int, s: Signature, found: dict[int, str]) -> tuple[bool, int]:
    """_check_calls for code not yet analyzed: the instructions are decoded where the signature says"""
    ok, confirmed = _check_refs(program, start, s)
    if not ok:
        return False, 0
    for off, callee in s.calls:
        insn = program.proc.decode(start + off)
        if insn is None:
            return False, 0
        known = None
        known = _callee_name(program, list(insn.targets) + list(insn.refs), found, callee)
        if known is None:
            continue
        if known != callee and known.split("@")[0] != callee.split("@")[0]:
            return False, 0
        confirmed += 1
    return True, confirmed


def _callee_name(program, targets, found: dict[int, str], expected: str) -> str | None:
    """the name of what an instruction calls, when it is known (a function that only jumps to an import has
    that import's name, but may be a library's wrapper with a name of its own: it neither confirms nor
    contradicts, unless the name is the one expected)"""
    for t in targets:
        imp = next((i.name for i in program.binary.imports if i.slot == t), None)
        if imp:
            return imp.removeprefix("__imp_")
        if t in found:
            return found[t]
        f = program.analysis.functions.get(t)
        n = program.name_of(t)
        if f is not None and f.thunk_of and n == f.thunk_of and t not in program.user_names():
            return n if n == expected else None
        if n and not is_auto_name(n):
            return n.removeprefix("__imp_")
    return None


def _check_refs(program, start: int, s: Signature) -> tuple[bool, int]:
    """whether the virtual function tables the code names (known from the run-time type information) are the
    signature's"""
    confirmed = 0
    for off, expected in s.refs:
        insn = None
        for a in range(start + off, start + off - 16, -1):
            i = program.analysis.insns.get(a) or program.proc.decode(a)
            if i is not None and a + (i.length or i.size) > start + off:
                insn = i
                break
        if insn is None:
            continue
        for r in insn.refs:
            n = program.name_of(r)
            if n and n.startswith(("??_7", "_ZTV")):
                if n.split("@_")[0] != expected and n != expected:
                    return False, 0
                confirmed += 1
    return True, confirmed


def _check_calls(program, start: int, s: Signature, found: dict[int, str]) -> tuple[bool, int]:
    """whether the calls of the function agree with the signature's: (no contradiction, calls confirmed)"""
    ok, confirmed = _check_refs(program, start, s)
    if not ok:
        return False, 0
    for off, callee in s.calls:
        insn = program.analysis.insns.get(start + off) or program.proc.decode(start + off)
        if insn is None:
            return False, 0
        targets = list(insn.targets) + list(insn.refs)
        if not targets:
            continue
        known = _callee_name(program, targets, found, callee)
        if known is None:
            continue
        if known != callee and known.split("@")[0] != callee.split("@")[0]:
            return False, 0
        confirmed += 1
    return True, confirmed

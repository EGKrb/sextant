"""Loading a binary into Sextant's model: its segments as mapped in memory, entry points, symbols, imports and
exports, and the processor (a Ghidra language id and compiler spec, for disassembly and decompilation).

PE, ELF and Mach-O through LIEF; anything else as a raw image at a given base for a given language.
"""
from __future__ import annotations

import bisect
import os
from dataclasses import dataclass, field

import lief

lief.logging.disable()


@dataclass
class Segment:
    name: str
    start: int
    size: int
    offset: int          # file offset of its bytes
    filesize: int        # bytes read from the file (the rest is zero)
    read: bool = True
    write: bool = False
    execute: bool = False

    @property
    def end(self):
        return self.start + self.size


@dataclass
class Import:
    slot: int            # address of the pointer the loader fills (IAT, GOT, Mach-O symbol pointer)
    name: str
    library: str = ""


@dataclass
class Binary:
    path: str
    format: str                      # PE, ELF, MACHO, RAW
    language: str                    # Ghidra language id: x86:LE:64:default
    compiler: str                    # Ghidra compiler spec id: windows, gcc, default
    base: int = 0
    entries: list[tuple[int, str]] = field(default_factory=list)   # (address, name)
    segments: list[Segment] = field(default_factory=list)
    symbols: dict[int, str] = field(default_factory=dict)          # functions and globals with a name
    sizes: dict[int, int] = field(default_factory=dict)            # the size of a symbol, when the file gives it
    constant: list[tuple[int, int]] = field(default_factory=list)  # writable ranges fixed once loaded (start, size)
    local_entries: dict[int, int] = field(default_factory=dict)    # PowerPC64 ELFv2: local entry -> the function
    pic_base: int | None = None      # i386 ELF: the address EBX holds in position-independent code (the GOT)
    functions: set[int] = field(default_factory=set)               # addresses known to start a function
    imports: list[Import] = field(default_factory=list)
    exports: dict[int, str] = field(default_factory=dict)
    thumb: set[int] = field(default_factory=set)     # ARM functions in Thumb mode
    data: bytes = b""

    def __post_init__(self):
        self._starts = []

    def finish(self):
        self.segments.sort(key=lambda s: s.start)
        self._starts = [s.start for s in self.segments]

    @property
    def bits(self) -> int:
        return int(self.language.split(":")[2])

    @property
    def big_endian(self) -> bool:
        return self.language.split(":")[1] == "BE"

    @property
    def processor(self) -> str:
        return self.language.split(":")[0]

    def segment_at(self, address: int) -> Segment | None:
        i = bisect.bisect_right(self._starts, address) - 1
        if i >= 0 and self.segments[i].start <= address < self.segments[i].end:
            return self.segments[i]
        return None

    def is_mapped(self, address: int) -> bool:
        return self.segment_at(address) is not None

    def is_code(self, address: int) -> bool:
        s = self.segment_at(address)
        return bool(s and s.execute)

    def read(self, address: int, size: int) -> bytes:
        """size bytes at address (zeros where nothing is mapped or past the file's bytes)"""
        out = bytearray(size)
        end = address + size
        i = max(0, bisect.bisect_right(self._starts, address) - 1)
        for s in self.segments[i:]:
            if s.start >= end:
                break
            lo, hi = max(address, s.start), min(end, s.start + min(s.size, s.filesize))
            if lo < hi:
                o = s.offset + (lo - s.start)
                out[lo - address:hi - address] = self.data[o:o + (hi - lo)]
        return bytes(out)

    def read_pointer(self, address: int) -> int:
        n = self.bits // 8
        return int.from_bytes(self.read(address, n), "big" if self.big_endian else "little")


# ------------------------------------------------------------------------------------------- languages ---

def compilers(language: str) -> list[str]:
    """the compiler spec ids of a Ghidra language (from its .ldefs)"""
    import pypcode
    for arch in pypcode.Arch.enumerate():
        for lang in arch.languages:
            if lang.id == language:
                return [cid for cid, _ in lang.cspecs]
    return []


def languages() -> list[str]:
    import pypcode
    return sorted(lang.id for arch in pypcode.Arch.enumerate() for lang in arch.languages)


def pick_compiler(language: str, preferred: tuple[str, ...]) -> str:
    ids = compilers(language)
    for p in preferred:
        if p in ids:
            return p
    return ids[0] if ids else "default"


# --------------------------------------------------------------------------------------------------- PE ---

def _load_pe(path: str, b: lief.PE.Binary, data: bytes) -> Binary:
    machine = b.header.machine
    M = lief.PE.Header.MACHINE_TYPES
    language = {M.I386: "x86:LE:32:default", M.AMD64: "x86:LE:64:default", M.ARM64: "AARCH64:LE:64:v8A",
                M.ARMNT: "ARM:LE:32:v8T", M.ARM: "ARM:LE:32:v8"}.get(machine)
    if not language:
        raise ValueError(f"PE machine {machine} is not supported")
    base = b.optional_header.imagebase
    out = Binary(path, "PE", language, pick_compiler(language, ("windows", "default")), base=base, data=data)
    C = lief.PE.Section.CHARACTERISTICS
    headers = min([s.pointerto_raw_data for s in b.sections if s.pointerto_raw_data] or [0x400])
    out.segments.append(Segment("HEADER", base, max(0x1000, headers), 0, min(headers, len(data)), True, False, False))
    for s in b.sections:
        size = max(s.virtual_size, s.sizeof_raw_data)
        out.segments.append(Segment(s.name or "section", base + s.virtual_address, size, s.pointerto_raw_data,
                                    min(s.sizeof_raw_data, s.virtual_size or s.sizeof_raw_data),
                                    s.has_characteristic(C.MEM_READ), s.has_characteristic(C.MEM_WRITE),
                                    s.has_characteristic(C.MEM_EXECUTE) or s.has_characteristic(C.CNT_CODE)))
    out.entries.append((base + b.optional_header.addressof_entrypoint, "start"))
    for imp in b.imports:
        for e in imp.entries:
            name = e.name if not e.is_ordinal else f"{imp.name.rsplit('.', 1)[0]}_Ordinal_{e.ordinal}"
            out.imports.append(Import(base + e.iat_address, name, imp.name))
    if b.has_exports:
        for e in b.get_export().entries:
            if e.address and not e.is_extern:
                a = base + e.address
                out.exports[a] = e.name or f"Ordinal_{e.ordinal}"
                out.functions.add(a)
    # the exception directory (.pdata): the start of every non-leaf x64 / ARM64 function
    try:
        d = b.data_directory(lief.PE.DataDirectory.TYPES.EXCEPTION_TABLE)
        if d.rva and d.size and machine in (M.AMD64, M.ARM64):
            out.finish()
            raw = out.read(base + d.rva, d.size)
            step = 12 if machine == M.AMD64 else 8
            for i in range(0, len(raw) - step + 1, step):
                rva = int.from_bytes(raw[i:i + 4], "little")
                if rva:
                    out.functions.add(base + rva)
    except Exception:
        pass
    for tls in ([b.tls] if b.has_tls else []):
        for i, cb in enumerate(tls.callbacks):
            out.entries.append((cb, f"TlsCallback_{i}"))
    # the COFF symbol table (kept by MinGW and clang unless stripped)
    try:
        sections = list(b.sections)
        for sym in b.symbols:
            idx = sym.section_idx
            if idx <= 0 or idx > len(sections) or not sym.name or sym.name.startswith("."):
                continue
            sec = sections[idx - 1]
            a = base + sec.virtual_address + sym.value
            name = sym.name
            if machine == M.I386 and name.startswith("_") and not name.startswith("__"):
                name = name[1:].split("@")[0]
            if sym.is_function or (sec.has_characteristic(C.CNT_CODE) and sym.is_external):
                out.functions.add(a)
                out.symbols.setdefault(a, name)
            elif sym.is_external:
                out.symbols.setdefault(a, name)
    except Exception:
        pass
    return out


# -------------------------------------------------------------------------------------------------- ELF ---

def _elf_language(b: lief.ELF.Binary) -> tuple[str, tuple[str, ...]]:
    A = lief.ELF.ARCH
    h = b.header
    bits64 = h.identity_class == lief.ELF.Header.CLASS.ELF64
    big = h.identity_data == lief.ELF.Header.ELF_DATA.MSB
    e = "BE" if big else "LE"
    m = h.machine_type
    if m == A.I386:
        return "x86:LE:32:default", ("gcc", "default")
    if m == A.X86_64:
        return "x86:LE:64:default", ("gcc", "default")
    if m == A.ARM:
        return f"ARM:{e}:32:v8", ("default",)
    if m == A.AARCH64:
        return f"AARCH64:{e}:64:v8A", ("default",)
    if m == A.MIPS:
        return (f"MIPS:{e}:64:default" if bits64 else f"MIPS:{e}:32:default"), ("default",)
    if m == A.PPC:
        return f"PowerPC:{e}:32:default", ("default",)
    if m == A.PPC64:
        return f"PowerPC:{e}:64:default", ("default",)
    if m == A.RISCV:
        return ("RISCV:LE:64:default" if bits64 else "RISCV:LE:32:default"), ("gcc", "default")
    if m == A.SPARCV9 or m == A.SPARC:
        return ("sparc:BE:64:default" if bits64 else "sparc:BE:32:default"), ("default",)
    raise ValueError(f"ELF machine {m} is not supported")


def _load_elf(path: str, b: lief.ELF.Binary, data: bytes, base: int | None) -> Binary:
    language, preferred = _elf_language(b)
    # a position-independent image (ET_DYN) starts at 0: put it at the base given, or at Ghidra's usual 0x100000
    shift = 0
    if b.header.file_type == lief.ELF.Header.FILE_TYPE.DYN and b.imagebase == 0:
        shift = base if base is not None else 0x100000
    out = Binary(path, "ELF", language, pick_compiler(language, preferred), base=b.imagebase + shift, data=data)
    F = lief.ELF.Segment.FLAGS
    loads = [s for s in b.segments if s.type == lief.ELF.Segment.TYPE.LOAD]
    if loads:
        for s in loads:
            flags = s.flags
            out.segments.append(Segment(f"LOAD_{s.virtual_address + shift:x}", s.virtual_address + shift,
                                        s.virtual_size, s.file_offset, s.physical_size, bool(flags & F.R),
                                        bool(flags & F.W), bool(flags & F.X)))
    else:   # a relocatable object: its allocated sections
        SF = lief.ELF.Section.FLAGS
        for s in b.sections:
            if s.has(SF.ALLOC) and s.size:
                out.segments.append(Segment(s.name, s.virtual_address + shift, s.size, s.offset,
                                            0 if s.type == lief.ELF.Section.TYPE.NOBITS else s.size,
                                            True, s.has(SF.WRITE), s.has(SF.EXECINSTR)))
    if b.entrypoint:
        e = b.entrypoint + shift
        if language.startswith("ARM") and e & 1:
            out.thumb.add(e & ~1)
        out.entries.append((e & ~1 if language.startswith("ARM") else e, "_start"))
    for sym in list(b.symtab_symbols) + list(b.dynamic_symbols):
        if not sym.name or sym.value == 0 or sym.shndx == 0:
            continue
        a = sym.value + shift
        if sym.type == lief.ELF.Symbol.TYPE.FUNC:
            # ARM: the low bit of a Thumb function's address
            if language.startswith("ARM"):
                if a & 1:
                    out.thumb.add(a & ~1)
                a &= ~1
            out.functions.add(a)
            out.symbols[a] = sym.name
            # PowerPC64 ELFv2: callers in the same module enter after the two instructions that set the TOC
            v = (sym.other >> 5) & 7
            if language.startswith("PowerPC") and ":64:" in language and v >= 2:
                local = a + (((1 << v) >> 2) << 2)
                out.local_entries[local] = a
                out.symbols.setdefault(local, sym.name + "@local")
        elif sym.type == lief.ELF.Symbol.TYPE.OBJECT:
            out.symbols[a] = sym.name
            if sym.size:
                out.sizes[a] = sym.size
        if sym.exported and sym.type == lief.ELF.Symbol.TYPE.FUNC:
            out.exports[a] = sym.name
    # read-only once relocated: the RELRO range, the GOT (MIPS has no RELRO), PowerPC64's TOC
    for seg in b.segments:
        if seg.type == lief.ELF.Segment.TYPE.GNU_RELRO and seg.virtual_size:
            out.constant.append((seg.virtual_address + shift, seg.virtual_size))
    for s in b.sections:
        if s.name in (".got", ".got2", ".toc", ".data.rel.ro") and s.size and s.virtual_address:
            out.constant.append((s.virtual_address + shift, s.size))
    if language.startswith("x86:LE:32"):
        got = next((s for s in b.sections if s.name == ".got.plt"), None) or             next((s for s in b.sections if s.name == ".got"), None)
        if got is not None and got.virtual_address:
            out.pic_base = got.virtual_address + shift
    for r in b.relocations:
        if r.has_symbol and r.symbol.name and r.address and r.symbol.shndx == 0:
            out.imports.append(Import(r.address + shift, r.symbol.name, ""))
    return out


# ----------------------------------------------------------------------------------------------- Mach-O ---

def _macho_name(name: str) -> str:
    """the C name of a Mach-O symbol (the linker adds an underscore)"""
    return name[1:] if name.startswith("_") else name


def _load_macho(path: str, b: lief.MachO.Binary, data: bytes) -> Binary:
    C = lief.MachO.Header.CPU_TYPE
    cpu = b.header.cpu_type
    if cpu == C.X86_64:
        language, preferred = "x86:LE:64:default", ("gcc", "clang", "default")
    elif cpu == C.X86:
        language, preferred = "x86:LE:32:default", ("gcc", "default")
    elif cpu == C.ARM64:
        language, preferred = "AARCH64:LE:64:AppleSilicon", ("default",)
        if language not in languages():
            language = "AARCH64:LE:64:v8A"
    elif cpu == C.ARM:
        language, preferred = "ARM:LE:32:v8", ("default",)
    else:
        raise ValueError(f"Mach-O CPU {cpu} is not supported")
    out = Binary(path, "MACHO", language, pick_compiler(language, preferred), base=b.imagebase, data=data)
    offset = getattr(b, "fat_offset", 0) or 0
    for seg in b.segments:
        if seg.name in ("__PAGEZERO", "__LINKEDIT") or not seg.virtual_size:     # (symbol tables, signature)
            continue
        prot = seg.init_protection
        out.segments.append(Segment(seg.name, seg.virtual_address, seg.virtual_size, seg.file_offset + offset,
                                    seg.file_size, bool(prot & 1), bool(prot & 2), bool(prot & 4)))
    if b.has_entrypoint:
        out.entries.append((b.entrypoint, "start"))
    header = min((s.start for s in out.segments if s.offset == offset), default=None)   # the Mach-O header
    for sym in b.symbols:
        if sym.value and sym.name and sym.type != 0 and not sym.has_binding_info:
            out.symbols[sym.value] = _macho_name(sym.name)
    try:
        for f in b.function_starts.functions:
            out.functions.add(b.imagebase + f)
    except Exception:
        pass
    for exp in b.exported_symbols:
        if exp.value and exp.value != header:      # __mh_execute_header is data
            out.exports[exp.value] = _macho_name(exp.name)
    for bnd in b.bindings:
        if bnd.has_symbol and bnd.address:
            out.imports.append(Import(bnd.address, bnd.symbol.name.lstrip("_"),
                                      bnd.library.name if bnd.has_library else ""))
    return out


# -------------------------------------------------------------------------------------------------- RAW ---

def load_raw(path: str, language: str, base: int = 0, compiler: str | None = None, entry: int | None = None) -> Binary:
    with open(path, "rb") as f:
        data = f.read()
    out = Binary(path, "RAW", language, compiler or pick_compiler(language, ("default", "gcc", "windows")),
                 base=base, data=data)
    out.segments.append(Segment("RAM", base, len(data), 0, len(data), True, True, True))
    out.entries.append((base if entry is None else entry, "entry"))
    out.finish()
    return out


def load(path: str, base: int | None = None, language: str | None = None) -> Binary:
    """the binary at path: PE, ELF or Mach-O; with language, a raw image of that processor at base"""
    if language:
        return load_raw(path, language, base or 0)
    with open(path, "rb") as f:
        data = f.read()
    b = lief.parse(data)
    if b is None:
        raise ValueError(f"{os.path.basename(path)}: not a PE, ELF or Mach-O file (give a language for a raw image)")
    if isinstance(b, lief.PE.Binary):
        out = _load_pe(path, b, data)
    elif isinstance(b, lief.ELF.Binary):
        out = _load_elf(path, b, data, base)
    elif isinstance(b, lief.MachO.Binary):
        out = _load_macho(path, b, data)
    else:
        raise ValueError(f"{os.path.basename(path)}: unsupported format")
    for a, n in out.exports.items():
        out.symbols.setdefault(a, n)
    out.finish()
    return out

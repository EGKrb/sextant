"""A Sextant project: a binary, its automatic analysis, the user's changes (the database) and the decompiler.

    p = Program.open("prog.exe")
    for f in p.functions(): print(hex(f.start), p.name_of(f.start))
    p.set_name(0x140001000, "main")
    print(p.decompile(0x140001000))
"""
from __future__ import annotations

import os

from . import analysis as analysis_mod
from . import db as db_mod
from . import disasm, loader, typesys


class Program:
    def __init__(self, binary: loader.Binary, database: db_mod.Database | None = None, progress=None):
        self.binary = binary
        self.db = database
        self.patches: dict[int, bytes] = {}
        if database:
            self._apply_patches(database.patches())
        self.proc = disasm.Processor(binary)
        self.analysis = analysis_mod.Analysis(binary, self.proc).run(progress)
        self._apply_function_changes()
        self._decompiler = None
        self._listing = None
        self._cache: dict[str, dict] = {}
        self.types_error: str | None = None       # why the saved declarations did not parse
        self.types = self._type_library(database.local_types() if database else "")

    # ------------------------------------------------------------------------------------------ open ---
    @classmethod
    def open(cls, path: str, database: str | None = None, language: str | None = None, base: int | None = None,
             progress=None) -> "Program":
        """the binary at path with its project (database: the .sxdb file, default <path>.sxdb; a new project
        records how the binary was loaded, later opens load it the same way)"""
        dbpath = database or path + ".sxdb"
        d = db_mod.Database(dbpath)
        language = language or d.meta("language_override")
        if base is None and d.meta("base_override"):
            base = int(d.meta("base_override"), 16)
        binary = loader.load(path, base=base, language=language)
        digest = db_mod.sha256(path)
        if d.meta("sha256") and d.meta("sha256") != digest:
            if not d.is_empty():
                raise ValueError(f"{dbpath} belongs to another version of {os.path.basename(path)}")
            d.reset()       # nothing of the user's in it: start again
        if not d.meta("sha256"):
            d.set_meta("sha256", digest)
            d.set_meta("format", binary.format)
            d.set_meta("language", binary.language)
            d.set_meta("compiler", binary.compiler)
            if language:
                d.set_meta("language_override", language)
            if base is not None:
                d.set_meta("base_override", f"{base:x}")
        return cls(binary, d, progress)

    def close(self):
        if self._decompiler:
            self._decompiler.close()
        if self.db:
            self.db.close()

    # -------------------------------------------------------------------------------------- patches ---
    def _apply_patches(self, patches: dict[int, bytes]):
        data = bytearray(self.binary.data)
        for a, d in patches.items():
            seg = self.binary.segment_at(a)
            if seg and a - seg.start + len(d) <= seg.filesize:
                o = seg.offset + (a - seg.start)
                data[o:o + len(d)] = d
                self.patches[a] = d
        self.binary.data = bytes(data)

    def patch(self, address: int, data: bytes):
        """bytes written over the image (and recorded in the project); the analysis of the function is redone"""
        seg = self.binary.segment_at(address)
        if not seg or address - seg.start + len(data) > seg.filesize:
            raise ValueError(f"{address:x}: not in the file's bytes")
        if self.db:
            self.db.set_patch(address, data)
        self._apply_patches({address: data})
        self._reanalyze(address)

    def _reanalyze(self, address: int):
        f = self.analysis.function_at(address)
        self.proc.cache.clear()
        if f:
            self._drop_function(f.start)
            self.analysis._function(f.start, f.name, f.thumb, [])
            self.analysis._sorted = sorted(self.analysis.insns)
        self._changed()

    # ------------------------------------------------------------------------------------ functions ---
    def _apply_function_changes(self):
        if not self.db:
            return
        for a, (action, thumb) in sorted(self.db.function_changes().items()):
            if action == "del" and a in self.analysis.functions:
                self._drop_function(a)
            elif action == "add" and a not in self.analysis.functions:
                self.analysis._function(a, None, thumb, [])
        self.analysis._sorted = sorted(self.analysis.insns)

    def _drop_function(self, start: int):
        f = self.analysis.functions.pop(start, None)
        if not f:
            return
        for blk in f.blocks.values():
            for a in blk.insns:
                if self.analysis.owner.get(a) == start:
                    del self.analysis.owner[a]
                    self.analysis.insns.pop(a, None)

    def add_function(self, address: int, thumb: bool = False):
        if address in self.analysis.functions:
            return self.analysis.functions[address]
        old = self.analysis.function_at(address)
        if old:     # code of another function becomes a function of its own
            self._drop_function(old.start)
        queue = []
        f = self.analysis._function(address, None, thumb, queue)
        if old:
            self.analysis._function(old.start, old.name, old.thumb, [])
        self.analysis._sorted = sorted(self.analysis.insns)
        if self.db:
            self.db.set_function(address, "add", thumb)
        self._changed()
        return f

    def delete_function(self, address: int):
        f = self.analysis.function_at(address)
        if not f:
            return
        self._drop_function(f.start)
        self.analysis._sorted = sorted(self.analysis.insns)
        if self.db:
            self.db.set_function(f.start, "del")
        self._changed()

    def functions(self):
        return sorted(self.analysis.functions.values(), key=lambda f: f.start)

    def function_at(self, address: int):
        return self.analysis.function_at(address)

    # ---------------------------------------------------------------------------------------- names ---
    def _cached(self, key, load):
        if key not in self._cache:
            self._cache[key] = load() if self.db else {}
        return self._cache[key]

    def user_names(self) -> dict[int, str]:
        return self._cached("names", lambda: self.db.names())

    def prototypes(self) -> dict[int, str]:
        return self._cached("prototypes", lambda: self.db.prototypes())

    def set_prototype(self, address: int, decl: str | None):
        """a function's C declaration ("int __stdcall f(char *s, int n)"); the decompiler uses it"""
        if decl:
            self.types.parse_prototype(decl)          # raises CParseError
        self.db.set_prototype(address, decl)
        self._changed()

    def call_types(self) -> dict[int, str]:
        """call address -> the prototype the call is given there (void *malloc(size_t) seen as struct x *...)"""
        return self._cached("call_types", lambda: self.db.call_types())

    def set_call_type(self, address: int, decl: str | None):
        """the prototype of the function called at address, for that call only"""
        if decl:
            self.types.parse_prototype(decl)          # raises CParseError
        self.db.set_call_type(address, decl)
        self._changed()

    def call_type(self, address: int) -> typesys.Func | None:
        decl = self.call_types().get(address)
        if decl:
            try:
                return self.types.parse_prototype(decl)
            except typesys.CParseError:
                return None
        return None

    def prototype(self, address: int) -> typesys.Func | None:
        """the user's prototype of the function at address, or the system's when its name is a known function
        (an import, or a library function a signature or a symbol named)"""
        decl = self.prototypes().get(address)
        if decl:
            try:
                return self.types.parse_prototype(decl)
            except typesys.CParseError:
                return None
        name = self.name_of(address)
        return self.system_prototype(name) if name else None

    def system_prototype(self, name: str) -> typesys.Func | None:
        """the prototype the platform's headers give a function (CreateFileW, printf...)"""
        sysl = self.system_types
        if sysl is None or not name:
            return None
        for n in (name, name.split("@")[0], name.removeprefix("__imp_"), name.lstrip("_")):
            if n in sysl:
                cache = self._cache.setdefault("system_protos", {})
                key = (id(self.types), n)
                if key not in cache:
                    cache[key] = sysl.prototype(n, self.types)
                return cache[key]
        return None

    @property
    def system_types(self):
        if not hasattr(self, "_system_types"):
            self._system_types = typesys.system_types(self.binary)
        return self._system_types

    def import_prototypes(self) -> dict[int, typesys.Func]:
        """slot -> prototype of the imports the platform's headers know"""
        out = {}
        for imp in self.binary.imports:
            f = self.system_prototype(imp.name)
            if f is not None:
                out[imp.slot] = f
        return out

    # ---------------------------------------------------------------------------------- breakpoints ---
    def breakpoints(self) -> dict[int, tuple[str, int]]:
        """the project's breakpoints: address (in the file's address space) -> (kind, size)"""
        return self._cached("breakpoints", lambda: self.db.breakpoints())

    def set_breakpoint(self, address: int, kind: str | None = "sw", size: int = 1):
        """kind: "sw" (int3), "x" (hardware execute), "w" / "rw" (hardware write / access); None removes it"""
        if kind not in (None, "sw", "x", "w", "rw"):
            raise ValueError(f"breakpoint kind {kind}")
        self.db.set_breakpoint(address, kind, size)
        self._cache.pop("breakpoints", None)

    # ----------------------------------------------------------------------------------- signatures ---
    def apply_signatures(self, sigs, rename: bool = True) -> dict[int, str]:
        """name the functions that signatures recognize (sigs: a SignatureSet or a .sxsig path); their
        prototypes come along when the signature has one. Returns {address: name}."""
        from . import signatures
        if isinstance(sigs, str):
            sigs = signatures.SignatureSet.load(sigs)
        found = signatures.find(self, sigs)
        out = {}
        for a, m in sorted(found.items()):
            name = m.signature.name
            out[a] = name
            if not rename:
                continue
            if a not in self.analysis.functions:          # found in code no function covered
                self.add_function(a)
            self.db.set_name(a, name)
            if m.signature.library:
                note = f" (similar code, {m.similar:.0%})" if m.similar else ""
                self.db.set_comment(a, f"library: {m.signature.library}{note}", "func")
            if m.signature.decl and a not in self.prototypes():
                try:
                    self.types.parse_prototype(m.signature.decl)
                    self.db.set_prototype(a, m.signature.decl)
                except typesys.CParseError:
                    pass
        if rename and out:
            self._changed()
        return out

    def apply_bundled_signatures(self, rename: bool = True, progress=None, make_msvc: bool = True,
                                 all_toolchains: bool = False) -> dict[int, str]:
        """the signatures shipped with Sextant for this binary's processor and platform, and for Windows programs
        those of the Visual C++ installed here (made the first time), all at once"""
        from . import signatures
        built = signatures.toolchains(self.binary)
        if make_msvc and self.binary.format == "PE" and (all_toolchains or not built or "msvc" in built):
            from . import msvc
            try:
                msvc.make_all(signatures.processor_key(self.binary), progress)
            except Exception as e:                    # no Visual Studio, unreadable library...
                if progress:
                    progress(f"Visual C++ signatures: {e}")
        files = signatures.bundled(self.binary, all_toolchains)
        if not files:
            return {}
        return self.apply_signatures(signatures.load_all([f["path"] for f in files]), rename)

    # ---------------------------------------------------------------------------------------- types ---
    def _type_library(self, source: str) -> typesys.TypeLibrary:
        lib = typesys.TypeLibrary(typesys.DataModel.for_binary(self.binary))
        if source.strip():
            try:
                lib.parse(source)
            except typesys.CParseError as e:
                self.types_error = str(e)
        return lib

    def local_types(self) -> str:
        """the C declarations of the project's types (struct, union, enum, typedef)"""
        return self.db.local_types() if self.db else ""

    def set_local_types(self, source: str):
        """replace the project's types with these declarations (raises CParseError, nothing changed then)"""
        lib = typesys.TypeLibrary(typesys.DataModel.for_binary(self.binary))
        lib.parse(source)
        for a, decl in self.data_types().items():       # what uses the types must still read
            if lib.lookup(decl).size <= 0:
                raise typesys.CParseError(f"{decl} (the type of the data at {a:x}) would no longer be defined")
        self.db.set_local_types(source)
        self.types = lib
        self.types_error = None
        self._changed()

    def add_local_types(self, source: str):
        """declarations added after the existing ones"""
        old = self.local_types()
        self.set_local_types((old.rstrip() + "\n\n" if old.strip() else "") + source.strip() + "\n")

    def parse_type(self, text: str) -> typesys.CType:
        return self.types.lookup(text)

    def data_types(self) -> dict[int, str]:
        return self._cached("data_types", lambda: self.db.data_types())

    def data_type(self, address: int) -> typesys.CType | None:
        decl = self.data_types().get(address)
        if not decl:
            return None
        try:
            return self.types.lookup(decl)
        except typesys.CParseError:
            return None

    def set_data_type(self, address: int, decl: str | None):
        """the type of the data at address ("struct point", "char[16]", "DWORD *"); None removes it"""
        if decl:
            t = self.types.lookup(decl)
            if t.size <= 0:
                raise typesys.CParseError(f"{decl}: the type has no size")
            if not self.binary.is_mapped(address):
                raise ValueError(f"{address:x} is not mapped")
        self.db.set_data_type(address, decl)
        self._changed()

    def data_item(self, address: int):
        """(start, type) of the typed data that covers address"""
        for a, decl in self.data_types().items():
            if a <= address:
                t = self.data_type(a)
                if t is not None and address < a + t.size:
                    return a, t
        return None

    def name_of(self, address: int, auto: bool = True) -> str | None:
        """the name at address: the user's, a function's, a symbol, an import slot, a string; with auto, the
        names IDA-style tools give referenced addresses (loc_, off_, unk_)"""
        n = self.user_names().get(address)
        if n:
            return n
        a = self.analysis
        f = a.functions.get(address)
        if f:
            return f.name
        n = self.binary.symbols.get(address) or a.names.get(address)
        if n:
            return n
        s = a.strings.get(address)
        if s and address in a.xrefs_to:
            return a.string_name(s)
        if auto and address in a.xrefs_to:
            if address in a.insns:
                return f"loc_{address:x}"
            return f"unk_{address:x}"
        return None

    def set_name(self, address: int, name: str | None):
        if not self.db:
            raise RuntimeError("no project database")
        f = self.analysis.functions.get(address)
        if f and name:
            f.name = name
        self.db.set_name(address, name)
        self._changed()

    def function_names(self) -> dict[int, str]:
        """every function's effective name (for the decompiler)"""
        user = self.user_names()
        out = {a: user.get(a, f.name) for a, f in self.analysis.functions.items()}
        for a, n in self.binary.symbols.items():
            out.setdefault(a, user.get(a, n))
        return out

    def address_of(self, name: str) -> int | None:
        for a, n in self.user_names().items():
            if n == name:
                return a
        for a, f in self.analysis.functions.items():
            if f.name == name:
                return a
        for a, n in list(self.binary.symbols.items()) + list(self.analysis.names.items()):
            if n == name:
                return a
        for imp in self.binary.imports:          # an import: its slot
            if imp.name == name:
                return imp.slot
        for a, s in self.analysis.strings.items():
            if self.analysis.string_name(s) == name:
                return a
        return None

    # ------------------------------------------------------------------------------------- comments ---
    def comment(self, address: int, kind: str = "eol") -> str | None:
        return self.comments().get((address, kind))

    def comments(self) -> dict[tuple[int, str], str]:
        return self._cached("comments", lambda: self.db.comments())

    def set_comment(self, address: int, text: str | None, kind: str = "eol"):
        self.db.set_comment(address, text, kind)
        self._changed(decompiler=False)

    # ---------------------------------------------------------------------------------------- xrefs ---
    def xrefs_to(self, address: int) -> list[tuple[int, str]]:
        return sorted(self.analysis.xrefs_to.get(address, ()))

    def xrefs_from(self, address: int) -> list[tuple[int, str]]:
        return sorted(self.analysis.xrefs_from.get(address, ()))

    def describe(self, address: int) -> str:
        """an address as name+offset (sub_401000+1C), as IDA writes references"""
        f = self.analysis.function_at(address)
        if f:
            base = self.name_of(f.start) or f.name
            return base if address == f.start else f"{base}+{address - f.start:X}"
        n = self.name_of(address)
        return n or f"{address:x}"

    # --------------------------------------------------------------------------------- decompiler ---
    @property
    def decompiler(self):
        if self._decompiler is None:
            from .decompiler import Decompiler
            self._decompiler = Decompiler(self)
        return self._decompiler

    def decompile(self, address: int, mode: str = "") -> str:
        f = self.analysis.function_at(address)
        return self.decompiler.decompile(f.start if f else address, mode)

    # ------------------------------------------------------------------------------------- listing ---
    def listing(self):
        if self._listing is None:
            from .listing import Listing
            self._listing = Listing(self)
        return self._listing

    def _changed(self, decompiler: bool = True):
        self._listing = None
        self._cache.clear()
        if decompiler and self._decompiler:
            self._decompiler.invalidate()

    # ------------------------------------------------------------------------------------- queries ---
    def read(self, address: int, size: int) -> bytes:
        return self.binary.read(address, size)

    def segments(self):
        return self.binary.segments

    def imports(self):
        return self.binary.imports

    def exports(self):
        return self.binary.exports

    def strings(self):
        return sorted(self.analysis.strings.values(), key=lambda s: s.address)

    def instruction(self, address: int):
        return self.analysis.instruction_at(address)

    def search_bytes(self, pattern: bytes, start: int | None = None):
        """the addresses where pattern occurs in the file's bytes of the segments"""
        out = []
        for s in self.binary.segments:
            data = self.binary.data[s.offset:s.offset + min(s.size, s.filesize)]
            i = data.find(pattern)
            while i >= 0:
                a = s.start + i
                if start is None or a >= start:
                    out.append(a)
                i = data.find(pattern, i + 1)
        return out

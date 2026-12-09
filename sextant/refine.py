"""Pseudocode refinement: structures and arrays recovered from how functions use their pointer parameters.

The decompiler reports, for a function, every load and store made through a parameter (offset, size, indexed or
not, the kind of value) and every parameter handed on to another function. From these:

  * a parameter used at several offsets is a pointer to a structure: one field per offset (field_8, field_1c...),
    the field's type from its accesses (a pointer, a floating-point value, an integer of that size), an indexed
    field an array, a field loaded and walked like the parameter itself a pointer to the same structure (a list);
  * a parameter only indexed is a pointer to the elements of an array (int *, or a structure as large as the
    step between elements), so that the decompiler prints p[i] and p[i].field_4;
  * a parameter handed, as is, to another function (or received from one) is the same structure there: the
    accesses of every function the pointer goes through make one structure, and each of them gets the type.

The structures go to the project's local types (struct auto_<function>_<n>), the parameters' types to the
functions' prototypes; the decompiler then propagates them through each function."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from . import typesys

MAX_FUNCTIONS = 64          # the functions one recovery may visit


@dataclass(frozen=True)
class Access:
    offset: int
    size: int
    store: bool
    pointer: bool
    element: int            # > 0: indexed, the step between elements
    kind: str               # p pointer, f float, i other


@dataclass
class Param:
    index: int
    size: int
    kind: str
    pointer: bool


@dataclass
class FunctionAccesses:
    address: int
    params: list[Param] = field(default_factory=list)
    ret_size: int = 0
    ret_kind: str = "v"
    accesses: dict[int, list[Access]] = field(default_factory=lambda: defaultdict(list))
    links: dict[int, set[int]] = field(default_factory=lambda: defaultdict(set))     # param -> self pointers
    passes: list[tuple[int, int, int, int]] = field(default_factory=list)            # param, offset, callee, arg


def parse_accesses(address: int, text: str) -> FunctionAccesses:
    fa = FunctionAccesses(address)
    for line in text.splitlines():
        w = line.split()
        if not w:
            continue
        if w[0] == "param" and len(w) >= 5:
            fa.params.append(Param(int(w[1]), int(w[2]), w[3], w[4] == "1"))
        elif w[0] == "ret" and len(w) >= 3:
            fa.ret_size, fa.ret_kind = int(w[1]), w[2]
        elif w[0] == "access" and len(w) >= 8:
            fa.accesses[int(w[1])].append(Access(int(w[2]), int(w[3]), w[4] == "store", w[5] == "1", int(w[6]),
                                                 w[7]))
        elif w[0] == "link" and len(w) >= 3:
            fa.links[int(w[1])].add(int(w[2]))
        elif w[0] == "pass" and len(w) >= 5:
            fa.passes.append((int(w[1]), int(w[2]), int(w[3], 16), int(w[4])))
    return fa


def function_accesses(program, address: int) -> FunctionAccesses:
    return parse_accesses(address, program.decompiler.decompile(address, "accesses"))


# ------------------------------------------------------------------------------------------- layouts ---

@dataclass
class Slot:
    """what is known of the bytes at one offset"""
    size: int
    kind: str = "i"
    pointer: bool = False
    element: int = 0        # an array field: the step between its elements
    link: bool = False      # a pointer to the structure itself


@dataclass
class Layout:
    """a structure (or an array's element) being recovered"""
    slots: dict[int, Slot] = field(default_factory=dict)
    stride: int = 0          # > 0: the parameter points to the elements of an array of this size
    size: int = 0            # known size (from a stride), 0: up to the last field

    def add(self, offset: int, size: int, kind: str = "i", pointer: bool = False, element: int = 0,
            link: bool = False):
        s = self.slots.get(offset)
        if s is None:
            self.slots[offset] = Slot(size, kind, pointer, element, link)
            return
        # the same offset seen again: the widest access wins; what one access knows, the slot knows
        if size > s.size:
            s.size, s.kind = size, kind
        elif size == s.size and s.kind == "i":
            s.kind = kind
        s.pointer |= pointer
        s.link |= link
        s.element = s.element or element

    def merge(self, other: "Layout", shift: int = 0):
        for o, s in other.slots.items():
            self.add(o + shift, s.size, s.kind, s.pointer, s.element, s.link)
        if other.stride and not shift:
            self.stride = self.stride or other.stride
        self.size = max(self.size, other.size + shift if other.size else 0)

    def fields(self) -> list[tuple[int, Slot]]:
        """the slots that do not overlap, in order (a slot inside a wider one is part of it)"""
        out = []
        for o in sorted(self.slots):
            s = self.slots[o]
            if out and o < out[-1][0] + _extent(out[-1][1]):
                continue
            out.append((o, s))
        return out

    def scalar(self) -> Slot | None:
        """the array's elements are one value (int *): its slot"""
        f = self.fields()
        if self.stride and len(f) == 1 and f[0][0] == 0 and f[0][1].size == self.stride and not f[0][1].element:
            return f[0][1]
        return None


def _extent(s: Slot) -> int:
    return s.size if not s.element else max(s.element, s.size)


def layout_of(accesses: list[Access], links: set[int] = frozenset()) -> Layout:
    lay = Layout()
    plain = [a for a in accesses if not a.element]
    indexed = [a for a in accesses if a.element]
    if indexed and not plain:
        # only indexed: the parameter points to array elements (unrolled loops step by a multiple of one); an
        # index in bytes (element -1) says nothing of the elements' size
        known = [a.element for a in indexed if a.element > 0]
        e = min(known) if known else min(a.size for a in indexed)
        if all(k % e == 0 for k in known) and all(a.offset % e + a.size <= e for a in indexed):
            lay.stride = lay.size = e
            for a in indexed:
                lay.add(a.offset % e, a.size, a.kind, a.pointer, 0, False)
            return lay
    for a in plain:
        lay.add(a.offset, a.size, a.kind, a.pointer, 0, a.offset in links)
    for a in indexed:
        lay.add(a.offset, a.size, a.kind, a.pointer, a.element if a.element > 0 else a.size)
    return lay


# ------------------------------------------------------------------------------------------ recovery ---

@dataclass
class Group:
    """the parameters that hold the same pointer, and the structure recovered for them"""
    members: list[tuple[int, int]]                 # (function, param index)
    layout: Layout
    name: str = ""
    embedded: dict[int, "Group"] = field(default_factory=dict)       # offset -> what a callee sees there


@dataclass
class Recovery:
    groups: list[Group] = field(default_factory=list)
    prototypes: dict[int, str] = field(default_factory=dict)        # function -> new declaration
    types: str = ""                                                 # the C of the new types
    structures: list[str] = field(default_factory=list)             # their names ("struct auto_f_1")
    before: dict[int, str] = field(default_factory=dict)

    def summary(self) -> str:
        lines = []
        for g in self.groups:
            lines.append(f"{g.name}: " + ", ".join(f"{m[0]:x} parameter {m[1] + 1}" for m in g.members))
        return "\n".join(lines)


class Recoverer:
    def __init__(self, program):
        self.p = program
        self.cache: dict[int, FunctionAccesses | None] = {}
        self.callers_cache: dict[int, list[int]] = {}
        self.provisional: set[int] = set()       # functions given a stand-in prototype in the decompiler

    def _raw(self, address: int) -> FunctionAccesses | None:
        try:
            return function_accesses(self.p, address)
        except Exception:
            return None

    def accesses(self, address: int) -> FunctionAccesses | None:
        """what the function does with its parameters; its callees' parameters known first, so that the
        decompiler sees what the function hands them (a pointer it got and passes on unchanged sets no
        register the decompiler would notice)"""
        if address not in self.cache:
            self.prepare(address)
            self.cache[address] = self._raw(address)
        return self.cache[address]

    def callees(self, address: int) -> list[int]:
        a = self.p.analysis
        f = a.functions.get(address)
        out = []
        if f is None:
            return out
        for blk in f.blocks.values():
            for i in blk.insns:
                for t, kind in a.xrefs_from.get(i, ()):
                    if kind == "call" and t in a.functions and t != address and t not in out:
                        out.append(t)
        return out

    def prepare(self, address: int):
        """stand-in prototypes for the callees that have none, from what their own decompilation found"""
        d = self.p.decompiler
        lines = []
        for c in self.callees(address):
            if c in self.provisional or self.p.prototype(c) is not None or self.p.analysis.functions[c].thunk_of:
                continue
            self.provisional.add(c)
            fa = self.cache.get(c) or self._raw(c)
            if fa is None:
                continue
            decl = _prototype(self.p, fa, {}, f"sub_{c:x}")
            try:
                f = self.p.types.parse_prototype(decl)
            except typesys.CParseError:
                continue
            lines.append(f"proto {c:x} {typesys.encode_func(f)}")
        if lines:
            with d.lock:
                if not d.loaded:
                    d._load()
                for line in lines:
                    d._command(line)

    def finish(self):
        """the stand-in prototypes go away: the decompiler loads the project again"""
        if self.provisional:
            self.p.decompiler.invalidate()

    def callers(self, address: int) -> list[int]:
        if address not in self.callers_cache:
            a = self.p.analysis
            out = []
            for src, kind in a.xrefs_to.get(address, ()):
                f = a.function_at(src)
                if kind == "call" and f is not None and f.start != address and f.start not in out:
                    out.append(f.start)
            self.callers_cache[address] = sorted(out)
        return self.callers_cache[address]

    def typed_elsewhere(self, address: int) -> bool:
        """a function whose prototype comes from the system or a library: its parameters keep their types"""
        if address in self.p.prototypes():
            return False
        return self.p.prototype(address) is not None

    def is_function(self, address: int) -> bool:
        return address in self.p.analysis.functions

    def group(self, address: int, index: int) -> list[tuple[int, int]]:
        """the parameters the pointer in (address, index) goes through, as is (offset 0), both ways"""
        seen = [(address, index)]
        todo = [(address, index)]
        while todo and len(seen) < MAX_FUNCTIONS:
            f, i = todo.pop()
            fa = self.accesses(f)
            if fa is None:
                continue
            nxt = []
            for param, off, callee, arg in fa.passes:            # handed on to a callee
                if param == i and off == 0 and self.is_function(callee) and not self.typed_elsewhere(callee):
                    nxt.append((callee, arg))
            for c in self.callers(f):                            # received from a caller
                ca = self.accesses(c)
                if ca is None or self.typed_elsewhere(f):
                    continue
                for param, off, callee, arg in ca.passes:
                    if callee == f and arg == i and off == 0:
                        nxt.append((c, param))
            for m in nxt:
                fa2 = self.accesses(m[0])
                if m not in seen and fa2 is not None and m[1] < len(fa2.params):
                    seen.append(m)
                    todo.append(m)
        return seen

    def layout(self, members) -> Layout:
        lay = Layout()
        for f, i in members:
            fa = self.accesses(f)
            if fa is not None:
                lay.merge(layout_of(fa.accesses.get(i, []), fa.links.get(i, set())))
        return lay

    def embedded(self, members) -> dict[int, tuple[int, int]]:
        """offset -> (callee, arg) where a function receives a pointer inside the structure"""
        out = {}
        for f, i in members:
            fa = self.accesses(f)
            if fa is None:
                continue
            for param, off, callee, arg in fa.passes:
                if param == i and off > 0 and self.is_function(callee) and not self.typed_elsewhere(callee):
                    out.setdefault(off, (callee, arg))
        return out


def _ident(text: str) -> str:
    s = re.sub(r"\W+", "_", text).strip("_")
    return s if s and not s[0].isdigit() else f"f_{s}"


def _scalar(lib: typesys.TypeLibrary, s: Slot, self_type: str | None) -> str:
    if s.link and self_type:
        return f"{self_type} *"
    if s.pointer or s.kind == "p":
        return "void *"
    if s.kind == "f" and s.size in (4, 8):
        return "float" if s.size == 4 else "double"
    return {1: "char", 2: "short", 4: "int", 8: "long long"}.get(s.size, "")


def _value_type(size: int, kind: str, pointer: bool) -> str:
    if kind == "v" or size == 0:
        return "void"
    if pointer or kind == "p":
        return "void *"
    if kind == "f" and size in (4, 8):
        return "float" if size == 4 else "double"
    return {1: "char", 2: "short", 4: "int", 8: "long long"}.get(size, "long long" if size > 4 else "int")


def user_type(program, address: int, index: int) -> str | None:
    """the type the user gave parameter index of the function at address, when it says more than a plain
    pointer or an integer (a structure, an array's elements): it is kept, and handed on"""
    if address not in program.prototypes():
        return None
    f = program.prototype(address)
    if f is None or index >= len(f.params):
        return None
    t = f.params[index][1]
    r = t.resolved
    if not isinstance(r, typesys.Pointer):
        return None
    target = r.target.resolved
    if isinstance(target, typesys.Prim) and target.meta in ("v", "x"):
        return None
    return str(t)


def recover(program, address, param: int | None = None, propagate: bool = True, apply: bool = True,
            create: bool = True) -> Recovery:
    """structures and arrays for the pointer parameters of the function at address (or of each function of a
    list), only parameter `param` (0-based) when given, shared with the functions the pointers go through when
    propagate. A parameter the user already typed keeps its type and hands it on. apply: add the types to the
    project and set the prototypes. create=False: no new structure, only the user's types handed on."""
    r = Recoverer(program)
    rec = Recovery()
    addresses = [address] if isinstance(address, int) else list(address)
    lib = program.types
    taken = set(lib.tags) | set(lib.typedefs)
    ptype: dict[tuple[int, int], str] = {}
    sizes: dict[str, int] = {}                       # the size of each new type
    decls: list[str] = []
    done: set[tuple[int, int]] = set()
    func_name = dict(program.function_names())
    pointer_size = program.binary.bits // 8

    def new_tag(base):
        tag, k = base, 2
        while f"struct {tag}" in taken or tag in taken:
            tag, k = f"{base}_{k}", k + 1
        taken.add(f"struct {tag}")
        return tag

    def size_of(t: str) -> int:
        return sizes.get(t) or _size(lib, t)

    def assign(members, t):
        for m in members:
            done.add(m)
            if user_type(program, *m) is None:
                ptype[m] = t

    def build(members, depth=0) -> str | None:
        """the type of the pointer the members hold ("struct x *", "int *"), declaring what it needs"""
        for m in members:
            t = user_type(program, *m)
            if t is not None:
                return t
        if not create:
            return None
        lay = r.layout(members)
        if not lay.slots:
            return None
        f0, i0 = members[0]
        sub = r.embedded(members) if depth < 3 else {}
        one = lay.scalar()
        fields = lay.fields()
        if not sub and not any(s.link for _, s in fields) and (
                one is not None or (len(fields) == 1 and fields[0][0] == 0 and not fields[0][1].element
                                    and not lay.stride)):
            # the elements of an array of values, or one value read whole: a pointer to that value
            t = _scalar(lib, one or fields[0][1], None)
            return (f"{t} *" if not t.endswith("*") else f"{t}*") if t else None
        if not fields and not sub:
            return None
        tag = new_tag(f"auto_{_ident(func_name.get(f0) or f'sub_{f0:x}')}_{i0 + 1}")
        self_t = f"struct {tag}"
        # what callees see inside the structure: their own types, placed as fields
        inner: dict[int, str] = {}
        for off, (callee, arg) in sorted(sub.items()):
            m = r.group(callee, arg) if propagate else [(callee, arg)]
            known = next((ptype.get(x) or user_type(program, *x) for x in m if x in done), None)
            m = [x for x in m if x not in done]
            if known:                       # a type the callee already got
                assign(m, known)
                if known.endswith("*"):
                    inner[off] = known[:-1].strip()
                continue
            if not m:
                continue
            t = build(m, depth + 1)
            if t is not None and t.endswith("*"):
                assign(m, t)
                inner[off] = t[:-1].strip()
        lines = ["#pragma pack(push, 1)", f"struct {tag} {{"]
        pos = 0
        by_off = dict(fields)
        offsets = sorted(set(by_off) | set(inner))
        end = lay.size or 0
        for k, o in enumerate(offsets):
            if o < pos:
                continue
            nxt = next((x for x in offsets[k + 1:] if x > o), None)
            room = (nxt - o) if nxt is not None else (end - o if end > o else 0)
            if o > pos:
                lines.append(f"    char gap_{pos:x}[{o - pos}];")
            elem = inner.get(o)
            esize = size_of(elem) if elem else 0
            if elem and esize and elem != self_t:
                # a callee's pointer to elements: an array of them up to the next field (at least one)
                count = max(1, room // esize)
                array = count > 1 or not elem.startswith(("struct ", "union "))
                lines.append(f"    {_decl(elem, f'field_{o:x}[{count}]' if array else f'field_{o:x}')};")
                pos = o + esize * count
                continue
            s = by_off.get(o)
            if s is None:
                pos = o
                continue
            t = _scalar(lib, s, self_t)
            if not t:
                lines.append(f"    char field_{o:x}[{s.size}];")
                pos = o + s.size
            elif s.element:
                esize = s.element if s.element == s.size else s.size
                count = max(1, room // esize)
                tt = t if esize == s.size else "char"
                lines.append(f"    {_decl(tt, f'field_{o:x}[{count}]')};")
                pos = o + esize * count
            else:
                lines.append(f"    {_decl(t, f'field_{o:x}')};")
                pos = o + s.size
        if end > pos:
            lines.append(f"    char gap_{pos:x}[{end - pos}];")
            pos = end
        if pos == 0:
            return None
        lines += ["};", "#pragma pack(pop)"]
        decls.append("\n".join(lines))
        rec.structures.append(self_t)
        sizes[self_t] = pos
        return f"{self_t} *"

    for a in addresses:
        fa = r.accesses(a)
        if fa is None:
            continue
        for p in fa.params:
            if param is not None and p.index != param or (a, p.index) in done:
                continue
            if not p.pointer or p.size != pointer_size:
                continue
            members = r.group(a, p.index) if propagate else [(a, p.index)]
            members = [m for m in members if m not in done]
            if not members:
                continue
            t = build(members)
            if t is None:
                continue
            assign(members, t)
            rec.groups.append(Group(members, r.layout(members), t))
    rec.types = "\n\n".join(decls)
    # the prototypes of every function a type went to
    for f in sorted({f for f, _ in ptype}):
        decl = _prototype(program, r.accesses(f), {i: t for (g, i), t in ptype.items() if g == f},
                          func_name.get(f) or f"sub_{f:x}")
        if decl and decl != program.prototypes().get(f):
            rec.prototypes[f] = decl
    r.finish()
    if apply and (rec.types or rec.prototypes):
        if rec.types:
            program.add_local_types(rec.types)
        for f, decl in rec.prototypes.items():
            program.set_prototype(f, decl)
    return rec


def _decl(t: str, name: str) -> str:
    return f"{t}{name}" if t.endswith("*") else f"{t} {name}"


def _size(lib, t: str) -> int:
    try:
        return lib.lookup(t).size
    except Exception:
        return {"char": 1, "short": 2, "int": 4, "long long": 8, "float": 4, "double": 8}.get(t, 0)


def _prototype(program, fa: FunctionAccesses | None, types: dict[int, str], name: str) -> str | None:
    """the function's declaration with these parameter types (the user's prototype kept for the others)"""
    if fa is None:
        return None
    old = None
    if fa.address in program.prototypes():
        old = program.prototype(fa.address)
    ident = name if re.fullmatch(r"[A-Za-z_]\w*", name) else _ident(name)
    if old is not None:
        params = []
        for k, (n, t) in enumerate(old.params):
            params.append(_decl(types[k], n or f"param_{k + 1}") if k in types else t.c(n or f"param_{k + 1}"))
        args = ", ".join(params) or "void"
        if old.varargs:
            args += ", ..."
        conv = f"{old.conv} " if old.conv else ""
        return old.ret.c(f"{conv}{ident}({args})")
    params = []
    for p in sorted(fa.params, key=lambda p: p.index):
        t = types.get(p.index) or _value_type(p.size, p.kind, p.pointer)
        params.append(_decl(t, f"param_{p.index + 1}"))
    ret = _value_type(fa.ret_size, fa.ret_kind, False)
    return f"{_decl(ret, ident)}({', '.join(params) or 'void'})"

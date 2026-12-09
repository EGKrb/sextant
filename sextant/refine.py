"""Pseudocode refinement: structures and arrays recovered from how functions use pointers.

The decompiler reports, for a function, every load and store made through a pointer that comes from a parameter
or from a call's result (malloc, a function returning what it allocated): its offset, size, whether it is indexed
and how far the index goes, the kind of value; and where these pointers and the values loaded through them go
(other functions' arguments, the return value, an indirect call). From these:

  * a pointer used at several offsets points to a structure: one field per offset, its type from its accesses (a
    pointer, a floating-point value, an integer of that size, a function pointer, or the type of the library
    function's parameter the value goes to), an indexed field an array, a field loaded and walked like the pointer
    itself a pointer to the same structure (a list);
  * the structure's size comes from the allocation (malloc(0x48), calloc, HeapAlloc, operator new...), from a
    memset or memcpy of the whole object, or from the step between elements, so that the last field, an array,
    gets its length; an array's length also comes from how far its index goes (i & 7, i < 8, i < n with n a
    constant the callers give);
  * a pointer only indexed points to the elements of an array (int *, or a structure as large as the step between
    elements), so that the decompiler prints p[i] and p[i].field_4;
  * a pointer loaded from a field and used in turn is a structure of its own (strm->state), a field's type the
    pointer to it; a function whose address a field holds, called through it with the pointer (it->visit(it)),
    gets the type of its parameter;
  * the same pointer handed from function to function (arguments, return values, the result of a call) is the
    same structure everywhere: the accesses of every function it goes through make one structure, and each gets
    the type: the parameters and return values in the prototypes, the results of library calls (malloc) in the
    prototype given to that call alone;
  * the fields are named after what they do when it says something: next and prev (pointers to the same
    structure), flags (only tested and set by bits), func (called), the name of the library function's parameter
    the value goes to (seconds, hWnd...), text (a character array given to a string function); field_<offset>
    otherwise. N on a field in the pseudocode renames it.

The structures go to the project's local types (struct auto_<function>...)."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from . import typesys

MAX_FUNCTIONS = 64          # the functions one recovery may visit

# allocators: the arguments whose product is the size of what they return
ALLOCATORS = {
    "malloc": (0,), "calloc": (0, 1), "realloc": (1,), "_malloc_dbg": (0,), "_calloc_dbg": (0, 1),
    "_aligned_malloc": (0,), "aligned_alloc": (1,), "memalign": (1,), "xmalloc": (0,), "xcalloc": (0, 1),
    "g_malloc": (0,), "g_malloc0": (0,), "kmalloc": (0,), "kzalloc": (0,), "vmalloc": (0,),
    "HeapAlloc": (2,), "RtlAllocateHeap": (2,), "LocalAlloc": (1,), "GlobalAlloc": (1,), "VirtualAlloc": (1,),
    "CoTaskMemAlloc": (0,), "ExAllocatePool": (1,), "ExAllocatePoolWithTag": (1,), "ExAllocatePool2": (1,),
    "_Znwm": (0,), "_Znam": (0,), "_Znwj": (0,), "_Znaj": (0,), "operator new": (0,), "operator new[]": (0,),
    "??2@YAPEAX_K@Z": (0,), "??_U@YAPEAX_K@Z": (0,), "??2@YAPAXI@Z": (0,), "??_U@YAPAXI@Z": (0,),
}
# functions that fill or copy a whole object from its start: the argument that gives its size
FILLERS = {"memset": 2, "memcpy": 2, "memmove": 2, "bzero": 1, "explicit_bzero": 1, "RtlZeroMemory": 1,
           "RtlSecureZeroMemory": 1, "RtlFillMemory": 1, "RtlCopyMemory": 2, "RtlMoveMemory": 2, "memcpy_s": 1,
           "memset_s": 1, "SecureZeroMemory": 1}
# parameter names that say nothing about a field
VAGUE = {"dest", "dst", "src", "source", "str", "string", "s", "buf", "buffer", "ptr", "p", "pv", "data", "value",
         "val", "v", "x", "y", "n", "c", "ch", "size", "count", "len", "length", "arg", "param", "obj", "object",
         "this", "self", "item", "elem", "element", "index", "idx", "in", "out", "a", "b", "i", "j", "k", "mem",
         "block", "memblock", "dstbuf", "srcbuf", "num", "number", "base", "address", "addr", "flags", "mode",
         "format", "fmt", "args", "ap", "list", "lpbuffer", "pbuffer", "lpvoid", "lpaddress", "nsize", "cb",
         "dwsize", "dwflags", "hmem", "stream", "file", "fp", "result", "ret", "status", "context", "ctx"}


@dataclass(frozen=True)
class Access:
    offset: int
    size: int
    store: bool
    pointer: bool
    element: int            # > 0: indexed, the step between elements; -1: indexed in bytes
    kind: str               # p pointer, f float, i other
    bound: str = "-"        # how far the index goes: c<count>, p<parameter>, - unknown


@dataclass
class Param:
    index: int
    size: int
    kind: str
    pointer: bool


@dataclass
class Call:
    site: int
    callee: int | None      # None: an indirect call
    size: int               # the result's size
    consts: dict[int, int] = field(default_factory=dict)      # argument index -> constant


@dataclass
class FunctionAccesses:
    """what a function does with the pointers it gets (roots: p<parameter>, c<call address>)"""
    address: int
    params: list[Param] = field(default_factory=list)
    ret_size: int = 0
    ret_kind: str = "v"
    accesses: dict[str, list[Access]] = field(default_factory=lambda: defaultdict(list))
    links: dict[str, set[int]] = field(default_factory=lambda: defaultdict(set))
    passes: list[tuple[str, int, int, int | None, int]] = field(default_factory=list)   # root, offset, call, callee, arg
    uses: list[tuple[str, int, int, int | None, int]] = field(default_factory=list)     # a loaded value given
    froms: list[tuple[str, int, int, int | None]] = field(default_factory=list)         # a call's result stored
    icalls: dict[str, dict[int, tuple[int, int, int]]] = field(default_factory=lambda: defaultdict(dict))
    flags: dict[str, set[int]] = field(default_factory=lambda: defaultdict(set))
    returns: list[tuple[str, int]] = field(default_factory=list)
    calls: dict[int, Call] = field(default_factory=dict)
    stores: dict[str, dict[int, set[int]]] = field(default_factory=lambda: defaultdict(lambda: defaultdict(set)))
    holds: list[tuple[str, int, str]] = field(default_factory=list)      # root, offset, the pointer stored there
    roots: set[str] = field(default_factory=set)                         # every root named


def _addr(text: str) -> int | None:
    return None if text == "-" else int(text, 16)


def parse_accesses(address: int, text: str) -> FunctionAccesses:
    fa = FunctionAccesses(address)
    for line in text.splitlines():
        w = line.split()
        if not w:
            continue
        k = w[0]
        try:
            if k == "param" and len(w) >= 5:
                fa.params.append(Param(int(w[1]), int(w[2]), w[3], w[4] == "1"))
            elif k == "ret" and len(w) >= 3:
                fa.ret_size, fa.ret_kind = int(w[1]), w[2]
            elif k == "call" and len(w) >= 4:
                consts = dict((int(a), int(b)) for a, b in (x.split("=") for x in w[4:]))
                fa.calls[int(w[1], 16)] = Call(int(w[1], 16), _addr(w[2]), int(w[3]), consts)
            elif k == "access" and len(w) >= 8:
                fa.accesses[w[1]].append(Access(int(w[2]), int(w[3]), w[4] == "store", w[5] == "1", int(w[6]), w[7],
                                                w[8] if len(w) > 8 else "-"))
            elif k == "link" and len(w) >= 3:
                fa.links[w[1]].add(int(w[2]))
            elif k == "pass" and len(w) >= 6:
                fa.passes.append((w[1], int(w[2]), int(w[3], 16), _addr(w[4]), int(w[5])))
            elif k == "use" and len(w) >= 6:
                fa.uses.append((w[1], int(w[2]), int(w[3], 16), _addr(w[4]), int(w[5])))
            elif k == "from" and len(w) >= 5:
                fa.froms.append((w[1], int(w[2]), int(w[3], 16), _addr(w[4])))
            elif k == "icall" and len(w) >= 6:
                fa.icalls[w[1]][int(w[2])] = (int(w[3], 16), int(w[4]), int(w[5]))
            elif k == "flags" and len(w) >= 3:
                fa.flags[w[1]].add(int(w[2]))
            elif k == "returns" and len(w) >= 3:
                fa.returns.append((w[1], int(w[2])))
            elif k == "stores" and len(w) >= 4:
                fa.stores[w[1]][int(w[2])].add(int(w[3], 16))
            elif k == "holds" and len(w) >= 4:
                fa.holds.append((w[1], int(w[2]), w[3]))
                fa.roots.add(w[3])
            else:
                continue
            if k in ("access", "link", "pass", "use", "from", "icall", "flags", "returns", "stores", "holds"):
                fa.roots.add(w[1])
        except ValueError:
            continue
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
    count: int = 0          # an array field: how many elements its index goes over
    flags: bool = False     # only tested and set by bits
    call: tuple | None = None   # (call address, arguments, result size): a function pointer called
    names: list[str] = field(default_factory=list)      # what its uses suggest calling it
    ctype: str | None = None    # the type a library function gives the value


@dataclass
class Layout:
    """a structure (or an array's element) being recovered"""
    slots: dict[int, Slot] = field(default_factory=dict)
    stride: int = 0          # > 0: the pointer points to the elements of an array of this size
    size: int = 0            # known size (allocation, a fill or copy of the whole, a stride), 0: up to the last field
    count: int = 0           # elements of the array the pointer points to, when the index says it

    def add(self, offset: int, size: int, kind: str = "i", pointer: bool = False, element: int = 0,
            link: bool = False, count: int = 0) -> Slot:
        s = self.slots.get(offset)
        if s is None:
            s = self.slots[offset] = Slot(size, kind, pointer, element, link, count)
            return s
        # the same offset seen again: the widest access wins; what one access knows, the slot knows
        if size > s.size:
            s.size, s.kind = size, kind
        elif size == s.size and s.kind == "i":
            s.kind = kind
        s.pointer |= pointer
        s.link |= link
        s.element = s.element or element
        s.count = max(s.count, count)
        return s

    def merge(self, other: "Layout", shift: int = 0):
        for o, s in other.slots.items():
            t = self.add(o + shift, s.size, s.kind, s.pointer, s.element, s.link, s.count)
            t.flags |= s.flags
            t.call = t.call or s.call
            t.ctype = t.ctype or s.ctype
            t.names += [n for n in s.names if n not in t.names]
        if other.stride and not shift:
            self.stride = self.stride or other.stride
        self.size = max(self.size, other.size + shift if other.size else 0)
        self.count = max(self.count, other.count)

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


def layout_of(accesses: list[Access], links: set[int] = frozenset(), count=lambda bound: 0) -> Layout:
    """the layout these accesses describe; count: how many elements an index bound means (c8 -> 8)"""
    lay = Layout()
    plain = [a for a in accesses if not a.element]
    indexed = [a for a in accesses if a.element]
    if indexed and not plain:
        # only indexed: the pointer points to array elements (unrolled loops step by a multiple of one); an index
        # in bytes (element -1) says nothing of the elements' size
        known = [a.element for a in indexed if a.element > 0]
        e = min(known) if known else min(a.size for a in indexed)
        if all(k % e == 0 for k in known) and all(a.offset % e + a.size <= e for a in indexed):
            lay.stride = lay.size = e
            for a in indexed:
                lay.add(a.offset % e, a.size, a.kind, a.pointer, 0, False)
                if a.element == e:
                    lay.count = max(lay.count, count(a.bound))
            return lay
    for a in plain:
        lay.add(a.offset, a.size, a.kind, a.pointer, 0, a.offset in links)
    for a in indexed:
        lay.add(a.offset, a.size, a.kind, a.pointer, a.element if a.element > 0 else a.size, False,
                count(a.bound) if a.element > 0 else 0)
    return lay


def _bound(bound: str) -> int:
    return int(bound[1:]) if bound.startswith("c") else 0


# ------------------------------------------------------------------------------------------ recovery ---

Node = tuple  # (function, root): root p<parameter>, c<call address>, r (the return value)


def describe(node) -> str:
    f, root = node
    if root == "r":
        return f"{f:x} return value"
    if "." in root:
        base, *path = root.split(".")
        return describe((f, base)) + "".join(f", the pointer at +{o}" for o in path)
    if root.startswith("p"):
        return f"{f:x} parameter {int(root[1:]) + 1}"
    return f"{f:x} result of the call at {root[1:]}"


@dataclass
class Group:
    """the places that hold the same pointer, and the type recovered for them"""
    members: list
    layout: Layout
    name: str = ""


@dataclass
class Recovery:
    groups: list[Group] = field(default_factory=list)
    prototypes: dict[int, str] = field(default_factory=dict)        # function -> new declaration
    call_types: dict[int, str] = field(default_factory=dict)        # call address -> the prototype given there
    types: str = ""                                                 # the C of the new types
    structures: list[str] = field(default_factory=list)             # their names ("struct auto_f_1")

    def summary(self) -> str:
        return "\n".join(f"{g.name}: " + ", ".join(describe(m) for m in g.members) for g in self.groups)


def _plain_name(name: str | None) -> str:
    """a function's name without import and thunk decorations (__imp_malloc, j_malloc, _malloc@4)"""
    if not name:
        return ""
    for prefix in ("__imp_", "__imp__", "j_", "_imp__"):
        if name.startswith(prefix):
            name = name[len(prefix):]
    if name in ALLOCATORS or name in FILLERS:
        return name
    return re.sub(r"@\d+$", "", name).lstrip("_") if not name.startswith("?") else name


def _field_name(param_name: str | None) -> str | None:
    """a library function's parameter name, when it says something about a field (seconds, hWnd)"""
    if not param_name:
        return None
    n = param_name.lstrip("_")
    if len(n) < 3 or not re.fullmatch(r"[A-Za-z]\w*", n) or n.lower() in VAGUE \
            or re.fullmatch(r"(param|arg|a|p|in_|unaff_)_?\d+", n.lower()):
        return None
    return n


def _specific(t) -> bool:
    """a pointer type that says more than void * (a structure, an array's elements)"""
    r = t.resolved
    if not isinstance(r, typesys.Pointer):
        return False
    target = r.target.resolved
    return not (isinstance(target, typesys.Prim) and target.meta in ("v", "x"))


class Recoverer:
    def __init__(self, program):
        self.p = program
        self.cache: dict[int, FunctionAccesses | None] = {}
        self.callers_cache: dict[int, list[int]] = {}
        self.provisional: set[int] = set()       # functions given a stand-in prototype in the decompiler
        self.visiting: set[int] = set()          # functions whose callees are being prepared
        self.pointer_size = program.binary.bits // 8

    # ------------------------------------------------------------------------------- what is known ---
    def _raw(self, address: int) -> FunctionAccesses | None:
        try:
            return function_accesses(self.p, address)
        except Exception:
            return None

    def accesses(self, address: int) -> FunctionAccesses | None:
        """what the function does with its pointers; its callees' parameters known first, so that the decompiler
        sees what the function hands them (a pointer it got and passes on unchanged sets no register the
        decompiler would notice)"""
        if address not in self.cache:
            self.visiting.add(address)
            try:
                self.prepare(address)
            finally:
                self.visiting.discard(address)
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
            # the callee's own analysis, its callees prepared first (each function is decompiled once); a call
            # back into a function being prepared uses what the decompiler finds without
            if c in self.cache or (c not in self.visiting and len(self.visiting) < 24):
                fa = self.accesses(c)
            else:
                fa = self._raw(c)
            if fa is None:
                continue
            decl = _prototype(self.p, fa, {}, None, f"sub_{c:x}")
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
        """a function whose prototype comes from the system or a library: its types stay"""
        if address in self.p.prototypes():
            return False
        return self.p.prototype(address) is not None

    def followable(self, address: int | None) -> bool:
        """a function of the program whose parameters and return value can take the type"""
        f = self.p.analysis.functions.get(address) if address is not None else None
        return f is not None and not f.thunk_of and not self.typed_elsewhere(address)

    def name_of(self, address: int | None) -> str:
        return _plain_name(self.p.name_of(address)) if address is not None else ""

    def param_count(self, address: int, index: int) -> int:
        """the constant its callers give a function's parameter (the largest), 0 if none does"""
        n = 0
        for c in self.callers(address):
            ca = self.accesses(c)
            if ca is None:
                continue
            for call in ca.calls.values():
                if call.callee == address and index in call.consts and 0 < call.consts[index] < 0x100000:
                    n = max(n, call.consts[index])
        return n

    # ------------------------------------------------------------------------------------- groups ---
    def valid(self, node) -> bool:
        f, root = node
        fa = self.accesses(f)
        if fa is None:
            return False
        if root == "r":
            return fa.ret_size in (0, self.pointer_size)
        if "." in root:
            return root in fa.roots
        if root.startswith("p"):
            i = int(root[1:])
            return any(p.index == i and p.size == self.pointer_size for p in fa.params)
        return True

    def neighbours(self, node) -> list:
        f, root = node
        fa = self.accesses(f)
        out = []
        if fa is None:
            return out
        if root == "r":
            for rt, off in fa.returns:                       # what the function returns
                if off == 0:
                    out.append((f, rt))
            for c in self.callers(f):                        # the results of the calls to it
                ca = self.accesses(c)
                if ca is not None:
                    out += [(c, f"c{site:x}") for site, call in ca.calls.items() if call.callee == f]
            return out
        for rt, off, site, callee, arg in fa.passes:         # handed on to a callee
            if rt == root and off == 0 and self.followable(callee):
                out.append((callee, f"p{arg}"))
        for rt, off in fa.returns:                           # returned
            if rt == root and off == 0:
                out.append((f, "r"))
        for rt, off, held in fa.holds:                       # stored in a field, then loaded from it in here
            if held == root:
                out.append((f, f"{rt}.{off:x}"))
            elif f"{rt}.{off:x}" == root:
                out.append((f, held))
        if "." in root:                                      # a pointer loaded from a field: no more ways
            return out
        if root.startswith("p"):                             # received from a caller
            i = int(root[1:])
            if self.followable(f):
                for c in self.callers(f):
                    ca = self.accesses(c)
                    if ca is not None:
                        out += [(c, rt) for rt, off, site, callee, arg in ca.passes
                                if callee == f and arg == i and off == 0]
        else:                                                # the result of a call: what that function returns
            call = fa.calls.get(int(root[1:], 16))
            if call is not None and self.followable(call.callee):
                out.append((call.callee, "r"))
        return out

    def _bfs(self, seen: list, todo: list):
        while todo and len(seen) < MAX_FUNCTIONS:
            for m in self.neighbours(todo.pop()):
                if m not in seen and self.valid(m):
                    seen.append(m)
                    todo.append(m)

    def targets(self, members) -> dict[int, set[int]]:
        """offset -> the functions whose address is stored in that field (the functions it calls)"""
        out = defaultdict(set)
        for f, root in members:
            fa = self.accesses(f)
            if fa is None:
                continue
            for off, consts in fa.stores.get(root, {}).items():
                out[off] |= {c for c in consts if self.followable(c)}
        return out

    def called_with(self, members, off: int) -> list[tuple[int, str]]:
        """the arguments, among the members, that calls through the function pointer at off get: (index, root
        of the member) for each"""
        out = []
        for f, root in members:
            fa = self.accesses(f)
            if fa is None or off not in fa.icalls.get(root, {}):
                continue
            site = fa.icalls[root][off][0]
            for rt, o, st, callee, arg in fa.passes:
                if st == site and o == 0 and callee is None and (f, rt) in members:
                    out.append((arg, rt))
        return out

    def group(self, start, propagate: bool = True) -> list:
        """the places the pointer in start goes through, as is (offset 0), every way; the functions a field
        holds and calls with the pointer (it->visit(it), visit = show) get it too"""
        seen = [start]
        if not propagate:
            return seen
        self._bfs(seen, [start])
        while len(seen) < MAX_FUNCTIONS:
            new = []
            for off, funcs in self.targets(seen).items():
                for arg, _ in self.called_with(seen, off):
                    new += [(t, f"p{arg}") for t in funcs if (t, f"p{arg}") not in seen and self.valid((t, f"p{arg}"))]
            if not new:
                break
            new = list(dict.fromkeys(new))
            seen += new
            self._bfs(seen, list(new))
        return seen

    def nested(self, members, off: int) -> list:
        """the places holding the pointer stored in the members' field at off (a structure inside)"""
        start = []
        for f, root in members:
            fa = self.accesses(f)
            if fa is None or root == "r":
                continue
            n = f"{root}.{off:x}"
            if n in fa.roots and len(n.split(".")) <= 4:
                start.append((f, n))
            start += [(f, held) for rt, o, held in fa.holds if rt == root and o == off]
        seen = list(dict.fromkeys(start))
        self._bfs(seen, list(seen))
        return seen

    def user_type(self, node) -> str | None:
        """the type the user (or an earlier recovery) gave this place, when it is a structure or an array's
        elements: it is kept, and handed on"""
        f, root = node
        p = self.p
        if "." in root:                              # a pointer loaded from a field: the field's type decides
            return None
        if root.startswith("c"):
            site = int(root[1:], 16)
            func = p.call_type(site)
            if func is None:                         # a library function's own return type, when precise
                fa = self.accesses(f)
                call = fa.calls.get(site) if fa is not None else None
                if call is not None and call.callee is not None and self.typed_elsewhere(call.callee):
                    func = p.prototype(call.callee)
            return str(func.ret) if func is not None and _specific(func.ret) else None
        if f not in p.prototypes():
            return None
        func = p.prototype(f)
        if func is None:
            return None
        if root == "r":
            return str(func.ret) if _specific(func.ret) else None
        i = int(root[1:])
        if i >= len(func.params):
            return None
        t = func.params[i][1]
        return str(t) if _specific(t) else None

    # ------------------------------------------------------------------------------------- layouts ---
    def layout(self, members) -> Layout:
        lay = Layout()
        for f, root in members:
            fa = self.accesses(f)
            if fa is None or root == "r":
                continue

            def count(bound, f=f):
                if bound.startswith("p"):
                    return self.param_count(f, int(bound[1:]))
                return _bound(bound)
            one = layout_of(fa.accesses.get(root, []), fa.links.get(root, set()), count)
            self._hints(one, fa, root)
            lay.merge(one)
            lay.size = max(lay.size, self.object_size(fa, root))
        return lay

    def object_size(self, fa: FunctionAccesses, root: str) -> int:
        """the size of what the pointer points to, when an allocation or a whole fill or copy says it"""
        size = 0
        if root.startswith("c") and "." not in root:
            call = fa.calls.get(int(root[1:], 16))
            args = ALLOCATORS.get(self.name_of(call.callee)) if call is not None else None
            if args and all(a in call.consts for a in args):
                n = 1
                for a in args:
                    n *= call.consts[a]
                if 0 < n < 0x1000000:
                    return n
        for rt, off, site, callee, arg in fa.passes:
            k = FILLERS.get(self.name_of(callee))
            call = fa.calls.get(site)
            if rt == root and off == 0 and k is not None and arg == 0 and call is not None and k in call.consts:
                if 0 < call.consts[k] < 0x1000000:
                    size = max(size, call.consts[k])
        return size

    def _hints(self, lay: Layout, fa: FunctionAccesses, root: str):
        """names and types from what is done with the fields"""
        p = self.p
        for o in fa.flags.get(root, ()):
            if o in lay.slots:
                lay.slots[o].flags = True
        for o, (site, nargs, size) in fa.icalls.get(root, {}).items():
            if o in lay.slots:
                lay.slots[o].call = (site, nargs, size, root)
        for rt, o, site, callee, arg in fa.uses:              # a field's value given to a function
            s = lay.slots.get(o)
            if rt != root or s is None or callee is None:
                continue
            func = p.prototype(callee)
            if func is None or arg >= len(func.params):
                continue
            name, t = func.params[arg]
            n = _field_name(name)
            if n and n not in s.names:
                s.names.append(n)
            if self.typed_elsewhere(callee) and t.size == s.size and not s.ctype and _usable(p, str(t)):
                s.ctype = str(t)
        for rt, o, site, callee in fa.froms:                  # a function's result stored in a field
            s = lay.slots.get(o)
            if rt != root or s is None or callee is None or not self.typed_elsewhere(callee):
                continue
            func = p.prototype(callee)
            if func is not None and func.ret.size == s.size and not s.ctype and _usable(p, str(func.ret)):
                s.ctype = str(func.ret)
        for rt, o, site, callee, arg in fa.passes:            # a field's address given to a function
            if rt != root or o == 0 or callee is None:
                continue
            func = p.prototype(callee)
            name = func.params[arg][0] if func is not None and arg < len(func.params) else None
            s = lay.slots.get(o)
            if s is None:
                s = lay.add(o, 1, "i", False, 1 if "str" in self.name_of(callee).lower() else 0)
            n = _field_name(name)
            if n and n not in s.names:
                s.names.append(n)
            if "str" in self.name_of(callee).lower() or "print" in self.name_of(callee).lower():
                if "text" not in s.names:
                    s.names.append("text")

    def embedded(self, members) -> dict[int, tuple]:
        """offset -> (callee, root) where a function receives a pointer inside the structure"""
        out = {}
        for f, root in members:
            fa = self.accesses(f)
            if fa is None:
                continue
            for rt, off, site, callee, arg in fa.passes:
                if rt == root and off > 0 and self.followable(callee):
                    out.setdefault(off, (callee, f"p{arg}"))
        return out


def _usable(program, t: str) -> bool:
    try:
        return program.types.lookup(t).size > 0
    except Exception:
        return False


def _ident(text: str) -> str:
    s = re.sub(r"\W+", "_", text).strip("_")
    return s if s and not s[0].isdigit() else f"f_{s}"


def _scalar(s: Slot, self_type: str | None) -> str:
    if s.link and self_type:
        return f"{self_type} *"
    if s.ctype:
        return s.ctype
    if s.pointer or s.kind == "p":
        return "void *"
    if s.kind == "f" and s.size in (4, 8):
        return "float" if s.size == 4 else "double"
    if s.flags and s.size in (1, 2, 4, 8):
        return {1: "unsigned char", 2: "unsigned short", 4: "unsigned int", 8: "unsigned long long"}[s.size]
    return {1: "char", 2: "short", 4: "int", 8: "long long"}.get(s.size, "")


def _value_type(size: int, kind: str, pointer: bool) -> str:
    if kind == "v" or size == 0:
        return "void"
    if pointer or kind == "p":
        return "void *"
    if kind == "f" and size in (4, 8):
        return "float" if size == 4 else "double"
    return {1: "char", 2: "short", 4: "int", 8: "long long"}.get(size, "long long" if size > 4 else "int")


def _decl(t: str, name: str) -> str:
    if "{name}" in t:                       # a function pointer: void (*{name})(int)
        return t.replace("{name}", name)
    return f"{t}{name}" if t.endswith("*") else f"{t} {name}"


def _size(lib, t: str) -> int:
    try:
        return lib.lookup(t).size
    except Exception:
        return {"char": 1, "short": 2, "int": 4, "long long": 8, "float": 4, "double": 8}.get(t, 0)


def _names(fields: list[tuple[int, Slot]]) -> dict[int, str]:
    """a name for each field: what its uses say, field_<offset> otherwise; unique"""
    wanted = {}
    links = 0
    for o, s in fields:
        if s.link:
            wanted[o] = ("next", "prev")[links] if links < 2 else ""
            links += 1
        elif s.call:
            wanted[o] = "func"
        elif s.names:
            wanted[o] = s.names[0]
        elif s.flags:
            wanted[o] = "flags"
        else:
            wanted[o] = ""
    taken = defaultdict(int)
    for n in wanted.values():
        if n:
            taken[n] += 1
    out = {}
    for o, n in wanted.items():
        out[o] = (n if taken[n] == 1 else f"{n}_{o:x}") if n else f"field_{o:x}"
    return out


def user_type(program, address: int, index: int) -> str | None:
    """the type the user gave parameter index of the function at address, when it says more than a plain pointer
    or an integer (a structure, an array's elements)"""
    return Recoverer(program).user_type((address, f"p{index}"))


def recover(program, address, param: int | None = None, propagate: bool = True, apply: bool = True,
            create: bool = True, locals_: bool = True) -> Recovery:
    """structures and arrays for the pointers the function at address (or each function of a list) gets: its
    parameters (only parameter `param`, 0-based, when given) and, with locals_, the results of the calls it makes
    (malloc...); shared with the functions the pointers go through when propagate. A place the user already typed
    keeps its type and hands it on. apply: add the types to the project and set the prototypes. create=False: no
    new structure, only the user's types handed on."""
    r = Recoverer(program)
    rec = Recovery()
    addresses = [address] if isinstance(address, int) else list(address)
    lib = program.types
    taken = set(lib.tags) | set(lib.typedefs)
    types: dict = {}                                 # node -> type
    sizes: dict[str, int] = {}                       # the size of each new type
    decls: list[str] = []
    done: set = set()
    func_name = dict(program.function_names())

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
            if r.user_type(m) is None:
                types[m] = t

    def tag_for(members) -> str:
        for f, root in members:                      # a function returning the pointer names it best
            if root == "r":
                return f"auto_{_ident(func_name.get(f) or f'sub_{f:x}')}"
        f, root = members[0]
        base = f"auto_{_ident(func_name.get(f) or f'sub_{f:x}')}"
        return f"{base}_{int(root[1:]) + 1}" if root.startswith("p") and "." not in root else base

    building: list[tuple[set, str]] = []            # the structures being made (for pointers back to them)

    def build(members, depth=0, hint: str | None = None) -> str | None:
        """the type of the pointer the members hold ("struct x *", "int *"), declaring what it needs"""
        for m in members:
            t = r.user_type(m)
            if t is not None:
                return t
        if not create:
            return None
        lay = r.layout(members)
        if not lay.slots:
            return None
        sub = r.embedded(members) if depth < 3 else {}
        one = lay.scalar()
        fields = lay.fields()
        if not sub and not any(s.link or s.call for _, s in fields) and (
                one is not None or (len(fields) == 1 and fields[0][0] == 0 and not fields[0][1].element
                                    and not lay.stride and not lay.size)):
            # the elements of an array of values, or one value read whole: a pointer to that value
            t = _scalar(one or fields[0][1], None)
            if not t:
                return None
            ptr = f"{t} *" if not t.endswith("*") else f"{t}*"
            if one is not None:
                sizes[ptr] = lay.count       # how many elements, when known (for a field holding them)
            return ptr
        if not fields and not sub:
            return None
        tag = new_tag(hint or tag_for(members))
        self_t = f"struct {tag}"
        building.append((set(members), self_t))
        try:
            return declare(members, depth, tag, self_t, lay, sub, fields)
        finally:
            building.pop()

    def declare(members, depth, tag, self_t, lay, sub, fields) -> str | None:
        # what callees see inside the structure: their own types, placed as fields
        inner: dict[int, tuple[str, int]] = {}
        for off, node in sorted(sub.items()):
            m = r.group(node, propagate)
            known = next((types.get(x) or r.user_type(x) for x in m if x in done), None)
            m = [x for x in m if x not in done]
            if known:                                # a type the callee already got
                assign(m, known)
                if known.endswith("*"):
                    inner[off] = (known[:-1].strip(), sizes.get(known, 0))
                continue
            if not m:
                continue
            t = build(m, depth + 1)
            if t is not None and t.endswith("*"):
                assign(m, t)
                inner[off] = (t[:-1].strip(), sizes.get(t, 0))
        # the structures the fields point to (a pointer loaded from a field, then used: state in a z_stream)
        pointed: dict[int, str] = {}
        for o, s in fields:
            if depth >= 3 or s.call is not None or s.element or not (s.pointer or s.kind == "p"):
                continue
            nm = r.nested(members, o)
            if not nm:
                continue
            if s.link:                               # the structure itself: what holds it gets its type
                assign([x for x in nm if x not in done], f"{self_t} *")
                continue
            t = next((f"{bt} *" for ms, bt in building if any(x in ms for x in nm)), None)
            if t is None:
                t = next((types.get(x) or r.user_type(x) for x in nm if x in done), None)
            todo = [x for x in nm if x not in done]
            if t is None and todo:
                t = build(todo, depth + 1, f"{tag}_{o:x}")
            if t is not None:
                assign(todo, t)
                pointed[o] = t
        names = _names(fields)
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
            name = names.get(o, f"field_{o:x}")
            if o in inner and inner[o][0] != self_t:
                elem, known_count = inner[o]
                esize = size_of(elem)
                if esize:
                    # a callee's pointer to elements: an array of them up to the next field or the end, as many as
                    # the callee's index goes over, at least one
                    count = known_count if known_count and (not room or known_count * esize <= room) \
                        else (room // esize if room else 1)
                    array = count > 1 or not elem.startswith(("struct ", "union "))
                    lines.append(f"    {_decl(elem, f'{name}[{max(count, 1)}]' if array else name)};")
                    pos = o + esize * max(count, 1)
                    continue
            s = by_off.get(o)
            if s is None:
                pos = o
                continue
            if s.call is not None:
                site, nargs, rsize, root = s.call
                args = []
                for j in range(nargs):
                    same = any(rt == root and off == 0 and st == site and a == j
                               for m in members for rt, off, st, c, a in (r.accesses(m[0]) or FunctionAccesses(0)).passes)
                    args.append(f"{self_t} *" if same else "void *")
                ret = {0: "void", 4: "int", 8: "long long"}.get(rsize, "void")
                lines.append(f"    {ret} (*{name})({', '.join(args) or 'void'});")
                pos = o + max(s.size, r.pointer_size)
                continue
            t = pointed.get(o) or _scalar(s, self_t)
            if not t:
                lines.append(f"    char {name}[{s.size}];")
                pos = o + s.size
            elif s.element:
                esize = s.element if s.element == s.size else s.size
                count = s.count if s.count and (not room or s.count * esize <= room) \
                    else (room // esize if room else 1)
                tt = t if esize == s.size else "char"
                lines.append(f"    {_decl(tt, f'{name}[{max(count, 1)}]')};")
                pos = o + esize * max(count, 1)
            else:
                lines.append(f"    {_decl(t, name)};")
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

    starts = []
    for a in addresses:
        fa = r.accesses(a)
        if fa is None:
            continue
        for p in fa.params:
            if param is None or p.index == param:
                if p.pointer and p.size == r.pointer_size:
                    starts.append((a, f"p{p.index}"))
        if locals_ and param is None:
            starts += [(a, root) for root in fa.accesses if root.startswith("c") and "." not in root]
    for start in starts:
        if start in done:
            continue
        members = [m for m in r.group(start, propagate) if m not in done]
        if not members:
            continue
        t = build(members)
        if t is None:
            continue
        assign(members, t)
        rec.groups.append(Group(members, r.layout(members), t))
    rec.types = "\n\n".join(decls)
    # the prototypes of every function a type went to, and the types of the calls whose callee keeps its own
    for f in sorted({f for f, root in types if not root.startswith("c") and "." not in root}):
        params = {int(root[1:]): t for (g, root), t in types.items()
                  if g == f and root.startswith("p") and "." not in root}
        decl = _prototype(program, r.accesses(f), params, types.get((f, "r")), func_name.get(f) or f"sub_{f:x}")
        if decl and decl != program.prototypes().get(f):
            rec.prototypes[f] = decl
    for (f, root), t in types.items():
        if not root.startswith("c") or "." in root:
            continue
        site = int(root[1:], 16)
        fa = r.accesses(f)
        call = fa.calls.get(site) if fa is not None else None
        if call is None or call.callee is None or (call.callee, "r") in types:
            continue
        func = program.prototype(call.callee)
        if func is None:
            continue
        name = _ident(r.name_of(call.callee) or f"sub_{call.callee:x}")
        args = ", ".join(pt.c(n or f"param_{k + 1}") for k, (n, pt) in enumerate(func.params)) or "void"
        if func.varargs:
            args += ", ..."
        rec.call_types[site] = f"{_decl(t, name)}({args})"
    r.finish()
    if apply and (rec.types or rec.prototypes or rec.call_types):
        if rec.types:
            program.add_local_types(rec.types)
        for f, decl in rec.prototypes.items():
            program.set_prototype(f, decl)
        for site, decl in rec.call_types.items():
            program.set_call_type(site, decl)
    return rec


def _prototype(program, fa: FunctionAccesses | None, types: dict[int, str], ret: str | None, name: str) -> str | None:
    """the function's declaration with these parameter (and return) types, the user's prototype kept for the rest"""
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
        if ret:
            return _decl(ret, f"{conv}{ident}({args})")
        return old.ret.c(f"{conv}{ident}({args})")
    params = []
    for p in sorted(fa.params, key=lambda p: p.index):
        t = types.get(p.index) or _value_type(p.size, p.kind, p.pointer)
        params.append(_decl(t, f"param_{p.index + 1}"))
    rt = ret or _value_type(fa.ret_size, fa.ret_kind, False)
    return f"{_decl(rt, ident)}({', '.join(params) or 'void'})"


# ------------------------------------------------------------------------------------- renaming fields ---

def rename_field(program, struct: str, old: str, new: str):
    """rename a field of one of the project's structures (struct: "struct x" or "x")"""
    if not re.fullmatch(r"[A-Za-z_]\w*", new):
        raise ValueError(f"{new!r} is not a C name")
    tag = struct.split()[-1]
    t = program.types.get(tag)
    s = t.resolved if t is not None else None
    if not isinstance(s, typesys.Struct):
        raise ValueError(f"no structure {struct}")
    names = [f.name for f in s.fields]
    if old not in names:
        raise ValueError(f"{struct} has no field {old}")
    if new in names and new != old:
        raise ValueError(f"{struct} already has a field {new}")
    source = program.local_types()
    m = re.search(r"\b(struct|union)\s+" + re.escape(tag) + r"\s*\{", source)
    if m is None:
        raise ValueError(f"{struct} is not one of the project's types")
    depth, i = 0, m.end() - 1
    while i < len(source):
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0:
                break
        i += 1
    body = re.sub(r"\b" + re.escape(old) + r"\b", new, source[m.end():i])
    program.set_local_types(source[:m.end()] + body + source[i:])


def field_at(program, text: str, position: int) -> tuple[str, str] | None:
    """the structure and field named at position in decompiled C (p->field_8, s.count, p[i].next): which
    structure holds a field of that name, the declared type of the expression decides when several do"""
    m = None
    for x in re.finditer(r"(->|\.)\s*([A-Za-z_]\w*)", text):
        if x.start(2) <= position <= x.end(2):
            m = x
            break
    if m is None:
        return None
    name = m.group(2)
    owners = [t for t in program.types.user_types()
              if isinstance(t, typesys.Struct) and any(f.name == name for f in t.fields)]
    if not owners:
        return None
    if len(owners) > 1:
        # the variable before the field: its declared type in the function
        before = text[:m.start()]
        v = re.search(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*$", before)
        if v:
            decl = re.search(r"\b(?:struct\s+)?(\w+)\s*\*+\s*" + re.escape(v.group(1)) + r"\b", text)
            if decl:
                for t in owners:
                    if t.tag == decl.group(1):
                        return (str(t), name)
    return (str(owners[0]), name)

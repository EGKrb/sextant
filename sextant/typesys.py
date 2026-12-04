"""C types: a parser for C declarations (struct, union, enum, typedef, function prototypes) and the layout of
the types for the binary's data model (pointer, long and wchar_t sizes, alignment, #pragma pack, bit fields).

    lib = TypeLibrary(DataModel.for_binary(binary))
    lib.parse("struct point { int x, y; }; typedef struct point *PPOINT;")
    t = lib.lookup("PPOINT")            # Typedef -> Pointer -> Struct
    lib.lookup("struct point").fields   # [Field(name='x', offset=0 ...), Field(name='y', offset=4 ...)]
    f = lib.parse_prototype("int __stdcall send(SOCKET s, const char *buf, int len, int flags)")
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


class CParseError(ValueError):
    def __init__(self, message: str, line: int = 0):
        super().__init__(f"line {line}: {message}" if line else message)
        self.line = line


# ------------------------------------------------------------------------------------------------- types ---

class CType:
    size: int = 0
    align: int = 1

    @property
    def resolved(self) -> "CType":
        """the type under its typedefs"""
        return self

    def c(self, name: str = "") -> str:
        if not name:
            return str(self)
        return f"{self}{name}" if name.startswith("[") else f"{self} {name}"


@dataclass(eq=False)
class Prim(CType):
    name: str                 # its C name: int, unsigned int, char, double...
    meta: str                 # i (signed), u (unsigned), f (float), c (char), w (wide char), b (bool), v (void),
                              # x (undefined), code
    size: int = 0
    align: int = 1

    def __str__(self):
        return self.name


@dataclass(eq=False)
class Pointer(CType):
    target: CType
    size: int = 8
    align: int = 8

    def __str__(self):
        return self.c()

    def c(self, name=""):
        inner = f"*{name}"
        t = self.target
        if isinstance(t, (Array, Func)):
            return t.c(f"({inner})")
        return t.c(inner) if isinstance(t, Pointer) else f"{t} {inner}"


@dataclass(eq=False)
class Array(CType):
    elem: CType
    count: int

    @property
    def size(self):
        return self.elem.size * self.count

    @property
    def align(self):
        return self.elem.align

    def __str__(self):
        return self.c()

    def c(self, name=""):
        return self.elem.c(f"{name}[{self.count}]")


@dataclass(eq=False)
class Field:
    name: str
    type: CType
    offset: int
    bit_offset: int | None = None     # bit fields: the first bit within the storage unit at offset
    bits: int | None = None


@dataclass(eq=False)
class Struct(CType):
    tag: str
    union: bool = False
    fields: list[Field] = field(default_factory=list)
    size: int = 0
    align: int = 1
    complete: bool = False
    anonymous: bool = False

    @property
    def keyword(self):
        return "union" if self.union else "struct"

    def __str__(self):
        return f"{self.keyword} {self.tag}"

    def field_at(self, offset: int) -> Field | None:
        """the field that covers offset (the first of a union)"""
        for f in self.fields:
            if f.offset <= offset < f.offset + max(f.type.size, 1):
                return f
        return None

    def definition(self) -> str:
        lines = [f"{self.keyword} {self.tag} {{"]
        for f in self.fields:
            bits = f" : {f.bits}" if f.bits is not None else ""
            lines.append(f"    {f.type.c(f.name)}{bits};    // +{f.offset:#x}")
        lines.append(f"}};    // size {self.size:#x}")
        return "\n".join(lines)


@dataclass(eq=False)
class Enum(CType):
    tag: str
    values: dict[str, int] = field(default_factory=dict)
    size: int = 4
    align: int = 4
    anonymous: bool = False

    def __str__(self):
        return f"enum {self.tag}"

    def name_of(self, value: int) -> str | None:
        for k, v in self.values.items():
            if v == value:
                return k
        return None


@dataclass(eq=False)
class Typedef(CType):
    name: str
    target: CType

    @property
    def size(self):
        return self.target.size

    @property
    def align(self):
        return self.target.align

    @property
    def resolved(self):
        return self.target.resolved

    def __str__(self):
        return self.name


@dataclass(eq=False)
class Func(CType):
    ret: CType
    params: list[tuple[str, CType]] = field(default_factory=list)
    varargs: bool = False
    conv: str | None = None       # __cdecl, __stdcall, __fastcall, __thiscall, __vectorcall
    name: str = ""                # the name a prototype declares
    size: int = 1
    align: int = 1

    def __str__(self):
        return self.c()

    def c(self, name=""):
        args = ", ".join(t.c(n) for n, t in self.params)
        if self.varargs:
            args = f"{args}, ..." if args else "..."
        conv = f"{self.conv} " if self.conv else ""
        return self.ret.c(f"{conv}{name}({args or 'void'})")


# ---------------------------------------------------------------------------------------------- the model ---

@dataclass
class DataModel:
    pointer: int = 8
    long: int = 8
    wchar: int = 4
    long_double: int = 16
    windows: bool = False
    big_endian: bool = False
    max_align: int = 16          # i386 System V aligns 8-byte types on 4

    @classmethod
    def for_binary(cls, binary) -> "DataModel":
        p = binary.bits // 8 if binary.bits in (16, 32, 64) else 4
        windows = binary.format == "PE" or binary.compiler == "windows"
        m = cls(pointer=p, long=4 if windows or p < 8 else 8, wchar=2 if windows else 4,
                long_double=8 if windows else (12 if p == 4 else 16), windows=windows, big_endian=binary.big_endian)
        if p == 4 and not windows and binary.processor == "x86":
            m.max_align = 4
        return m


CONVENTIONS = {"__cdecl", "__stdcall", "__fastcall", "__thiscall", "__vectorcall", "__pascal"}
QUALIFIERS = {"const", "volatile", "restrict", "__restrict", "__restrict__", "__unaligned", "__ptr32", "__ptr64",
              "__const", "__volatile__", "_Nullable", "_Nonnull", "__w64", "__sptr", "__uptr"}
STORAGE = {"typedef", "extern", "static", "inline", "__inline", "__inline__", "__forceinline", "register", "auto",
           "_Thread_local", "__thread"}
PRIM_WORDS = {"void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "_Bool", "bool",
              "__int8", "__int16", "__int32", "__int64", "__int128", "wchar_t", "char8_t", "char16_t", "char32_t",
              "__signed", "__signed__", "__unsigned"}

# the usual typedefs of C and Windows headers (their definitions are the public ABI)
STANDARD_TYPEDEFS = """
typedef signed char int8_t; typedef unsigned char uint8_t; typedef short int16_t; typedef unsigned short uint16_t;
typedef int int32_t; typedef unsigned int uint32_t; typedef long long int64_t; typedef unsigned long long uint64_t;
typedef __intptr intptr_t; typedef __uintptr uintptr_t; typedef __uintptr size_t; typedef __intptr ssize_t;
typedef __intptr ptrdiff_t; typedef long off_t;
"""
WINDOWS_TYPEDEFS = """
typedef unsigned char BYTE; typedef unsigned char UCHAR; typedef char CHAR; typedef unsigned short WORD;
typedef unsigned short USHORT; typedef short SHORT; typedef wchar_t WCHAR; typedef unsigned long DWORD;
typedef unsigned long ULONG; typedef long LONG; typedef int INT; typedef unsigned int UINT; typedef int BOOL;
typedef unsigned char BOOLEAN; typedef unsigned long long QWORD; typedef unsigned long long ULONGLONG;
typedef long long LONGLONG; typedef unsigned long long DWORD64; typedef unsigned __int64 ULONG64;
typedef __intptr INT_PTR; typedef __uintptr UINT_PTR; typedef __intptr LONG_PTR; typedef __uintptr ULONG_PTR;
typedef __uintptr DWORD_PTR; typedef __uintptr SIZE_T; typedef __intptr SSIZE_T; typedef float FLOAT;
typedef void VOID; typedef void *PVOID; typedef void *LPVOID; typedef const void *LPCVOID; typedef void *HANDLE;
typedef HANDLE HMODULE; typedef HANDLE HINSTANCE; typedef HANDLE HWND; typedef HANDLE HKEY; typedef HANDLE HDC;
typedef HANDLE HMENU; typedef HANDLE HICON; typedef HANDLE HBRUSH; typedef HANDLE HFONT; typedef HANDLE HGLOBAL;
typedef HANDLE HLOCAL; typedef HANDLE HCURSOR; typedef HANDLE HBITMAP;
typedef char *LPSTR; typedef const char *LPCSTR; typedef wchar_t *LPWSTR; typedef const wchar_t *LPCWSTR;
typedef BYTE *PBYTE; typedef BYTE *LPBYTE; typedef DWORD *PDWORD; typedef DWORD *LPDWORD; typedef WORD *PWORD;
typedef BOOL *PBOOL; typedef ULONG *PULONG; typedef LONG *PLONG; typedef HANDLE *PHANDLE; typedef SIZE_T *PSIZE_T;
typedef long HRESULT; typedef long NTSTATUS; typedef UINT_PTR WPARAM; typedef LONG_PTR LPARAM;
typedef LONG_PTR LRESULT; typedef WORD ATOM; typedef DWORD COLORREF; typedef UINT_PTR SOCKET;
typedef struct _GUID { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } GUID, IID, CLSID;
typedef struct _UNICODE_STRING { USHORT Length; USHORT MaximumLength; PWSTR_ Buffer; } UNICODE_STRING;
typedef struct _LIST_ENTRY { struct _LIST_ENTRY *Flink; struct _LIST_ENTRY *Blink; } LIST_ENTRY;
typedef union _LARGE_INTEGER { struct { DWORD LowPart; LONG HighPart; }; LONGLONG QuadPart; } LARGE_INTEGER;
typedef struct _FILETIME { DWORD dwLowDateTime; DWORD dwHighDateTime; } FILETIME;
typedef struct _SYSTEMTIME { WORD wYear; WORD wMonth; WORD wDayOfWeek; WORD wDay; WORD wHour; WORD wMinute;
    WORD wSecond; WORD wMilliseconds; } SYSTEMTIME;
typedef struct _RECT { LONG left; LONG top; LONG right; LONG bottom; } RECT;
typedef struct _POINT { LONG x; LONG y; } POINT;
typedef struct _CRITICAL_SECTION { PVOID DebugInfo; LONG LockCount; LONG RecursionCount; HANDLE OwningThread;
    HANDLE LockSemaphore; ULONG_PTR SpinCount; } CRITICAL_SECTION;
"""


# ------------------------------------------------------------------------------------------------ tokens ---

_TOKEN = re.compile(r"""
    (?P<ws>[ \t\r\f\v]+|\\\n)
  | (?P<nl>\n)
  | (?P<comment>//[^\n]*|/\*.*?\*/)
  | (?P<pp>\#[^\n]*(?:\\\n[^\n]*)*)
  | (?P<num>0[xX][0-9a-fA-F]+[uUlL]*|0[bB][01]+[uUlL]*|\d+(?:\.\d*)?(?:[eE][+-]?\d+)?[uUlLfF]*)
  | (?P<char>'(?:\\.|[^\\'])+')
  | (?P<str>"(?:\\.|[^\\"])*")
  | (?P<id>[A-Za-z_$][A-Za-z_0-9$]*)
  | (?P<op>\.\.\.|<<|>>|<=|>=|==|!=|&&|\|\||::|[{}()\[\];,*&:=+\-/%<>|^~!?.])
""", re.S | re.X)


@dataclass
class Tok:
    kind: str
    text: str
    line: int


def tokenize(text: str):
    """the tokens and the preprocessor lines (kind "pp") of a C text"""
    out = []
    line = 1
    pos = 0
    at_line_start = True
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise CParseError(f"unexpected character {text[pos]!r}", line)
        kind = m.lastgroup
        s = m.group()
        pos = m.end()
        if kind == "nl":
            line += 1
            at_line_start = True
            continue
        if kind in ("ws", "comment"):
            line += s.count("\n")
            continue
        if kind == "pp" and not at_line_start:
            raise CParseError("'#' in the middle of a line", line)
        out.append(Tok(kind, s, line))
        line += s.count("\n")
        at_line_start = False
    return out


def _int(text: str) -> int:
    t = text.rstrip("uUlL")
    if t.lower().startswith("0x"):
        return int(t, 16)
    if t.lower().startswith("0b"):
        return int(t[2:], 2)
    if len(t) > 1 and t.startswith("0") and t.isdigit():
        return int(t, 8)
    if not t.isdigit():
        raise ValueError(text)
    return int(t)


# ------------------------------------------------------------------------------------------------ library ---

class TypeLibrary:
    """the types known to a program: the C base types, the usual typedefs, and what the user declared"""

    def __init__(self, model: DataModel | None = None):
        self.model = model or DataModel()
        self.tags: dict[str, Struct | Enum] = {}        # "struct x", "union x", "enum x"
        self.typedefs: dict[str, Typedef] = {}
        self.constants: dict[str, int] = {}            # enum constants, #define NAME number
        self.order: list[CType] = []                   # user types in the order they were defined
        self.builtin: set[str] = set()                 # typedef names of the standard set
        self._anon = 0
        self.pack_stack: list[int | None] = []
        self.pack: int | None = None
        m = self.model
        self.parse(STANDARD_TYPEDEFS.replace("__intptr", "long long" if m.pointer == 8 else "int")
                   .replace("__uintptr", "unsigned long long" if m.pointer == 8 else "unsigned int"), builtin=True)
        if m.windows:
            self.parse(WINDOWS_TYPEDEFS.replace("__intptr", "long long" if m.pointer == 8 else "int")
                       .replace("__uintptr", "unsigned long long" if m.pointer == 8 else "unsigned int")
                       .replace("PWSTR_", "wchar_t *"), builtin=True)
        self.builtin = set(self.typedefs) | set(self.tags)
        self.order = []

    # ------------------------------------------------------------------------------------- base types ---
    def prim(self, words: list[str]) -> Prim:
        m = self.model
        w = [x for x in words if x not in ("signed", "__signed", "__signed__")]
        unsigned = "unsigned" in w or "__unsigned" in w
        w = [x for x in w if x not in ("unsigned", "__unsigned")]
        signed = any(x in ("signed", "__signed", "__signed__") for x in words)
        longs = w.count("long")
        w = [x for x in w if x != "long"]
        if "int" in w and (longs or "short" in w):
            w.remove("int")
        base = w[0] if w else "int"
        if base == "void":
            return Prim("void", "v", 0, 1)
        if base in ("_Bool", "bool"):
            return Prim("bool", "b", 1, 1)
        if base in ("float", "double"):
            if base == "double" and longs:
                return Prim("long double", "f", m.long_double, min(m.long_double, 16 if m.pointer == 8 else 4))
            size = 4 if base == "float" else 8
            return Prim(base, "f", size, min(size, m.max_align))
        if base == "char":
            if unsigned:
                return Prim("unsigned char", "u", 1, 1)
            return Prim("signed char" if signed else "char", "i" if signed else "c", 1, 1)
        if base in ("wchar_t", "char16_t", "char32_t", "char8_t"):
            size = {"wchar_t": m.wchar, "char16_t": 2, "char32_t": 4, "char8_t": 1}[base]
            return Prim(base, "w" if size > 1 else "c", size, size)
        if base == "short":
            size, name = 2, "short"
        elif base.startswith("__int"):
            size = int(base[5:]) // 8
            name = {1: "char", 2: "short", 4: "int", 8: "long long", 16: "__int128"}[size]
            if size == 1:
                return Prim("unsigned char" if unsigned else "signed char", "u" if unsigned else "i", 1, 1)
        elif longs >= 2:
            size, name = 8, "long long"
        elif longs == 1:
            size, name = m.long, "long"
        else:
            size, name = 4, "int"
        return Prim(("unsigned " if unsigned else "") + name, "u" if unsigned else "i", size, min(size, m.max_align))

    def pointer(self, target: CType) -> Pointer:
        return Pointer(target, self.model.pointer, self.model.pointer)

    def undefined(self, size: int) -> Prim:
        return Prim(f"undefined{size}", "x", size, 1)

    # ---------------------------------------------------------------------------------------- queries ---
    def lookup(self, text: str) -> CType:
        """the type a type name denotes: "int", "struct point *", "char[16]", "DWORD (*)(int)" """
        p = _Parser(self, tokenize(text))
        t = p.type_name()
        if not p.done():
            raise CParseError(f"unexpected {p.peek().text!r} in type {text!r}")
        return t

    def get(self, name: str) -> CType | None:
        """a named type: a typedef, or a tag ("point" finds struct point when no typedef has that name)"""
        if name in self.typedefs:
            return self.typedefs[name]
        for kw in ("struct", "union", "enum"):
            t = self.tags.get(f"{kw} {name}")
            if t is not None:
                return t
        return self.tags.get(name)

    def parse(self, text: str, builtin: bool = False) -> list[CType | Func]:
        """declare what text defines; returns the types and prototypes it declares"""
        p = _Parser(self, tokenize(text))
        out = p.translation_unit()
        return out

    def parse_prototype(self, text: str) -> Func:
        """a function declaration ("int f(char *s)"; the ";" is optional)"""
        text = text.strip()
        if not text.endswith(";"):
            text += ";"
        p = _Parser(self, tokenize(text))
        decls = p.declaration(define=False)
        funcs = [d for d in decls if isinstance(d, Func)]
        if len(funcs) != 1 or not p.done():
            raise CParseError("not one function declaration")
        return funcs[0]

    def user_types(self) -> list[CType]:
        return [t for t in self.order]

    def _new_anon(self, kind: str) -> str:
        self._anon += 1
        return f"__anon_{kind}_{self._anon}"


# ------------------------------------------------------------------------------------------------- parser ---

class _Parser:
    def __init__(self, lib: TypeLibrary, toks: list[Tok]):
        self.lib = lib
        self.toks = toks
        self.i = 0

    # -------------------------------------------------------------------------------------- tokens ---
    def peek(self, k: int = 0) -> Tok:
        j = self.i + k
        return self.toks[j] if j < len(self.toks) else Tok("eof", "", self.toks[-1].line if self.toks else 0)

    def next(self) -> Tok:
        t = self.peek()
        self.i += 1
        return t

    def done(self) -> bool:
        return self.i >= len(self.toks)

    def accept(self, text: str) -> bool:
        if self.peek().text == text and self.peek().kind != "str":
            self.i += 1
            return True
        return False

    def expect(self, text: str):
        t = self.next()
        if t.text != text:
            raise CParseError(f"expected {text!r}, found {t.text or 'the end'!r}", t.line)

    def error(self, msg):
        raise CParseError(msg, self.peek().line)

    # ----------------------------------------------------------------------------------- top level ---
    def translation_unit(self):
        out = []
        while not self.done():
            t = self.peek()
            if t.kind == "pp":
                self.next()
                self.preprocessor(t)
                continue
            if self.accept(";"):
                continue
            out += self.declaration()
        return out

    def preprocessor(self, t: Tok):
        text = t.text[1:].strip()
        m = re.match(r"pragma\s+pack\s*\((.*)\)", text)
        lib = self.lib
        if m:
            args = [a.strip() for a in m.group(1).split(",") if a.strip()]
            if not args:
                lib.pack = None
            elif args[0] == "push":
                lib.pack_stack.append(lib.pack)
                nums = [a for a in args[1:] if a.isdigit()]
                if nums:
                    lib.pack = int(nums[0])
            elif args[0] == "pop":
                lib.pack = lib.pack_stack.pop() if lib.pack_stack else None
            elif args[0].isdigit():
                lib.pack = int(args[0])
            return
        m = re.match(r"define\s+([A-Za-z_]\w*)\s+(.+)$", text)
        if m:
            try:
                lib.constants[m.group(1)] = _Parser(lib, tokenize(m.group(2))).const_expr()
            except (CParseError, ValueError):
                pass
        # other directives (#include, #if...) are ignored

    def declaration(self, define: bool = True):
        """specifiers declarator-list ; → what it declares"""
        line = self.peek().line
        spec = self.specifiers()
        out = []
        if spec.defined is not None:
            out.append(spec.defined)
        if self.accept(";"):
            return out
        while True:
            name, t = self.declarator(spec.type, spec.conv)
            self.attributes()
            if spec.storage_typedef:
                if not name:
                    raise CParseError("typedef without a name", line)
                td = Typedef(name, t)
                self.lib.typedefs[name] = td
                if isinstance(t, (Struct, Enum)) and t.anonymous:
                    # typedef struct { ... } NAME: the struct takes the name
                    kw = t.keyword if isinstance(t, Struct) else "enum"
                    if f"{kw} {name}" not in self.lib.tags:
                        del self.lib.tags[f"{kw} {t.tag}"]
                        t.tag = name
                        t.anonymous = False
                        self.lib.tags[f"{kw} {name}"] = t
                self.lib.order.append(td)
                out.append(td)
            elif isinstance(t, Func):
                t.name = name or ""
                out.append(t)
            # variables are accepted and ignored (there is nothing to place them on)
            if self.accept("="):
                self.skip_initializer()
            if self.accept(","):
                continue
            self.expect(";")
            break
        return out

    def skip_initializer(self):
        depth = 0
        while not self.done():
            t = self.peek()
            if t.text in ("{", "(", "["):
                depth += 1
            elif t.text in ("}", ")", "]"):
                depth -= 1
            elif depth == 0 and t.text in (",", ";"):
                return
            self.next()

    # ---------------------------------------------------------------------------------- specifiers ---
    class Spec:
        def __init__(self):
            self.type = None
            self.storage_typedef = False
            self.conv = None
            self.defined = None

    def attributes(self):
        """__attribute__((...)), __declspec(...), alignas(): their effect on layout is read where it matters"""
        found = []
        while self.peek().text in ("__attribute__", "__declspec", "_Alignas", "alignas", "__asm__", "__asm"):
            kw = self.next().text
            start = self.i
            self.expect("(")
            depth = 1
            while depth and not self.done():
                t = self.next()
                depth += t.text == "("
                depth -= t.text == ")"
            found.append((kw, " ".join(t.text for t in self.toks[start:self.i])))
        return found

    def specifiers(self):
        spec = self.Spec()
        words = []
        lib = self.lib
        while True:
            t = self.peek()
            if t.kind != "id":
                break
            w = t.text
            if w in STORAGE:
                self.next()
                spec.storage_typedef |= w == "typedef"
            elif w in QUALIFIERS:
                self.next()
            elif w in CONVENTIONS:
                self.next()
                spec.conv = w
            elif w in ("__attribute__", "__declspec", "_Alignas", "alignas"):
                self.attributes()
            elif w in PRIM_WORDS:
                if spec.type is not None:
                    self.error(f"{w!r} after a type")
                self.next()
                words.append(w)
            elif w in ("struct", "union", "class", "enum"):
                if spec.type is not None or words:
                    self.error(f"{w!r} after a type")
                self.next()
                spec.type, spec.defined = (self.enum_spec() if w == "enum" else self.struct_spec(w == "union"))
            elif w in lib.typedefs and spec.type is None and not words:
                self.next()
                spec.type = lib.typedefs[w]
            else:
                break
        if words:
            spec.type = lib.prim(words)
        if spec.type is None:
            self.error(f"unknown type {self.peek().text!r}")
        return spec

    def struct_spec(self, union: bool):
        lib = self.lib
        attrs = self.attributes()
        tag = None
        if self.peek().kind == "id" and self.peek().text not in QUALIFIERS:
            tag = self.next().text
        attrs += self.attributes()
        kw = "union" if union else "struct"
        if not self.accept("{"):
            if tag is None:
                self.error(f"{kw} without a name or a body")
            key = f"{kw} {tag}"
            s = lib.tags.get(key)
            if s is None:               # a forward declaration
                s = Struct(tag, union)
                lib.tags[key] = s
            return s, None
        anonymous = tag is None
        if anonymous:
            tag = lib._new_anon(kw)
        key = f"{kw} {tag}"
        s = lib.tags.get(key)
        if s is None or s.complete:
            s = Struct(tag, union, anonymous=anonymous)
            lib.tags[key] = s
        members = []
        while not self.accept("}"):
            if self.peek().kind == "pp":
                self.preprocessor(self.next())
                continue
            if self.accept(";"):
                continue
            mspec = self.specifiers()
            if self.accept(";"):            # an anonymous struct / union member
                if isinstance(mspec.type, Struct):
                    members.append(("", mspec.type, None, []))
                continue
            while True:
                if self.peek().text == ":":
                    name, t = "", mspec.type
                else:
                    name, t = self.declarator(mspec.type, mspec.conv)
                bits = None
                if self.accept(":"):
                    bits = self.const_expr()
                members.append((name, t, bits, self.attributes()))
                if self.accept(","):
                    continue
                self.expect(";")
                break
        attrs += self.attributes()
        packed = any("packed" in a for _, a in attrs)
        align_attr = None
        for kwd, a in attrs:
            m = re.search(r"align(?:ed)?\s*\(\s*(\d+)", a)
            if m:
                align_attr = int(m.group(1))
        self._layout(s, members, 1 if packed else lib.pack, align_attr)
        s.complete = True
        lib.order.append(s)
        return s, s

    def _layout(self, s: Struct, members, pack, align_attr):
        model = self.lib.model
        offset = 0
        size = 0
        align = 1
        bit_unit = None      # (offset, unit size, bits used) of the current bit-field storage unit
        for name, t, bits, attrs in members:
            ta = t.align
            if pack:
                ta = min(ta, pack)
            for _, a in attrs:
                m = re.search(r"align(?:ed)?\s*\(\s*(\d+)", a)
                if m:
                    ta = max(ta, int(m.group(1)))
            align = max(align, ta)
            if s.union:
                f = Field(name, t, 0, 0 if bits is not None else None, bits)
                s.fields.append(f)
                size = max(size, t.size)
                continue
            if bits is not None:
                unit = t.size
                if bits == 0:
                    bit_unit = None
                    offset = (offset + ta - 1) // ta * ta
                    continue
                if (bit_unit is None or bit_unit[1] != unit and model.windows or bit_unit[2] + bits > unit * 8):
                    if bit_unit is not None:
                        offset = bit_unit[0] + bit_unit[1]
                    offset = (offset + ta - 1) // ta * ta
                    bit_unit = [offset, unit, 0]
                s.fields.append(Field(name, t, bit_unit[0], bit_unit[2], bits))
                bit_unit[2] += bits
                size = max(size, bit_unit[0] + unit)
                continue
            if bit_unit is not None:
                offset = bit_unit[0] + bit_unit[1]
                bit_unit = None
            offset = (offset + ta - 1) // ta * ta
            s.fields.append(Field(name, t, offset))
            offset += t.size
            size = max(size, offset)
        if align_attr:
            align = max(align, align_attr)
        s.align = align
        s.size = (size + align - 1) // align * align

    def enum_spec(self):
        lib = self.lib
        self.attributes()
        tag = None
        if self.peek().kind == "id":
            tag = self.next().text
        size = 4
        if self.accept(":"):
            size = self.type_name().size
        if not self.accept("{"):
            if tag is None:
                self.error("enum without a name or a body")
            e = lib.tags.get(f"enum {tag}")
            if e is None:
                e = Enum(tag, size=size, align=size)
                lib.tags[f"enum {tag}"] = e
            return e, None
        anonymous = tag is None
        if anonymous:
            tag = lib._new_anon("enum")
        e = Enum(tag, size=size, align=size, anonymous=anonymous)
        lib.tags[f"enum {tag}"] = e
        value = 0
        while not self.accept("}"):
            name = self.next()
            if name.kind != "id":
                raise CParseError(f"expected an enumerator, found {name.text!r}", name.line)
            if self.accept("="):
                value = self.const_expr()
            e.values[name.text] = value
            lib.constants[name.text] = value
            value += 1
            if not self.accept(","):
                self.expect("}")
                break
        self.attributes()
        if any(v > 0xFFFFFFFF or v < -0x80000000 for v in e.values.values()):
            e.size = e.align = 8
        lib.order.append(e)
        return e, e

    # ---------------------------------------------------------------------------------- declarators ---
    def declarator(self, base: CType, conv: str | None = None):
        """(name, type) of a declarator over base (abstract declarators have no name)"""
        name, build = self._declarator(conv)
        return name, build(base)

    def _declarator(self, conv):
        ptrs = 0
        while True:
            t = self.peek()
            if t.text in ("*", "&", "^"):
                self.next()
                ptrs += 1
            elif t.text in QUALIFIERS:
                self.next()
            elif t.text in CONVENTIONS:
                self.next()
                conv = t.text
            elif t.text in ("__attribute__", "__declspec"):
                self.attributes()
            else:
                break
        name = None
        inner = None
        t = self.peek()
        if t.text == "(" and self._starts_declarator(1):
            self.next()
            name, inner = self._declarator(None)
            self.expect(")")
        elif t.kind == "id" and t.text not in PRIM_WORDS and t.text not in QUALIFIERS and (
                t.text not in self.lib.typedefs or self.peek(1).text in ("[", "(", ";", ",", ")", ":", "=")):
            name = self.next().text
        suffixes = []
        while True:
            if self.accept("["):
                if self.accept("]"):
                    suffixes.append(("array", 0))
                else:
                    n = self.const_expr()
                    self.expect("]")
                    suffixes.append(("array", n))
            elif self.peek().text == "(":
                self.next()
                suffixes.append(("func",) + self.params())
            else:
                break
        lib = self.lib
        conv_here = conv

        def build(t):
            for _ in range(ptrs):
                t = lib.pointer(t)
            for s in reversed(suffixes):
                if s[0] == "array":
                    t = Array(t, s[1])
                else:
                    t = Func(t, s[1], s[2], conv_here or (inner.conv if inner is not None else None))
            return inner(t) if inner is not None else t
        build.conv = conv_here
        return name, build

    def _starts_declarator(self, k: int) -> bool:
        """after "(": a nested declarator ("(*f)") rather than a parameter list ("(int a)")"""
        t = self.peek(k)
        if t.text in ("*", "&", "^", "(", "[") or t.text in CONVENTIONS or t.text in ("__attribute__", "__declspec"):
            return True
        return t.kind == "id" and t.text not in self.lib.typedefs and t.text not in PRIM_WORDS \
            and t.text not in QUALIFIERS and t.text not in ("struct", "union", "enum", "class") \
            and t.text not in STORAGE

    def params(self):
        """after "(": the parameters, whether "..." ends them"""
        out = []
        varargs = False
        if self.accept(")"):
            return out, False
        if self.peek().text == "void" and self.peek(1).text == ")":
            self.next()
            self.next()
            return out, False
        while True:
            if self.accept("..."):
                varargs = True
                self.expect(")")
                break
            spec = self.specifiers()
            name, t = self.declarator(spec.type, spec.conv)
            if isinstance(t, Array):          # parameters: arrays and functions become pointers
                t = self.lib.pointer(t.elem)
            elif isinstance(t, Func):
                t = self.lib.pointer(t)
            if self.accept("="):
                self.skip_initializer()
            out.append((name or f"param_{len(out) + 1}", t))
            if self.accept(","):
                continue
            self.expect(")")
            break
        return out, varargs

    def type_name(self) -> CType:
        spec = self.specifiers()
        _, t = self.declarator(spec.type, spec.conv)
        return t

    # -------------------------------------------------------------------------------- expressions ---
    _BINARY = [("||",), ("&&",), ("|",), ("^",), ("&",), ("==", "!="), ("<", ">", "<=", ">="), ("<<", ">>"),
               ("+", "-"), ("*", "/", "%")]

    def const_expr(self, level: int = 0) -> int:
        if level == len(self._BINARY):
            return self.unary()
        v = self.const_expr(level + 1)
        while self.peek().text in self._BINARY[level] and self.peek().kind == "op":
            op = self.next().text
            w = self.const_expr(level + 1)
            v = {"||": lambda: int(bool(v or w)), "&&": lambda: int(bool(v and w)), "|": lambda: v | w,
                 "^": lambda: v ^ w, "&": lambda: v & w, "==": lambda: int(v == w), "!=": lambda: int(v != w),
                 "<": lambda: int(v < w), ">": lambda: int(v > w), "<=": lambda: int(v <= w),
                 ">=": lambda: int(v >= w), "<<": lambda: v << w, ">>": lambda: v >> w, "+": lambda: v + w,
                 "-": lambda: v - w, "*": lambda: v * w, "/": lambda: int(v / w) if w else 0,
                 "%": lambda: v % w if w else 0}[op]()
        if level == 0 and self.accept("?"):
            a = self.const_expr()
            self.expect(":")
            b = self.const_expr()
            v = a if v else b
        return v

    def unary(self) -> int:
        t = self.next()
        if t.text == "-":
            return -self.unary()
        if t.text == "+":
            return self.unary()
        if t.text == "~":
            return ~self.unary()
        if t.text == "!":
            return int(not self.unary())
        if t.text == "(":
            if self.peek().kind == "id" and (self.peek().text in self.lib.typedefs or self.peek().text in PRIM_WORDS):
                self.type_name()           # a cast
                self.expect(")")
                return self.unary()
            v = self.const_expr()
            self.expect(")")
            return v
        if t.kind == "num":
            try:
                return _int(t.text)
            except ValueError:
                raise CParseError(f"not an integer: {t.text}", t.line)
        if t.kind == "char":
            body = t.text[1:-1]
            return ord(body.encode().decode("unicode_escape")) if body.startswith("\\") else ord(body)
        if t.text in ("sizeof", "_Alignof", "alignof", "__alignof"):
            self.expect("(")
            ty = self.type_name()
            self.expect(")")
            return ty.size if t.text == "sizeof" else ty.align
        if t.kind == "id" and t.text in self.lib.constants:
            return self.lib.constants[t.text]
        raise CParseError(f"not a constant: {t.text!r}", t.line)


# --------------------------------------------------------------------------------- the decompiler's form ---

def encode(t: CType) -> str:
    """the type as sextant-decomp reads it (prefix notation, see native/decomp_server.cpp)"""
    if isinstance(t, Typedef):
        return f"t {t.name}"
    if isinstance(t, Prim):
        if t.meta == "v":
            return "v"
        if t.meta == "code":
            return "code"
        return f"{t.meta}{t.size}"
    if isinstance(t, Pointer):
        return f"p {encode(t.target)}"
    if isinstance(t, Array):
        return f"a {max(t.count, 1)} {encode(t.elem)}"
    if isinstance(t, Struct):
        return f"{'n' if t.union else 's'} {t.tag}"
    if isinstance(t, Enum):
        return f"e {t.tag}" if t.size == 4 else f"i{t.size}"
    if isinstance(t, Func):
        return encode_func(t)
    raise TypeError(t)


def encode_func(f: Func) -> str:
    """f <convention|-> <varargs 0|1> <count> <return> (<name> <type>)*"""
    parts = [f"f {f.conv or '-'} {int(f.varargs)} {len(f.params)} {encode(f.ret)}"]
    for n, t in f.params:
        parts.append(f"{re.sub(r'[^A-Za-z0-9_]', '_', n) or '_'} {encode(t)}")
    return " ".join(parts)


def definitions(lib: TypeLibrary, used: set[str] | None = None) -> list[str]:
    """the commands that define the library's types in sextant-decomp: placeholders for every struct, union
    and enum, then the typedefs and the layouts, in an order where what a definition names already exists"""
    structs = [t for t in lib.tags.values() if isinstance(t, Struct)]
    enums = [t for t in lib.tags.values() if isinstance(t, Enum) and t.size == 4]
    out = [f"deftype {'union' if s.union else 'struct'} {s.tag}" for s in structs]
    out += [f"defenum {e.tag} " + " ".join(f"{k} {v & 0xFFFFFFFF:x}" for k, v in e.values.items()) for e in enums]
    # typedefs in dependency order (a typedef refers to earlier ones)
    done = set()

    def emit_typedef(td: Typedef, stack=()):
        if td.name in done or td.name in stack:
            return
        if isinstance(td.target, (Struct, Enum)) and td.target.tag == td.name:
            return          # typedef struct { ... } NAME: the struct already has the name
        for dep in _typedef_deps(td.target):
            if dep in lib.typedefs:
                emit_typedef(lib.typedefs[dep], stack + (td.name,))
        done.add(td.name)
        out.append(f"deftypedef {td.name} {encode(td.target)}")
    for td in lib.typedefs.values():
        emit_typedef(td)
    for s in structs:
        if not s.complete:
            continue
        fields = [f for f in s.fields if f.bits is None and f.type.size > 0]
        body = " ".join(f"{f.offset:x} {f.name or f'_anon_{i}'} {encode(f.type)}" for i, f in enumerate(fields))
        out.append(f"defstruct {s.tag} {s.size:x} {s.align:x} {len(fields)} {body}".rstrip())
    return out


def _typedef_deps(t: CType):
    if isinstance(t, Typedef):
        yield t.name
    elif isinstance(t, Pointer):
        yield from _typedef_deps(t.target)
    elif isinstance(t, Array):
        yield from _typedef_deps(t.elem)
    elif isinstance(t, Func):
        yield from _typedef_deps(t.ret)
        for _, p in t.params:
            yield from _typedef_deps(p)


# ---------------------------------------------------------------------------------- system type libraries ---

class SystemTypes:
    """A platform's function prototypes and their types (.sxtl, made by tools/make_typelib.py from C headers).
    Only what a program needs is parsed, into its TypeLibrary."""

    def __init__(self, path: str):
        import gzip
        import json
        with gzip.open(path, "rt", encoding="utf-8") as f:
            data = json.load(f)
        if data.get("format") != "sextant-typelib":
            raise ValueError(f"{path}: not a Sextant type library")
        self.name = data["name"]
        self.types: dict[str, dict] = data["types"]
        self.functions: dict[str, dict] = data["functions"]
        self._loaded: dict[int, set] = {}          # id(TypeLibrary) -> names parsed into it

    def __contains__(self, name):
        return name in self.functions

    def _load(self, lib: TypeLibrary, names) -> None:
        done = self._loaded.setdefault(id(lib), set())
        state: dict[str, int] = {}
        order: list[str] = []
        types = self.types

        def direct(name, seen):
            for x in types.get(name, {}).get("direct", []):
                if x not in seen:
                    seen.add(x)
                    yield x
                    yield from direct(x, seen)

        def visit(n):
            if n in done or state.get(n) or n not in types:
                return
            state[n] = 1
            for d, level in types[n].get("deps", {}).items():
                if level >= 1:
                    visit(d)
                    if level == 2:
                        for x in direct(d, set()):
                            visit(x)
            state[n] = 2
            order.append(n)
        # what parsing needs, and the structures behind pointers up to two levels away
        reach: set = set()
        stack = [(n, 0) for n in names]
        while stack:
            n, depth = stack.pop()
            if n in reach or n in done or n not in types:
                continue
            reach.add(n)
            for d, level in types[n].get("deps", {}).items():
                if level >= 1:
                    stack.append((d, depth))
                elif depth < 2:
                    stack.append((d, depth + 1))
        for n in sorted(reach):
            visit(n)
        for n in order:
            done.add(n)
            if n in lib.builtin and lib.get(n) is not None and n not in ("GUID",):
                continue
            try:
                lib.parse(types[n]["decl"])
            except CParseError:
                pass
        lib.order = [t for t in lib.order if not getattr(t, "_system", False)]

    def prototype(self, name: str, lib: TypeLibrary) -> Func | None:
        """the prototype of function name, its types parsed into lib"""
        entry = self.functions.get(name)
        if entry is None:
            return None
        before = list(lib.order)
        self._load(lib, list(entry.get("deps", {})))
        lib.order = before          # the system's types are not the user's
        try:
            return lib.parse_prototype(entry["decl"])
        except CParseError:
            return None


_SYSTEM: dict[str, SystemTypes] = {}


def system_types(binary) -> SystemTypes | None:
    """the type library for a binary's platform: Windows x64 / x86 for PE files, the C library otherwise"""
    import os
    if binary.format == "PE":
        name = "windows-x64" if binary.bits == 64 else "windows-x86"
    elif binary.format in ("ELF", "MACHO"):
        name = "libc-x86_64"
    else:
        return None
    if name not in _SYSTEM:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "typelibs", name + ".sxtl")
        if not os.path.exists(path):
            return None
        _SYSTEM[name] = SystemTypes(path)
    return _SYSTEM[name]

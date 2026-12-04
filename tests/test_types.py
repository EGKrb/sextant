"""C types: parsing, layout for each data model, and their use in the listing and the decompiler."""
import pytest

from sextant import Program, decompiler
from sextant.typesys import CParseError, DataModel, Func, Struct, TypeLibrary

LP64 = DataModel(pointer=8, long=8, wchar=4)
LLP64 = DataModel(pointer=8, long=4, wchar=2, windows=True)
ILP32 = DataModel(pointer=4, long=4, wchar=4)
I386 = DataModel(pointer=4, long=4, wchar=4, max_align=4)

NODE = """
#define NAME_LEN 4
struct node { struct node *next; long value; double d; char name[NAME_LEN * 4]; int tail; };
"""


def fields(t):
    return [(f.name, f.offset) for f in t.resolved.fields]


@pytest.mark.parametrize("model,size,offsets", [
    (LP64, 48, [("next", 0), ("value", 8), ("d", 16), ("name", 24), ("tail", 40)]),
    (LLP64, 48, [("next", 0), ("value", 8), ("d", 16), ("name", 24), ("tail", 40)]),
    (ILP32, 40, [("next", 0), ("value", 4), ("d", 8), ("name", 16), ("tail", 32)]),
    (I386, 36, [("next", 0), ("value", 4), ("d", 8), ("name", 16), ("tail", 32)]),
])
def test_struct_layout(model, size, offsets):
    lib = TypeLibrary(model)
    lib.parse(NODE)
    t = lib.lookup("struct node")
    assert fields(t) == offsets
    assert t.size == size


def test_pack_bitfields_union_enum():
    lib = TypeLibrary(LP64)
    lib.parse("""
        #pragma pack(push, 1)
        struct packed { char a; int b; short c; };
        #pragma pack(pop)
        struct after { char a; int b; };
        struct gcc_packed { char a; long b; } __attribute__((packed));
        struct bits { unsigned a : 3; unsigned b : 5; unsigned c : 30; char d; };
        union u { int i; double d; char c[13]; };
        enum color { RED, GREEN = 5, BLUE, LAST = BLUE * 2 };
        typedef struct { short x, y; } pair_t;
        typedef int (*cmp_t)(const void *, const void *);
    """)
    assert lib.lookup("struct packed").size == 7
    assert fields(lib.lookup("struct after")) == [("a", 0), ("b", 4)]
    assert lib.lookup("struct gcc_packed").size == 9
    bits = lib.lookup("struct bits")
    assert [(f.name, f.offset, f.bit_offset, f.bits) for f in bits.fields[:3]] == \
        [("a", 0, 0, 3), ("b", 0, 3, 5), ("c", 4, 0, 30)]
    assert fields(bits)[3] == ("d", 8) and bits.size == 12
    assert lib.lookup("union u").size == 16
    assert lib.lookup("enum color").values == {"RED": 0, "GREEN": 5, "BLUE": 6, "LAST": 12}
    assert lib.lookup("pair_t").size == 4 and lib.lookup("struct pair_t").size == 4
    cmp = lib.lookup("cmp_t").resolved
    assert cmp.size == 8 and isinstance(cmp.target, Func) and len(cmp.target.params) == 2


def test_type_names():
    lib = TypeLibrary(LLP64)
    assert lib.lookup("DWORD").size == 4 and lib.lookup("HANDLE").size == 8
    assert lib.lookup("unsigned long long").size == 8 and lib.lookup("long").size == 4
    assert lib.lookup("char *[3]").size == 24
    assert lib.lookup("int (*)[4]").size == 8
    assert lib.lookup("GUID").size == 16
    assert lib.lookup("wchar_t").size == 2
    assert TypeLibrary(LP64).lookup("wchar_t").size == 4


def test_prototype():
    lib = TypeLibrary(DataModel(pointer=4, long=4, wchar=2, windows=True))
    f = lib.parse_prototype("HANDLE __stdcall CreateFileW(LPCWSTR name, DWORD access, DWORD share, void *sa, "
                            "DWORD disposition, DWORD flags, HANDLE template)")
    assert f.name == "CreateFileW" and f.conv == "__stdcall" and len(f.params) == 7
    g = lib.parse_prototype("int printf(const char *fmt, ...)")
    assert g.varargs and g.params[0][0] == "fmt"
    assert lib.parse_prototype("void f(int a[10], int (*cb)(int))").params[0][1].size == 4


def test_errors():
    lib = TypeLibrary(LP64)
    with pytest.raises(CParseError) as e:
        lib.parse("struct a { int x; };\nstruct b { unknown_t y; };")
    assert e.value.line == 2
    with pytest.raises(CParseError):
        lib.lookup("struct")


# ----------------------------------------------------------------------------------------- the program ---

def has_server():
    try:
        decompiler.find_server()
        return True
    except Exception:
        return False


DECL = "struct node { struct node *next; int value; short weight; char tag[6]; };"


@pytest.mark.parametrize("name", ["structs-x86_64-linux-gnu.elf", "structs-armv7a-linux-gnueabi.elf"])
def test_program_types(sample, name):
    path = sample(name)
    p = Program.open(path)
    a = p.address_of("sum_list")
    head = p.address_of("head")
    p.set_local_types(DECL)
    p.set_prototype(a, "int sum_list(struct node *n)")
    p.set_data_type(head, "struct node")
    text = "\n".join(p.listing().text(r) for r in p.listing().rows)
    assert "struct node <...>" in text and "next dq offset b" in text.replace("dd offset", "dq offset")
    assert "tag db 'a', 0" in text
    if has_server():
        c = p.decompile(a)
        assert "struct node" not in c or "->" in c
        assert "n->next" in c and "n->value" in c and "n->weight" in c
    p.close()
    # saved in the project
    p = Program.open(path)
    assert isinstance(p.data_type(head), Struct)
    assert p.prototype(a).name == "sum_list"
    assert "struct node" in p.local_types()
    p.close()


def test_bad_declarations_change_nothing(sample):
    p = Program.open(sample("structs-x86_64-linux-gnu.elf"))
    p.set_local_types(DECL)
    p.set_data_type(p.address_of("head"), "struct node")
    with pytest.raises(CParseError):
        p.set_local_types("struct node { oops };")
    with pytest.raises(CParseError):          # head's type would no longer exist
        p.set_local_types("struct other { int x; };")
    assert "struct node" in p.local_types()
    with pytest.raises(CParseError):
        p.set_data_type(p.address_of("head"), "struct missing")
    with pytest.raises(CParseError):
        p.set_prototype(p.address_of("sum_list"), "int sum_list(struct node *n")
    p.close()

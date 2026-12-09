"""Pseudocode refinement: calls' results inside the expressions that use them, structures and arrays recovered
from pointers and handed to every function the pointers go through (src/refine.c), pointers from calls,
sizes, array lengths and field names (src/heap.c)."""
import re

import pytest

from sextant import Program, decompiler, refine
from sextant.cli import main

SAMPLE = "refine-x86_64-linux-gnu.elf"


def has_server():
    try:
        decompiler.find_server()
        return True
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not has_server(), reason="no sextant-decomp")


def at(p, name):
    return {n: a for a, n in p.function_names().items()}[name]


def variables(c):
    body = c.split("{", 1)[1]
    return re.findall(r"^  \w[\w ]*\*?\s*\w+;$", body, re.M)


def test_call_results_inline(sample):
    p = Program.open(sample(SAMPLE))
    c = p.decompile(at(p, "_start"))
    # nested calls, in the order they run; a call's result used once needs no variable
    assert "mix(walk(table),count_flagged(table,3))" in c
    assert "mix(checksum(" in c
    p.decompiler.inline_calls = False
    p.decompiler.invalidate()
    plain = p.decompile(at(p, "_start"))
    assert len(variables(plain)) > len(variables(c))
    assert "mix(walk(" not in plain


def test_accesses(sample):
    p = Program.open(sample(SAMPLE))
    fa = refine.function_accesses(p, at(p, "walk"))
    assert fa.params[0].pointer
    offsets = {a.offset: a for a in fa.accesses["p0"]}
    assert offsets[0].size == 4 and offsets[0x18].pointer
    assert fa.links["p0"] == {0x18}                      # r = r->next: a list of the same structure
    assert [x for x in fa.passes if x[0] == "p0"][0][1:] == (6, next(iter(fa.calls)), at(p, "checksum"), 0)
    fa = refine.function_accesses(p, at(p, "count_flagged"))
    assert {a.element for a in fa.accesses["p0"]} <= {0x30, 0x60}   # rs[i]: 48-byte elements (unrolled by 2)


def test_layout_of_arrays():
    A = refine.Access
    lay = refine.layout_of([A(0, 4, False, False, 4, "i"), A(0, 4, False, False, -1, "i"),
                            A(0x14, 4, False, False, -1, "i")])
    assert lay.stride == 4 and lay.scalar() is not None             # int *: p[i]
    lay = refine.layout_of([A(4, 1, False, False, 0x30, "i"), A(0, 4, False, False, 0x30, "i"),
                            A(0x34, 1, False, False, 0x60, "i")])
    assert lay.stride == 0x30 and sorted(lay.slots) == [0, 4]        # elements of a 48-byte structure
    lay = refine.layout_of([A(4, 2, False, False, 0, "i"), A(0x10, 8, False, False, 0, "f"),
                            A(0x20, 4, True, False, 4, "i")], set())
    assert lay.slots[0x20].element == 4 and lay.slots[0x10].kind == "f"


def test_recover_and_propagate(sample):
    path = sample(SAMPLE)
    p = Program.open(path)
    rec = refine.recover(p, at(p, "update"))
    assert len(rec.structures) == 1
    s = rec.structures[0]
    # the structure goes down to score_of (update hands it the pointer) and total gets the array inside
    assert set(rec.prototypes) == {at(p, "update"), at(p, "score_of"), at(p, "total")}
    assert rec.prototypes[at(p, "total")].startswith("int total(int *param_1")
    t = p.types.lookup(s)
    # 0x30: the array's 4 elements from total(r->counts, 4), whose index goes up to its second parameter
    assert t.size == 0x30
    assert [(f.offset, f.name, str(f.type)) for f in t.fields if not f.name.startswith("gap")] == [
        (4, "flags", "unsigned short"), (0x10, "field_10", "double"), (0x20, "field_20", "int[4]")]
    c = p.decompile(at(p, "update"))
    assert "param_1->field_20[param_2 & 3]" in c
    assert "param_1->flags" in c                                  # only tested and set by bits
    assert "param_1->field_10 = score_of(param_1);" in c
    c = p.decompile(at(p, "score_of"))
    assert "total(param_1->field_20,4)" in c and "param_1->field_10" in c
    assert "param_1[uVar3]" in p.decompile(at(p, "total"))
    # saved in the project
    p.close()
    q = Program.open(path)
    assert q.types.lookup(s).size == 0x30
    assert "->field_20[" in q.decompile(at(q, "update"))


def test_recover_from_callee(sample):
    p = Program.open(sample(SAMPLE))
    rec = refine.recover(p, at(p, "score_of"), apply=False)       # up to the caller that hands the pointer
    assert {m[0] for m in rec.groups[0].members} == {at(p, "score_of"), at(p, "update")}
    assert not p.prototypes()                                     # apply=False: nothing changed


def test_list_and_embedded_array(sample):
    p = Program.open(sample(SAMPLE))
    refine.recover(p, at(p, "walk"))
    c = p.decompile(at(p, "walk"))
    assert "param_1 = param_1->next;" in c
    assert "checksum(param_1->field_6,10)" in c
    assert "param_1[uVar2]" in p.decompile(at(p, "checksum"))


def test_array_of_structures(sample):
    p = Program.open(sample(SAMPLE))
    refine.recover(p, at(p, "count_flagged"))
    c = p.decompile(at(p, "count_flagged"))
    assert re.search(r"param_1\[uVar\d+\]\.field_0", c)
    assert re.search(r"param_1\[uVar\d+\]\.field_4", c)
    assert p.types.lookup("struct auto_count_flagged_1").size == 0x30


def test_user_type_propagates(sample):
    p = Program.open(sample(SAMPLE))
    p.add_local_types("struct record { int id; short flags; char name[10]; double score; "
                      "struct record *next; int counts[4]; };")
    p.set_prototype(at(p, "update"), "void update(struct record *r, int k)")
    rec = refine.recover(p, at(p, "walk"), create=False)
    assert not rec.structures and not rec.prototypes              # create=False: nothing new, nothing typed
    rec = refine.recover(p, at(p, "update"), create=False)
    assert not rec.structures                                     # the user's type, handed on
    assert "struct record *" in rec.prototypes[at(p, "score_of")]
    c = p.decompile(at(p, "score_of"))
    assert "param_1->score" in c and "param_1->counts" in c


def test_cli(sample, capsys):
    path = sample(SAMPLE)
    assert main(["refine", path, "--all"]) in (0, None)
    out = capsys.readouterr().out
    assert "3 structure(s)" in out
    assert "int checksum(char *param_1, int param_2)" in out
    assert main(["decompile", path, "_start", "--no-inline"]) in (0, None)
    assert "mix(walk(" not in capsys.readouterr().out


# ------------------------------------------------- pointers from calls, sizes, names (src/heap.c) ---

HEAP = "heap-x86_64-linux-gnu.elf"


def test_pointer_from_malloc(sample):
    p = Program.open(sample(HEAP))
    fa = refine.function_accesses(p, at(p, "new_item"))
    roots = [r for r in fa.accesses if r.startswith("c")]          # the pointer malloc returned
    assert len(roots) == 1
    call = fa.calls[int(roots[0][1:], 16)]
    assert call.callee == at(p, "malloc") and call.consts == {0: 0x48}
    assert (roots[0], 0) in fa.returns
    rec = refine.recover(p, at(p, "new_item"))
    assert rec.structures == ["struct auto_new_item"]
    # malloc keeps its prototype: the type goes to that one call
    assert list(rec.call_types.values()) == ["struct auto_new_item *malloc(unsigned long __size)"]
    # the structure goes back to new_item's callers (its result) and on to run (_start hands it over)
    assert rec.prototypes[at(p, "new_item")].startswith("struct auto_new_item *new_item(")
    assert rec.prototypes[at(p, "run")].startswith("int run(struct auto_new_item *param_1")
    c = p.decompile(at(p, "new_item"))
    assert "paVar1 = malloc(0x48);" in c and "paVar1->next = param_3;" in c
    c = p.decompile(at(p, "_start"))
    assert "paVar2 = new_item(2,\"second\",paVar1);" in c


def test_size_bounds_and_names(sample):
    p = Program.open(sample(HEAP))
    refine.recover(p, at(p, "new_item"))
    t = p.types.lookup("struct auto_new_item")
    assert t.size == 0x48                                         # malloc(0x48)
    fields = {f.offset: (f.name, str(f.type)) for f in t.fields}
    assert fields[4] == ("flags", "unsigned int")                 # only tested and set by bits
    assert fields[8] == ("next", "struct auto_new_item *")        # run walks the list through it
    assert fields[0x10][0] == "func"                              # called
    assert fields[0x18] == ("seconds", "unsigned int")            # given to sleep(unsigned int seconds)
    assert fields[0x1c] == ("text", "char[12]")                   # given to strncpy, 12 bytes up to the array
    assert fields[0x28] == ("field_28", "int[8]")                 # the last field: up to malloc's size (and i & 7)
    c = p.decompile(at(p, "run"))
    assert "(*param_1->func)(param_1);" in c
    assert "sleep(param_1->seconds);" in c
    assert "param_1->field_28[param_2 & 7]" in c
    assert "param_1 = param_1->next;" in c


def test_rename_field(sample):
    path = sample(HEAP)
    p = Program.open(path)
    refine.recover(p, at(p, "new_item"))
    c = p.decompile(at(p, "run"))
    pos = c.index("field_28") + 2
    assert refine.field_at(p, c, pos) == ("struct auto_new_item", "field_28")
    refine.rename_field(p, "struct auto_new_item", "field_28", "hits")
    assert "param_1->hits[param_2 & 7]" in p.decompile(at(p, "run"))
    with pytest.raises(ValueError):
        refine.rename_field(p, "auto_new_item", "hits", "next")      # taken
    assert main(["field", path, "auto_new_item", "field_0", "key"]) in (0, None)
    assert "->key" in Program.open(path).decompile(at(p, "new_item"))


def test_function_called_through_a_field(sample):
    # new_item stores show in it->visit, run calls it->visit(it): show gets the structure too
    p = Program.open(sample(HEAP))
    rec = refine.recover(p, at(p, "new_item"))
    assert rec.prototypes[at(p, "show")] == "void show(struct auto_new_item *param_1)"
    c = p.decompile(at(p, "show"))
    assert "param_1->field_28[param_1->field_0 & 7]" in c          # it->hits[it->key & 7]: (i + 10) * 4
    assert "flags" not in c                                         # key & 7 is an index, not a flag test


def test_structure_inside(sample):
    # zlib: strm->state, a pointer loaded from the z_stream, is a structure of its own (deflate_state), whose
    # first field points back to the z_stream
    p = Program.open(sample("zlibtest-x64-symbols.exe"))
    fa = refine.function_accesses(p, at(p, "deflateEnd"))
    assert "p0.28" in fa.roots and any(a.offset == 8 for a in fa.accesses["p0.28"])
    rec = refine.recover(p, at(p, "deflateEnd"))
    outer = p.types.lookup("struct auto_deflateEnd_1")
    inner = {f.offset: f for f in outer.fields}[0x28]
    assert str(inner.type) == "struct auto_deflateEnd_1_28 *"
    state = inner.type.target
    assert str({f.offset: f for f in state.fields}[0].type) == "struct auto_deflateEnd_1 *"
    assert state.size == 0x1720
    assert len(rec.structures) == 2
    c = p.decompile(at(p, "deflateEnd"))
    assert "paVar3 = param_1->field_28" in c and "paVar3->field_0 == param_1" in c


def test_each_function_decompiled_once(sample, monkeypatch):
    p = Program.open(sample("zlibtest-x64-symbols.exe"))
    seen = []
    original = refine.function_accesses
    monkeypatch.setattr(refine, "function_accesses", lambda prog, a: seen.append(a) or original(prog, a))
    refine.recover(p, sorted(p.analysis.functions), apply=False)
    assert len(seen) == len(set(seen))

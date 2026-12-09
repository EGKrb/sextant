"""Pseudocode refinement: calls' results inside the expressions that use them, structures and arrays recovered
from pointer parameters and handed to every function the pointers go through (src/refine.c)."""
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
    offsets = {a.offset: a for a in fa.accesses[0]}
    assert offsets[0].size == 4 and offsets[0x18].pointer
    assert fa.links[0] == {0x18}                         # r = r->next: a list of the same structure
    assert (0, 6, at(p, "checksum"), 0) in fa.passes      # checksum(r->name, ...)
    fa = refine.function_accesses(p, at(p, "count_flagged"))
    assert {a.element for a in fa.accesses[0]} <= {0x30, 0x60}   # rs[i]: 48-byte elements (unrolled by 2)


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
    assert t.size == 0x24
    assert [(f.offset, str(f.type)) for f in t.fields if f.name.startswith("field")] == [
        (4, "short"), (0x10, "double"), (0x20, "int[1]")]
    c = p.decompile(at(p, "update"))
    assert "param_1->field_20[param_2 & 3]" in c
    assert "param_1->field_10 = score_of(param_1);" in c
    c = p.decompile(at(p, "score_of"))
    assert "total(param_1->field_20,4)" in c and "param_1->field_10" in c
    assert "param_1[uVar3]" in p.decompile(at(p, "total"))
    # saved in the project
    p.close()
    q = Program.open(path)
    assert q.types.lookup(s).size == 0x24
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
    assert "param_1 = param_1->field_18;" in c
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

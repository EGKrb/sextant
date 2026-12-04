"""Signatures: made from a program with symbols, they name the same library's functions in a stripped program."""
import pytest

from sextant import Program, signatures

LIB = {"lib_strlen", "lib_strcmp", "lib_memcpy", "lib_hash", "lib_atoi", "lib_lookup"}
TARGETS = ["x86_64-linux-gnu", "i386-linux-gnu", "aarch64-linux-gnu"]


def make(sample, target, **kw):
    p = Program.open(sample(f"siglib-a-{target}.elf"))
    try:
        return signatures.make([p], name="libdemo", include=lambda n: n.startswith("lib_"), **kw)
    finally:
        p.close()


@pytest.mark.parametrize("target", TARGETS)
def test_library_recognized(sample, target):
    sigs = make(sample, target)
    assert {s.name for s in sigs.signatures} == LIB
    p = Program.open(sample(f"siglib-b-{target}.elf"))
    assert not LIB & {p.name_of(f.start) for f in p.functions()}       # stripped
    found = p.apply_signatures(sigs)
    assert set(found.values()) == LIB
    for a, name in found.items():
        assert p.name_of(a) == name
        assert p.comment(a, "func") == "library: libdemo"
    p.close()


def test_file_roundtrip(sample, tmp_path):
    sigs = make(sample, "x86_64-linux-gnu")
    path = str(tmp_path / "libdemo.sxsig")
    sigs.save(path)
    back = signatures.SignatureSet.load(path)
    assert back.processor == "x86:LE:64" and back.name == "libdemo"
    assert [(s.name, s.pattern, s.mask, s.calls) for s in back.signatures] == \
        [(s.name, s.pattern, s.mask, s.calls) for s in sigs.signatures]
    p = Program.open(sample("siglib-b-x86_64-linux-gnu.elf"))
    assert set(p.apply_signatures(path, rename=False).values()) == LIB
    assert all(p.name_of(f.start) != "lib_hash" for f in p.functions())      # rename=False changes nothing
    p.close()




def test_prototypes_carried(sample):
    a = Program.open(sample("siglib-a-x86_64-linux-gnu.elf"))
    a.set_prototype(a.address_of("lib_hash"), "unsigned lib_hash(const char *s)")
    sigs = signatures.make([a], name="libdemo", include=lambda n: n.startswith("lib_"))
    a.close()
    hashsig = next(s for s in sigs.signatures if s.name == "lib_hash")
    assert ("lib_strlen" in {n for _, n in hashsig.calls})
    b = Program.open(sample("siglib-b-x86_64-linux-gnu.elf"))
    found = {n: a for a, n in b.apply_signatures(sigs).items()}
    assert b.prototype(found["lib_hash"]).params[0][0] == "s"
    b.close()


def test_no_false_matches(sample):
    sigs = make(sample, "x86_64-linux-gnu")
    p = Program.open(sample("structs-x86_64-linux-gnu.elf"))
    assert p.apply_signatures(sigs, rename=False) == {}
    p.close()


def test_other_processor(sample):
    sigs = make(sample, "aarch64-linux-gnu")
    p = Program.open(sample("siglib-b-x86_64-linux-gnu.elf"))
    with pytest.raises(ValueError):
        p.apply_signatures(sigs)
    p.close()

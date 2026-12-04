"""Every architecture: loading, the functions found, the decompiler's C."""
import pytest

from sextant import Program, decompiler

from conftest import samples

try:
    decompiler.find_server()
    HAVE_SERVER = True
except Exception:
    HAVE_SERVER = False
needs_server = pytest.mark.skipif(not HAVE_SERVER, reason="sextant-decomp is not built")

NAMES = {"my_strlen", "checksum", "classify"}


@pytest.fixture(scope="module", params=samples())
def program(request, tmp_path_factory):
    import shutil
    from conftest import SAMPLES
    import os
    dst = tmp_path_factory.mktemp("s") / request.param
    shutil.copy(os.path.join(SAMPLES, request.param), dst)
    p = Program.open(str(dst))
    yield p
    p.close()


def entry_of(p):
    return p.address_of("_start")


def test_functions(program):
    names = {program.name_of(f.start) for f in program.functions()}
    assert NAMES | {"_start"} <= names
    assert not [n for n in names if n.startswith("sub_")], names


def test_string_found(program):
    texts = {s.text for s in program.analysis.strings.values()}
    assert "hello from sextant" in texts


def test_classify_bounds(program):
    f = program.function_at(program.address_of("classify"))
    assert f is not None and f.end - f.start >= 8


@needs_server
def test_decompile_start(program):
    c = program.decompile(entry_of(program))
    assert 'my_strlen("hello from sextant")' in c
    assert "checksum(" in c and "classify" in c
    assert "counter" in c
    assert "WARNING: Bad instruction" not in c and "halt_baddata" not in c


@needs_server
def test_decompile_classify(program):
    c = program.decompile(program.address_of("classify"))
    assert "< 6" in c or "< 0x6" in c or "> 5" in c
    assert "0xffffffff" in c or "-1" in c


def test_listing(program):
    listing = program.listing()
    text = "\n".join(listing.text(r) for r in listing.rows)
    assert "===== classify =====" in text
    assert "CODE XREF" in text

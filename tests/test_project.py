"""The project database: the user's changes persist, opening alone writes nothing."""
import os

import pytest

from sextant import Program, decompiler

NAME = "sample-x86_64-linux-gnu.elf"


def test_open_writes_nothing(sample):
    path = sample(NAME)
    p = Program.open(path)
    p.listing()
    p.close()
    assert not os.path.exists(path + ".sxdb")


def test_changes_persist(sample):
    path = sample(NAME)
    p = Program.open(path)
    a = p.address_of("checksum")
    p.set_name(a, "hash31")
    p.set_comment(a, "multiplies by 31", "func")
    p.close()
    assert os.path.exists(path + ".sxdb")
    p = Program.open(path)
    assert p.name_of(a) == "hash31"
    assert p.address_of("hash31") == a
    assert p.comment(a, "func") == "multiplies by 31"
    assert "multiplies by 31" in "\n".join(p.listing().text(r) for r in p.listing().rows)
    p.close()


def test_other_version(sample):
    path = sample(NAME)
    p = Program.open(path)
    p.set_name(p.address_of("checksum"), "hash31")
    p.close()
    with open(path, "ab") as f:
        f.write(b"\0")
    with pytest.raises(ValueError):
        Program.open(path)


def test_empty_project_of_other_version_is_replaced(sample):
    path = sample(NAME)
    p = Program.open(path)
    a = p.address_of("checksum")
    p.set_name(a, "hash31")
    p.set_name(a, None)          # nothing of the user's left
    p.close()
    with open(path, "ab") as f:
        f.write(b"\0")
    Program.open(path).close()


def test_rename_reaches_decompiler(sample):
    try:
        decompiler.find_server()
    except Exception:
        pytest.skip("sextant-decomp is not built")
    path = sample(NAME)
    p = Program.open(path)
    start = p.address_of("_start")
    p.set_name(p.address_of("classify"), "score")
    assert "score(" in p.decompile(start)
    p.close()


def test_functions_added_and_removed(sample):
    path = sample(NAME)
    p = Program.open(path)
    a = p.address_of("classify")
    p.delete_function(a)
    assert a not in {f.start for f in p.functions()}
    p.add_function(a)
    assert a in {f.start for f in p.functions()}
    p.close()


def test_patch(sample):
    path = sample(NAME)
    p = Program.open(path)
    a = p.address_of("classify")
    before = p.read(a, 1)
    p.patch(a, b"\xc3")             # ret
    assert p.read(a, 1) == b"\xc3" != before
    p.close()
    p = Program.open(path)
    assert p.read(a, 1) == b"\xc3"
    p.close()


def test_functions_json(sample, capsys):
    import json
    from sextant.cli import main
    assert main(["functions", sample("zlibtest-x64-symbols.exe"), "--json"]) in (0, None)
    data = json.loads(capsys.readouterr().out)
    assert data["base"] == 0x140000000
    by_name = {f["name"]: f for f in data["functions"]}
    assert by_name["deflateEnd"]["named"] and by_name["deflateEnd"]["size"] > 0

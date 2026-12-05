"""Patch diffing: two versions of a program (a fixed bug, a changed constant, a function removed and one
added), two releases of a library, the names carried from one version to the other, the report."""
import json
import os

import pytest

from sextant import Program, decompiler, diff
from conftest import SAMPLES


def has_server():
    try:
        decompiler.find_server()
        return True
    except Exception:
        return False


def pair(sample, kind):
    return Program.open(sample(f"patch-v1-{kind}")), Program.open(sample(f"patch-v2-{kind}"))


def test_patch_with_symbols(sample):
    old, new = pair(sample, "x86_64.elf")
    d = diff.compare(old, new)
    s = d.summary()
    assert (s["identical"], s["changed"], s["removed"], s["added"]) == (4, 3, 1, 1)
    assert {m.old_name for m in d.changed()} == {"parse_message", "timeout_for", "entry"}
    assert all(m.old_name == m.new_name for m in d.matches)
    assert [d.old_info[a].name for a in d.removed] == ["legacy_mode"]
    assert [d.new_info[a].name for a in d.added] == ["validate_length"]
    # the changed constant is the changed instruction
    m = next(m for m in d.matches if m.old_name == "timeout_for")
    rows = [r for r in d.instruction_diff(m) if r[0] != "same"]
    assert len(rows) == 1 and rows[0][0] == "changed" and "0x3e8" in rows[0][1] and "0x1388" in rows[0][2]


def test_patch_without_symbols(sample):
    old, new = pair(sample, "x64.exe")
    d = diff.compare(old, new)
    s = d.summary()
    assert (s["identical"], s["changed"], s["removed"], s["added"]) == (3, 3, 1, 1)
    parse = max(d.changed(), key=lambda m: len(d.new_info[m.new].insns))       # the function the fix grew
    ostate, nstate = d.block_diff(parse)
    assert "added" in nstate.values() and "same" in ostate.values()
    if has_server():
        text = "\n".join(d.c_diff(parse))
        assert "+  if (" in text and "return -1" in text
        timeout = next(m for m in d.changed() if len(d.old_info[m.old].insns) == len(d.new_info[m.new].insns) < 10)
        text = "\n".join(d.c_diff(timeout))
        assert "-  uVar1 = 1000;" in text and "+  uVar1 = 5000;" in text


def test_versions_of_a_library(sample):
    """zlib 1.3.1 and 1.3.2, both stripped; the builds with symbols say what is right"""
    old, new = Program.open(sample("zlib131test-x64.exe")), Program.open(sample("zlibtest-x64.exe"))
    t_old = Program.open(sample("zlib131test-x64-symbols.exe"))
    t_new = Program.open(sample("zlibtest-x64-symbols.exe"))
    d = diff.compare(old, new)
    right, wrong = 0, []
    for m in d.matches:
        a, b = t_old.name_of(m.old), t_new.name_of(m.new)
        if a.startswith("sub_") or b.startswith("sub_"):
            continue
        if a == b:
            right += 1
        else:
            wrong.append((a, b))
    # zlib 1.3.2 moved code into new _z functions (uncompress -> uncompress_z...); crc32_combine(64) are the same
    allowed = {("uncompress", "uncompress_z"), ("uncompress2", "uncompress2_z"), ("adler32_z", "adler32"),
               ("crc32_combine64", "crc32_combine"), ("crc32_combine", "crc32_combine64")}
    assert right >= 90
    assert set(wrong) <= allowed
    assert d.summary()["identical"] >= 55


def test_port_names(sample):
    old, new = pair(sample, "x64.exe")
    for i, f in enumerate(old.functions()):
        old.set_name(f.start, f"function_{i}")
    old.set_comment(old.functions()[0].start, "documented in the old version", "func")
    d = diff.compare(old, new)
    unnamed = [m for m in d.matches if m.new_name.startswith("sub_")]
    n = d.port_names()
    assert n == len(unnamed) >= 4
    for m in unnamed:
        assert new.name_of(m.new) == old.name_of(m.old)
    entry = next(m for m in d.matches if not m.new_name.startswith("sub_"))
    assert new.name_of(entry.new) == entry.new_name                  # a real name is kept
    assert d.port_names(overwrite=True) >= 1 and new.name_of(entry.new) == old.name_of(entry.old)
    first = d.by_old(old.functions()[0].start)
    assert new.comment(first.new, "func") == "documented in the old version"
    new.close()
    new = Program.open(new.binary.path)          # kept in the new version's project
    assert new.name_of(first.new) == old.name_of(first.old)


def test_report_and_json(sample, tmp_path):
    old, new = pair(sample, "x86_64.elf")
    d = diff.compare(old, new)
    page = diff.html_report(d, decompile=has_server())
    assert "<!doctype html>" in page and "parse_message" in page and "validate_length" in page
    assert "legacy_mode" in page and "93.4%" in page
    data = d.to_json()
    assert data["summary"]["changed"] == 3 and len(data["matches"]) == 7
    json.dumps(data)


def test_cli(sample, tmp_path):
    from test_formats import run_cli
    a, b = sample("patch-v1-x86_64.elf"), sample("patch-v2-x86_64.elf")
    out = run_cli("diff", a, b, "--html", str(tmp_path / "r.html"), "--json", str(tmp_path / "r.json"))
    assert "3 changed, 1 removed, 1 added" in out and "legacy_mode" in out
    assert os.path.getsize(tmp_path / "r.html") > 1000
    assert json.load(open(tmp_path / "r.json"))["summary"]["identical"] == 4
    out = run_cli("diff", a, b, "-f", "timeout_for")
    assert "0x3e8" in out and "0x1388" in out

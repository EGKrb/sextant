"""Raw images, Windows PE files, the command line."""
import os
import subprocess
import sys

import pytest

from sextant import Program, decompiler, loader

from conftest import ROOT

NOTEPAD = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "notepad.exe")


def has_server():
    try:
        decompiler.find_server()
        return True
    except Exception:
        return False


def test_raw_image(sample, tmp_path):
    elf = loader.load(sample("sample-riscv64-linux-gnu.elf"))
    text = next(s for s in elf.segments if s.execute)
    raw = tmp_path / "text.bin"
    raw.write_bytes(elf.data[text.offset:text.offset + text.filesize])
    start = next(a for a, n in elf.symbols.items() if n == "checksum")
    p = Program.open(str(raw), language="RISCV:LE:64:default", base=text.start)
    p.add_function(start)
    f = p.function_at(start)
    assert f is not None and f.end > start + 8
    p.close()
    # the project remembers how the image was loaded
    p = Program.open(str(raw))
    assert p.binary.format == "RAW" and p.binary.base == text.start
    p.close()


@pytest.mark.skipif(not os.path.exists(NOTEPAD), reason="no notepad.exe")
def test_pe_notepad(tmp_path):
    p = Program.open(NOTEPAD, database=str(tmp_path / "notepad.sxdb"))
    assert p.binary.format == "PE"
    assert len(p.functions()) > 100
    assert any(i.name == "GetProcAddress" or i.name.startswith("CreateWindow") for i in p.imports())
    entry = p.binary.entries[0][0]
    if has_server():
        c = p.decompile(entry)
        assert "(" in c and "{" in c
    p.close()


def run_cli(*args):
    r = subprocess.run([sys.executable, "-m", "sextant", *args], cwd=ROOT, capture_output=True, text=True,
                       timeout=300)
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_cli(sample):
    path = sample("sample-aarch64-linux-gnu.elf")
    assert "AARCH64" in run_cli("info", path)
    assert "classify" in run_cli("functions", path)
    assert "hello from sextant" in run_cli("strings", path)
    run_cli("rename", path, "classify", "score")
    assert "score" in run_cli("functions", path)
    if has_server():
        assert "score(" in run_cli("decompile", path, "_start")


def test_cli_signatures(sample, tmp_path):
    a = sample("siglib-a-x86_64-linux-gnu.elf")
    b = sample("siglib-b-x86_64-linux-gnu.elf")
    sig = str(tmp_path / "libdemo.sxsig")
    assert "6 signatures" in run_cli("sigmake", sig, a, "--prefix", "lib_")
    out = run_cli("sigapply", b, sig)
    assert "6 function(s) recognized" in out
    assert "lib_lookup" in run_cli("functions", b)

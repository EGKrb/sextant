"""The sources themselves: no stray control characters (a NUL byte breaks Python's import)."""
import glob
import os

from conftest import ROOT


def test_no_nul_bytes():
    files = [f for d in ("sextant", "tools", "tests", "packaging") for f in
             glob.glob(os.path.join(ROOT, d, "**", "*.py"), recursive=True)]
    assert files
    bad = [f for f in files if b"\x00" in open(f, "rb").read()]
    assert not bad

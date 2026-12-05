r"""The sources themselves: no stray control characters (a NUL byte breaks Python's import; a backspace where a
regular expression meant \b silently matches nothing)."""
import glob
import os

from conftest import ROOT

ALLOWED = {9, 10, 13}          # tab, line feed, carriage return


def test_no_control_characters():
    files = [f for d in ("sextant", "tools", "tests", "packaging") for f in
             glob.glob(os.path.join(ROOT, d, "**", "*.py"), recursive=True)]
    assert files
    bad = [f for f in files if any(c < 32 and c not in ALLOWED for c in open(f, "rb").read())]
    assert not bad

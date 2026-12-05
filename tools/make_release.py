"""Builds the Windows release archive: dist/sextant-<version>-win64.zip

    sextant-<version>/
        sextant/            the Python package
        bin/                sextant-decomp.exe (Ghidra's decompiler as a server)
        specs/              the compiled processor specifications
        sextant.cmd         python -m sextant with this folder on the path
        requirements.txt    pypcode, lief, PySide6
        README, licences

Run build.ps1 first.
"""
import os
import shutil
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from sextant import __version__  # noqa: E402

LAUNCHER = """@echo off
rem Sextant: python -m sextant with this folder on the path (needs: pip install -r requirements.txt)
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
python -m sextant %*
"""
REQUIREMENTS = "pypcode>=3.2\nlief>=0.16\nPySide6>=6.6\n"


def main():
    build = os.path.join(ROOT, "build")
    exe = os.path.join(build, "sextant-decomp.exe")
    if not os.path.isfile(exe):
        sys.exit("build.ps1 first")
    name = f"sextant-{__version__}"
    dist = os.path.join(ROOT, "dist")
    os.makedirs(dist, exist_ok=True)
    out = os.path.join(dist, f"{name}-win64.zip")
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        def add(src, arc):
            z.write(src, f"{name}/{arc}")
        for folder, dirs, files in os.walk(os.path.join(ROOT, "sextant")):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            for f in files:
                if f.endswith((".py", ".sxtl", ".sxsig", ".ico", ".png")) or f in ("index.json", "SOURCES.md"):
                    src = os.path.join(folder, f)
                    add(src, os.path.relpath(src, ROOT).replace(os.sep, "/"))
        add(exe, "bin/sextant-decomp.exe")
        specs = os.path.join(build, "specs")
        for folder, _, files in os.walk(specs):
            for f in files:
                src = os.path.join(folder, f)
                add(src, "specs/" + os.path.relpath(src, specs).replace(os.sep, "/"))
        for f in ("README.md", "README.fr.md", "LICENSE"):
            add(os.path.join(ROOT, f), f)
        add(os.path.join(ROOT, "third_party", "ghidra", "LICENSE"), "third_party/ghidra/LICENSE")
        add(os.path.join(ROOT, "third_party", "ghidra", "NOTICE"), "third_party/ghidra/NOTICE")
        z.writestr(f"{name}/sextant.cmd", LAUNCHER.replace("\n", "\r\n"))
        z.writestr(f"{name}/requirements.txt", REQUIREMENTS)
    print(out, os.path.getsize(out))


if __name__ == "__main__":
    main()

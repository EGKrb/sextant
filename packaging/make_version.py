"""packaging/version.txt: the version resource of the executables (from sextant.__version__)."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from sextant import __version__  # noqa: E402

parts = [int(x) for x in __version__.split(".")] + [0] * 4
v = tuple(parts[:4])
TEXT = f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={v}, prodvers={v}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0,
                    date=(0, 0)),
  kids=[StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'EGKrb'),
      StringStruct('FileDescription', 'Sextant: disassembler, decompiler and debugger'),
      StringStruct('FileVersion', '{__version__}'),
      StringStruct('InternalName', 'sextant'),
      StringStruct('LegalCopyright', 'Apache License 2.0'),
      StringStruct('ProductName', 'Sextant'),
      StringStruct('ProductVersion', '{__version__}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])])
"""
with open(os.path.join(ROOT, "packaging", "version.txt"), "w", encoding="utf-8") as f:
    f.write(TEXT)
print(__version__)

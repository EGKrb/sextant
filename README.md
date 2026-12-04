# Sextant

*[Français](README.fr.md)*

Sextant is an interactive disassembler and decompiler for Windows. It opens PE, ELF and Mach-O files (or raw
images), finds the functions, shows the listing, the control-flow graph and the C pseudocode of each function, and
keeps your names, comments and patches in a project file next to the binary. Everything is also available from the
command line and from Python.

It is built on open components: Ghidra's SLEIGH processor descriptions (through [pypcode](https://github.com/angr/pypcode))
for disassembly, Ghidra's decompiler (C++, built here as a small server), [LIEF](https://lief.re) for the file formats
and Qt (PySide6) for the window.

## What it does

| | |
|---|---|
| **Formats** | PE (x86, x64, ARM, ARM64), ELF (executables, shared objects, relocations as imports), Mach-O (x86-64, ARM64), raw images at any address |
| **Processors** | every SLEIGH language: x86/x64, ARM/Thumb, AArch64, MIPS (32/64, both endiannesses), PowerPC (32/64), RISC-V, SPARC, 68k, AVR, 8051 and more (`sextant --languages`) |
| **Analysis** | recursive descent from entry points, exports, symbols and exception tables; tail calls; no-return functions; jump tables; import thunks; Thumb functions; delay slots; conditional returns (ARM IT blocks); PowerPC64 local entry points; ASCII and UTF-16 strings; cross-references |
| **Types** | C declarations (struct, union, enum, typedef, function pointers, bit fields, `#pragma pack`, `__attribute__((packed))`) laid out for the binary's data model; the usual C and Windows typedefs built in; types on data (structures shown field by field in the listing) and function prototypes, both used by the decompiler |
| **Signatures** | `.sxsig` files made from binaries that have names; they name the same library functions in stripped binaries (bytes that depend on the link masked, callees compared, prototypes carried along) |
| **Decompiler** | Ghidra's decompiler with the names of functions, imports, globals and strings, your types and prototypes; constants from read-only and RELRO/GOT memory; MIPS `t9` and PowerPC64 `r12` set on entry |
| **Listing** | segments, function headers, labels, instructions with names in their operands, cross-reference comments, strings, pointers, undefined bytes |
| **Graph** | layered layout of the basic blocks, orthogonal edges routed around the blocks, true/false branches in green/red, back edges on the side |
| **Project** | names, comments (end of line, repeatable, before, function), created/deleted functions, prototypes, bookmarks, byte patches; saved in `<binary>.sxdb` (SQLite), only once something is changed |
| **Debugger** | Windows programs, 64-bit and 32-bit (WOW64): launch or attach, breakpoints (int3, and hardware on execution, write or access), step into, step over, run to cursor, registers (editable), stack, modules, threads, memory; the listing follows the process (ASLR handled) and keeps the breakpoints in the project |
| **Scripting** | a Python API (`Program`), a console in the window, `sextant script` from the command line |

Sextant ships no ready-made signature files (you make them from your own binaries), has no prototypes for system
APIs beyond the common typedefs, and debugs Windows programs only (no remote or Linux debugging).

## Installing

**From a release**: download `sextant-<version>-win64.zip` from the
[releases](https://github.com/EGKrb/sextant/releases), extract it, then with Python 3.10 or later:

```
pip install -r requirements.txt
sextant.cmd gui program.exe
```

The archive holds the decompiler already built (`bin\sextant-decomp.exe`) and the processor specifications.

**From the sources**, Python 3.10 or later:

```
python -m venv .venv
.venv\Scripts\pip install pypcode lief PySide6
```

The decompiler is native code. Build it once with Visual Studio 2022 (C++ tools), CMake and Ninja:

```
powershell -ExecutionPolicy Bypass -File build.ps1
```

This produces `build\sextant-decomp.exe` and the compiled processor specifications in `build\specs`. Sextant finds
them there (or through `SEXTANT_DECOMP` and `SEXTANT_SPECS`). Without them everything works except decompilation.

## Using it

The window:

```
python -m sextant gui program.exe
```

| Key | Action |
|---|---|
| `G` | jump to an address or a name |
| `Esc` / `Ctrl+Enter` | back / forward |
| `Space` | listing / graph |
| `F5` | pseudocode of the current function |
| `N` | rename |
| `;` / `:` | comment / repeatable comment |
| `X` | cross-references to the item |
| `P` / `Del` | create / delete a function |
| `Y` | type of the data here, or prototype of the function here |
| `U` | remove the type of the data here |
| `Alt+T` / `Alt+B` | search text / bytes |
| `Alt+M` | bookmark |
| `Alt+F7` | run a Python script |
| `F9` | start the program under the debugger / continue |
| `F2` | breakpoint here (Debugger menu: hardware breakpoints) |
| `F7` / `F8` / `F4` | step into / step over / run to cursor |
| `Ctrl+F2` | terminate the process |

Double-clicking a name in the listing, the graph or the pseudocode follows it.

The command line:

```
python -m sextant info program.exe
python -m sextant functions program.exe
python -m sextant disasm program.exe main
python -m sextant decompile program.exe 0x140001000
python -m sextant xrefs program.exe CreateFileW
python -m sextant rename program.exe 0x140001000 parse_options
python -m sextant decompile firmware.bin 0x8000100 --language ARM:LE:32:v8 --base 0x8000000
python -m sextant sigmake zlib.sxsig zlib-with-symbols.dll --name zlib
python -m sextant sigapply stripped.exe zlib.sxsig
python -m sextant debug program.exe -b parse_options --hw w:0x140020000:4 --regs
python -m sextant types program.exe --add structs.h
python -m sextant settype program.exe 0x140020000 "struct config"
python -m sextant prototype program.exe 0x140001000 "int parse_options(int argc, char **argv)"
```

The **Local types** panel of the window holds the project's C declarations: edit them, *Apply*, then `Y` on an
address types the data there (`struct config`, `char[16]`, `DWORD *`) and `Y` in a function sets its prototype.

Python:

```python
from sextant import Program

p = Program.open("program.exe")
for f in p.functions():
    print(hex(f.start), p.name_of(f.start))
p.set_name(0x140001000, "parse_options")
p.set_comment(0x140001010, "length of the argument")
p.add_local_types("struct config { int version; char name[32]; struct config *next; };")
p.set_data_type(0x140020000, "struct config")
p.set_prototype(0x140001000, "int parse_options(int argc, char **argv)")
print(p.decompile(0x140001000))
for frm, kind in p.xrefs_to(p.address_of("CreateFileW")):
    print(kind, p.describe(frm))

from sextant.debugger import Debugger
d = Debugger.launch("program.exe")              # stops at the entry point
delta = d.base - p.binary.base                  # where the system loaded it
d.add_breakpoint(0x140001000 + delta)
print(d.cont(), d.registers()["rcx"])
d.step_over()
d.kill()
```

## How it works

- `sextant/loader.py` maps the file into segments and collects entry points, symbols, imports and exports.
- `sextant/disasm.py` decodes instructions with SLEIGH and reads their p-code to classify them (jumps, calls,
  returns, conditional forms) and to find the addresses they reference.
- `sextant/typesys.py` parses C declarations and lays the types out for the binary's data model.
- `sextant/signatures.py` makes and applies the function signatures.
- `sextant/analysis.py` finds the functions, their basic blocks, the cross-references and the strings.
- `sextant/decompiler.py` drives `sextant-decomp` (`native/decomp_server.cpp`): the image, the import stand-ins, the
  names, the read-only ranges and the processor context are sent over a pipe and the decompiler answers with C.
- `sextant/program.py` puts them together with the project database (`sextant/db.py`); the analysis itself is
  recomputed at each opening (it takes seconds) and only your changes are stored.
- `sextant/debugger.py` is the debugger, on the Win32 debugging API.
- `sextant/gui/` is the window; `sextant/gui/layout.py` lays the graphs out.

## Tests

```
.venv\Scripts\pip install pytest
.venv\Scripts\python -m pytest
```

`tests/samples` holds the same small program built for thirteen targets (x86, x86-64, ARM, Thumb, AArch64, MIPS
big and little endian, PowerPC, PowerPC64, RISC-V 32/64, Mach-O x86-64 and ARM64) by `tests/samples/build.sh`. The
tests check the functions found, the strings, the listing and the decompiled C on each of them, the project file,
raw images, the command line and the graph layout. A second program with a linked list (x86-64 and ARM) checks
the types: layouts for each data model, the listing of typed data and the decompiled C with structure fields. A
small library linked into two programs (one with symbols, one stripped; x86-64, i386, AArch64) checks the
signatures, and a Windows program without C library (x64 and 32-bit) the debugger.

## Licences

Sextant is under the Apache License 2.0. `third_party/ghidra` holds parts of
[Ghidra](https://github.com/NationalSecurityAgency/ghidra) (the decompiler and the processor specifications), under
the Apache License 2.0 (see `third_party/ghidra/LICENSE` and `NOTICE`). pypcode is under the BSD 2-clause, Apache 2.0 and zlib licences,
LIEF under the Apache License 2.0 and PySide6 under the LGPL v3.

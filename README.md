# Sextant

*[Français](README.fr.md)*

Sextant is an interactive disassembler, decompiler and debugger for Windows. It opens PE, ELF and Mach-O files (or
raw images), finds the functions, shows the listing, the control-flow graph and the C pseudocode of each function,
names the library functions it recognizes, types the calls to system functions, debugs Windows programs and, through
the GDB protocol, Linux programs and other processors. Your names, comments, types and patches are kept in a project
file next to the binary. Everything is also available from the command line and from Python.

It is built on open components: Ghidra's SLEIGH processor descriptions (through [pypcode](https://github.com/angr/pypcode))
for disassembly, Ghidra's decompiler (C++, built here as a small server), [LIEF](https://lief.re) for the file formats
and Qt (PySide6) for the window.

## What it does

| | |
|---|---|
| **Formats** | PE (x86, x64, ARM, ARM64), ELF (executables, shared objects, relocations as imports), Mach-O (x86-64, ARM64), raw images at any address |
| **Processors** | every SLEIGH language: x86/x64, ARM/Thumb, AArch64, MIPS (32/64, both endiannesses), PowerPC (32/64), RISC-V, SPARC, 68k, AVR, 8051 and more (`sextant --languages`) |
| **Analysis** | recursive descent from entry points, exports, symbols (ELF, Mach-O, the COFF table of MinGW programs) and exception tables; tail calls; no-return functions; jump tables; import thunks; Thumb functions; delay slots; conditional returns (ARM IT blocks); PowerPC64 local entry points; position-independent i386 code; ASCII and UTF-16 strings; cross-references |
| **Types** | C declarations (struct, union, enum, typedef, function pointers, bit fields, `#pragma pack`, `__attribute__((packed))`) laid out for the binary's data model; types on data (structures shown field by field in the listing) and function prototypes |
| **System prototypes** | 14,700 Windows functions (x64; 9,700 for 32-bit) with their 17,700 types, and 2,900 C library and POSIX functions, taken from the MinGW-w64 and glibc headers: imports and recognized library functions get their prototypes in the listing and the decompiler (`hFile = CreateFileW(L"...", 0x80000000, 1, (LPSECURITY_ATTRIBUTES)0x0, 3, 0x80, (HANDLE)0x0)`) |
| **Signatures** | 332,000 signatures of common libraries, several versions of each, for the usual toolchains (MinGW-w64 with Clang or GCC, Windows x64 and x86; glibc-based Linux x86-64 and ARM64; see below); the Visual C++ runtime's made on your machine from your Visual Studio, the first time a Visual C++ program needs them; functions of other versions recognized by their similar code; `.sxsig` files made from static libraries (`.a`, `.lib`, `.o`, `.obj`, whose relocations show what the link changes) or from binaries that have names; functions found in stripped binaries, including those the analysis had not found |
| **C++ run-time type information** | Visual C++ classes: type descriptors, object locators and virtual function tables named (`??_7bad_alloc@std@@6B@`), which also tells look-alike functions apart |
| **Decompiler** | Ghidra's decompiler with the names of functions, imports, globals and strings, the types and prototypes; constants from read-only and RELRO/GOT memory; MIPS `t9` and PowerPC64 `r12` set on entry |
| **Pseudocode refinement** | fewer temporaries: a call's result used once is printed inside the expression that uses it, nested calls in the order they run (`iVar1 = mix(walk(table),count_flagged(table,3));` where Ghidra declares three variables); structures and arrays recovered from how pointers are used, whether parameters or local variables holding what a call returned (`p = malloc(0x48)`, a function returning what it allocated): fields by offset and size, floating-point values, function pointers, arrays inside a structure, arrays of structures, a structure linking to itself as in a list, the structure a field points to (zlib's `strm->state`: a `deflate_state` of its own, pointing back to the `z_stream`); the structure's size from the allocation (malloc, calloc, HeapAlloc, operator new...) or a memset of the whole, so that a last field that is an array gets its length, and arrays' lengths from how far their index goes (`i & 7`, `i < 8`, a count the callers pass); fields named after their use (`next`, `prev`, `flags`, `func`, the library parameter the value goes to such as `seconds` or `hWnd`, `text`), `field_<offset>` otherwise, and `N` on a field in the pseudocode renames it. The type goes to every function the pointer goes through, callers and callees, parameters, return values, the functions a field holds and calls with it (`it->visit = show; it->visit(it)`: `show(struct x *)`) and, for a library function such as malloc, the prototype of that one call: the C reads `param_1->field_20[param_2 & 3]`, `param_1 = param_1->next`, `(*param_1->func)(param_1)`, `sleep(param_1->seconds)`, `param_1[i].field_4`, `values[i]`; a structure you give a parameter (`Y`) goes the same way |
| **Listing** | segments, function headers, labels, instructions with names in their operands, cross-reference comments, strings, pointers (imports with their prototype), typed data, undefined bytes |
| **Graph** | layered layout of the basic blocks, orthogonal edges routed around the blocks, true/false branches in green/red, back edges on the side |
| **Project** | names, comments (end of line, repeatable, before, function), created/deleted functions, types, prototypes, bookmarks, breakpoints, byte patches; saved in `<binary>.sxdb` (SQLite), only once something is changed |
| **Patch diffing** | two versions of a program compared: functions matched in stages (name, bytes, code without addresses, strings and imports, structure, call graph, address order, similar code), each pair identical or changed with a similarity; for a changed function, its basic blocks (same, changed, added, removed), its instructions side by side and its decompiled C diff; functions added and removed; the old version's names, comments and prototypes carried to the new one; an HTML report to share |
| **Debugger** | Windows programs, 64-bit and 32-bit (WOW64): launch or attach, breakpoints (int3, and hardware on execution, write or access), step into, step over, run to cursor, registers (editable), stack, modules, threads, memory. Linux programs and other processors through the GDB Remote Serial Protocol: gdbserver (started inside WSL for Linux x86 programs), QEMU user mode (any processor it emulates), or any GDB server (`host:port`: a remote machine, a board, QEMU system mode). The listing follows the process (ASLR and position-independent executables handled) |
| **Scripting** | a Python API (`Program`), a console in the window, `sextant script` from the command line |

## Installing

**With the installer**: download `sextant-<version>-setup.exe` from the
[releases](https://github.com/EGKrb/sextant/releases) and run it. It installs for all users (Program Files,
administrator rights) or for you only (no administrator rights), adds a Start menu entry, an optional desktop
shortcut and *Open with Sextant* in Explorer. Nothing else is needed: Python, Qt and the decompiler are inside. It
puts `sextant-gui.exe` (the window) and `sextant.exe` (the command line) in the installation folder.

```
sextant-0.5.0-setup.exe /S /CurrentUser /D=C:\Tools\Sextant      (silent install)
```

**Without installing**: download `sextant-<version>-portable.zip` and extract it anywhere: the same programs as the
installer, in a `Sextant` folder ([Fathom](https://github.com/EGKrb/Fathom) ships it for its `sextant.*` commands).

**With Python**: download `sextant-<version>-win64.zip`, extract it, then with Python 3.10 or later:

```
pip install -r requirements.txt
sextant.cmd gui program.exe
```

**From the sources**, Python 3.10 or later:

```
python -m venv .venv
.venv\Scripts\pip install pypcode lief PySide6
powershell -ExecutionPolicy Bypass -File build.ps1
```

`build.ps1` needs Visual Studio 2022 (C++ tools), CMake and Ninja; it produces `build\sextant-decomp.exe` and the
compiled processor specifications in `build\specs` (Sextant finds them there, or through `SEXTANT_DECOMP` and
`SEXTANT_SPECS`; without them everything works except decompilation). `packaging\make_setup.ps1` then builds the
installer (PyInstaller and NSIS).

## Using it

The window: `sextant-gui.exe program.exe` (or `python -m sextant gui program.exe`).

| Key | Action |
|---|---|
| `G` | jump to an address or a name |
| `Esc` / `Ctrl+Enter` | back / forward |
| `Space` | listing / graph |
| `F5` | pseudocode of the current function |
| `N` | rename (on a field in the pseudocode: the structure's field) |
| `;` / `:` | comment / repeatable comment |
| `X` | cross-references to the item |
| `P` / `Del` | create / delete a function |
| `Y` | type of the data here, or prototype of the function here (a structure given to a parameter goes to the functions the pointer goes through) |
| `Ctrl+Shift+S` | recover the structures and arrays of the function's pointer parameters |
| *View > Inline call results* | a call's result inside the expression using it (on), or a variable for each (Ghidra's way) |
| `U` | remove the type of the data here |
| `Alt+T` / `Alt+B` | search text / bytes |
| `Alt+M` | bookmark |
| `Alt+F7` | run a Python script |
| `F9` | start the program under the debugger / continue |
| *File > Compare with a newer / older version* | patch diffing: the comparison window (functions, instructions side by side, both graphs coloured, C diff, HTML report, names to the new version) |
| `F2` | breakpoint here (Debugger menu: hardware breakpoints) |
| `F7` / `F8` / `F4` | step into / step over / run to cursor |
| `Ctrl+F2` | terminate the process |

Double-clicking a name in the listing, the graph or the pseudocode follows it. *File > Apply Sextant's signatures*
names the library functions; the **Local types** panel holds the project's C declarations.

`F9` on a Linux program starts it under gdbserver inside WSL (x86 programs; Sextant fetches gdbserver into your WSL
home if it is missing) or under QEMU user mode for other processors (`qemu-<cpu>` on the PATH, or the folder in
`SEXTANT_QEMU`). *Debugger > Remote debugging* connects to any GDB server.

The command line (`sextant.exe`, or `python -m sextant`):

```
sextant info program.exe
sextant functions program.exe
sextant functions program.exe --json
sextant gui program.exe --goto parse_options
sextant disasm program.exe main
sextant decompile program.exe 0x140001000
sextant decompile program.exe 0x140001000 --no-inline
sextant refine program.exe parse_options --show
sextant refine program.exe --all                        (zlib: 147 functions, 78 structures, 12 s)
sextant field program.exe auto_parse_options_1 field_8 next
sextant xrefs program.exe CreateFileW
sextant rename program.exe 0x140001000 parse_options
sextant decompile firmware.bin 0x8000100 --language ARM:LE:32:v8 --base 0x8000000
sextant sigapply stripped.exe --bundled
sextant sigmsvc
sextant sigupdate
sextant sigmake mylib.sxsig mylib.lib --name mylib
sextant sigapply stripped.exe mylib.sxsig
sextant types program.exe --add structs.h
sextant settype program.exe 0x140020000 "struct config"
sextant prototype program.exe 0x140001000 "int parse_options(int argc, char **argv)"
sextant diff old.dll new.dll --html report.html
sextant diff old.dll new.dll -f parse_options
sextant diff old.dll new.dll --port --db-old old.dll.sxdb
sextant debug program.exe -b parse_options --hw w:0x140020000:4 --regs
sextant debug program.elf -b main                       (gdbserver in WSL)
sextant debug firmware.elf --qemu qemu-aarch64 -b main
sextant debug program.elf --remote 192.168.1.20:2345 -b main
```

Python:

```python
from sextant import Program

p = Program.open("program.exe")
p.apply_bundled_signatures()
for f in p.functions():
    print(hex(f.start), p.name_of(f.start), p.prototype(f.start))
p.set_name(0x140001000, "parse_options")
p.add_local_types("struct config { int version; char name[32]; struct config *next; };")
p.set_data_type(0x140020000, "struct config")
p.set_prototype(0x140001000, "int parse_options(int argc, char **argv)")
print(p.decompile(0x140001000))

from sextant import refine                            # structures and arrays from pointer parameters
rec = refine.recover(p, 0x140001000)                  # this function and those the pointers go through
print(rec.types, rec.prototypes)

from sextant import diff                              # patch diffing
d = diff.compare(Program.open("v1.dll"), Program.open("v2.dll"))
for m in d.changed():
    print(f"{m.similarity:.0%}", m.old_name, m.new_name)
print("\n".join(d.c_diff(d.changed()[0])))

from sextant.debugger import Debugger                 # Windows programs
d = Debugger.launch("program.exe")                    # stops at the entry point
delta = d.base - p.binary.base                        # where the system loaded it
d.add_breakpoint(0x140001000 + delta)
print(d.cont(), d.registers()["rcx"])
d.kill()

from sextant.remote import RemoteDebugger             # GDB servers
d = RemoteDebugger.connect("localhost", 1234, "AARCH64:LE:64:v8A")
```

## Shipped data

The system prototypes come from C headers read by clang (`tools/make_typelib.py`); each structure's layout was
checked against clang's.

| File | Functions | Source |
|---|---|---|
| `windows-x64.sxtl` | 14,708 | MinGW-w64 headers (Windows API, CRT, Winsock, NT, COM, crypto, shell...), x86_64 target |
| `windows-x86.sxtl` | 9,659 | the same headers, i686 target (calling conventions included) |
| `libc-x86_64.sxtl` | 2,912 | glibc headers (C library, POSIX, sockets, threads, `dlfcn`, `mman`...) |

### Signatures of libraries

The signature pack is published apart from the sources (it is too large for git), as the
[`signatures-…` releases](https://github.com/EGKrb/sextant/releases?q=signatures): the installer and the release
archive hold it, `sextant sigupdate` (or *File > Download library signatures*) downloads it. Its `SOURCES.md` lists
every package and version it was made from, with their licences. `tools/fetch_libraries.py` and
`tools/make_bundled_sigs.py --pack` make it again.

| Toolchain | Libraries | Versions |
|---|---|---|
| Windows x64, Clang (MSYS2 CLANG64) | MinGW-w64 runtime, LLVM libc++/libunwind/compiler-rt, OpenSSL, SQLite, curl, libxml2, zstd, xz, bzip2, zlib, Expat, PCRE2, Brotli, libffi, libiconv | 2 to 3 per library |
| Windows x64, GCC (MSYS2 UCRT64 and MINGW64) | the same, with the GCC runtimes (libstdc++, libgcc, libgomp...) instead of LLVM's | 2 to 3 per library |
| Windows x86, GCC (MSYS2 MINGW32) | the same as GCC x64 | 2 to 3 per library |
| Linux x86-64 (Ubuntu builds) | glibc 2.23 to 2.44, GCC 9 to 15 runtimes, OpenSSL, SQLite, zstd, xz, bzip2, zlib, Expat, PCRE2, libffi | up to 9 (glibc) |
| Linux ARM64 (Debian builds) | the same as Linux x86-64 | 3 to 5 |

Sextant picks the files that fit the binary: its processor and platform, and the toolchain its file points to
(Microsoft's linker leaves a "Rich" header; GCC keeps `.eh_frame`; the C runtime it imports).

**Visual C++.** Microsoft's runtime libraries are not redistributable, so their signatures are not in the pack:
Sextant makes them on your machine, from every Visual Studio or Build Tools installed (each MSVC toolset and
architecture: `libcmt`, `libvcruntime`, `libcpmt`, `libconcrt`, `msvcrt`, `msvcprt`, the debug builds, and the
Windows SDK's Universal CRT), the first time a program built with Visual C++ needs them (about 20 seconds per
toolset; `sextant sigmsvc` does it beforehand). They go to `%LOCALAPPDATA%\Sextant\sigs`. On a test program
linked statically (`/MT`), 434 of its 581 x64 runtime functions and 473 of its 647 x86 ones get their names, all
right; most of the rest are functions of a few bytes or several functions folded into one by the linker.

**Other versions.** A signature matches a function byte for byte (the bytes the link changes aside). For a
version of a library that is not in the pack, Sextant also compares the sequence of instructions: a function whose
code is at least 80% the same as one signature's, and like no other one's, gets its name, with the comment
*similar code, NN%*. A program linking zlib 1.3.1, with signatures of zlib 1.3.2 only: 14 functions by their bytes,
48 with similar code, none wrong.

## How it works

- `sextant/loader.py` maps the file into segments and collects entry points, symbols, imports and exports.
- `sextant/disasm.py` decodes instructions with SLEIGH and reads their p-code to classify them (jumps, calls,
  returns, conditional forms) and to find the addresses they reference.
- `sextant/analysis.py` finds the functions, their basic blocks, the cross-references and the strings.
- `sextant/typesys.py` parses C declarations, lays the types out for the binary's data model, and loads the system
  prototypes a program needs from the `.sxtl` libraries.
- `sextant/signatures.py` makes and applies the function signatures (bytes, calls, virtual function tables,
  similar code); `sextant/objfile.py` reads static libraries and object files (COFF, including /bigobj, and ELF);
  `sextant/msvc.py` makes the Visual C++ runtime's signatures from the Visual Studio installed here.
- `sextant/decompiler.py` drives `sextant-decomp` (`native/decomp_server.cpp`): the image, the import stand-ins, the
  names, the types and prototypes, the read-only ranges and the processor context are sent over a pipe and the
  decompiler answers with C.
- `sextant/refine.py` recovers structures and arrays: the decompiler reports each load and store made through a
  pointer that comes from a parameter or a call's result (offset, size, indexed or not and how far, walked like a
  list), the calls with their constant arguments, where pointers and loaded values go (arguments, the return value,
  indirect calls) (`decompile <address> accesses`); the places holding the same pointer, across calls and returns,
  make one structure, added to the local types, to the functions' prototypes and, for library functions, to the
  prototype of the call alone (`callproto`, Ghidra's per-call override). Callees without a prototype get a stand-in one, from
  their own decompilation, so that a pointer passed on unchanged is seen. Results of calls are inlined by a change
  to Ghidra's `ActionMarkExplicit` (see `third_party/ghidra/NOTICE`).
- `sextant/program.py` puts them together with the project database (`sextant/db.py`); the analysis itself is
  recomputed at each opening (it takes seconds) and only your changes are stored.
- `sextant/diff.py` compares two versions of a program (matching, block, instruction and C diffs, porting names,
  the HTML report).
- `sextant/debugger.py` is the Windows debugger (Win32 debugging API), `sextant/remote.py` the GDB protocol client.
- `sextant/gui/` is the window; `sextant/gui/layout.py` lays the graphs out.
- `tools/fetch_libraries.py` downloads the libraries of the signature pack, `tools/make_bundled_sigs.py` makes it.
- `packaging/` builds the installer: `make_setup.ps1` runs PyInstaller (`sextant.spec`) then NSIS (`sextant.nsi`).

## Tests

```
.venv\Scripts\pip install pytest
.venv\Scripts\python -m pytest
```

`tests/samples` holds the same small program built for thirteen targets (x86, x86-64, ARM, Thumb, AArch64, MIPS
big and little endian, PowerPC, PowerPC64, RISC-V 32/64, Mach-O x86-64 and ARM64) by `tests/samples/build.sh`. The
tests check the functions found, the strings, the listing and the decompiled C on each of them, the project file,
raw images, the command line and the graph layout. A program with a linked list (x86-64 and ARM) checks the types;
a small library linked into two programs (one with symbols, one stripped; x86-64, i386, AArch64) the signatures; a
program linking zlib statically (with and without its symbols) the shipped signatures; a program linking zlib
1.3.1 with signatures of zlib 1.3.2 the recognition of similar code; Visual C++ programs (x64 and x86, `/MT`, with
the linker's map) the run-time type information and the Visual C++ signatures; two versions of a program (a fixed bug,
a changed constant, a function removed and one added; Linux with symbols, Windows without) and two releases of
zlib the patch diffing; a program whose structure is reached only through pointers (fields, an array inside, a
list, an array of them, calls whose results are used once) the pseudocode refinement; a program allocating a structure with malloc and returning it (a list, a function pointer,
flags, a value given to a library function, an array as last field) the structures from calls, their size and the
field names; Windows programs without C library (x64 and 32-bit) the debugger; Linux programs without C library (x86-64 and AArch64) the GDB client under
QEMU and gdbserver when they are installed, and a GDB server written in the tests the protocol everywhere.

## Licences

Sextant is under the Apache License 2.0. `third_party/ghidra` holds parts of
[Ghidra](https://github.com/NationalSecurityAgency/ghidra) (the decompiler and the processor specifications), under
the Apache License 2.0 (see `third_party/ghidra/LICENSE` and `NOTICE`). pypcode is under the BSD 2-clause, Apache 2.0
and zlib licences, LIEF under the Apache License 2.0 and PySide6 under the LGPL v3. The shipped signatures are
derived from the libraries listed above, under their licences.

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
| **Signatures** | 37,600 signatures shipped for common libraries (see below); `.sxsig` files made from static libraries (`.a`, `.lib`, `.o`, `.obj`, whose relocations show what the link changes) or from binaries that have names; functions recognized in stripped binaries, including those the analysis had not found |
| **Decompiler** | Ghidra's decompiler with the names of functions, imports, globals and strings, the types and prototypes; constants from read-only and RELRO/GOT memory; MIPS `t9` and PowerPC64 `r12` set on entry |
| **Listing** | segments, function headers, labels, instructions with names in their operands, cross-reference comments, strings, pointers (imports with their prototype), typed data, undefined bytes |
| **Graph** | layered layout of the basic blocks, orthogonal edges routed around the blocks, true/false branches in green/red, back edges on the side |
| **Project** | names, comments (end of line, repeatable, before, function), created/deleted functions, types, prototypes, bookmarks, breakpoints, byte patches; saved in `<binary>.sxdb` (SQLite), only once something is changed |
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

Double-clicking a name in the listing, the graph or the pseudocode follows it. *File > Apply Sextant's signatures*
names the library functions; the **Local types** panel holds the project's C declarations.

`F9` on a Linux program starts it under gdbserver inside WSL (x86 programs; Sextant fetches gdbserver into your WSL
home if it is missing) or under QEMU user mode for other processors (`qemu-<cpu>` on the PATH, or the folder in
`SEXTANT_QEMU`). *Debugger > Remote debugging* connects to any GDB server.

The command line (`sextant.exe`, or `python -m sextant`):

```
sextant info program.exe
sextant functions program.exe
sextant disasm program.exe main
sextant decompile program.exe 0x140001000
sextant xrefs program.exe CreateFileW
sextant rename program.exe 0x140001000 parse_options
sextant decompile firmware.bin 0x8000100 --language ARM:LE:32:v8 --base 0x8000000
sextant sigapply stripped.exe --bundled
sextant sigmake mylib.sxsig mylib.lib --name mylib
sextant sigapply stripped.exe mylib.sxsig
sextant types program.exe --add structs.h
sextant settype program.exe 0x140020000 "struct config"
sextant prototype program.exe 0x140001000 "int parse_options(int argc, char **argv)"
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

The signatures are made from the static libraries of these packages (`tools/make_bundled_sigs.py`). They recognize
functions linked statically from the same library builds; programs built with Microsoft's compiler use other runtime
libraries: make their signatures from your Visual Studio's `.lib` files with `sextant sigmake`.

| File | Signatures | Library | Licence | Built from |
|---|---|---|---|---|
| `mingw-crt-x64` | 787 | MinGW-w64 C runtime (UCRT and MSVCRT parts, winpthreads, startup code) | ZPL-2.1 / public domain, MIT | MSYS2 CLANG64 crt 14.0.0, winpthreads 14.0.0 |
| `llvm-runtimes-x64` | 2,431 | LLVM libc++, libc++abi, libunwind, compiler-rt builtins | Apache-2.0 WITH LLVM-exception | MSYS2 CLANG64 23.1.4 |
| `openssl-x64` | 11,632 | OpenSSL libcrypto and libssl | Apache-2.0 | MSYS2 CLANG64 openssl 3.6.5 |
| `sqlite3-x64` | 2,224 | SQLite | public domain | MSYS2 CLANG64 sqlite3 3.54.0 |
| `libxml2-x64` | 2,083 | libxml2 | MIT | MSYS2 CLANG64 libxml2 2.15.4 |
| `curl-x64` | 1,820 | libcurl | curl | MSYS2 CLANG64 curl 8.23.0 |
| `zstd-x64` | 740 | Zstandard | BSD-3-Clause | MSYS2 CLANG64 zstd 1.5.7 |
| `libiconv-x64` | 451 | GNU libiconv | LGPL-2.1-or-later | MSYS2 CLANG64 libiconv 1.19 |
| `xz-x64` | 318 | liblzma | 0BSD | MSYS2 CLANG64 xz 5.8.4 |
| `expat-x64` | 313 | Expat | MIT | MSYS2 CLANG64 expat 2.9.0 |
| `pcre2-x64` | 259 | PCRE2 (8-bit) | BSD-3-Clause WITH PCRE2-exception | MSYS2 CLANG64 pcre2 10.49 |
| `brotli-x64` | 207 | Brotli | MIT | MSYS2 CLANG64 brotli 1.2.1 |
| `zlib-x64` | 123 | zlib | Zlib | MSYS2 CLANG64 zlib 1.3.2 |
| `libffi-x64` | 47 | libffi | MIT | MSYS2 CLANG64 libffi 3.8.0 |
| `bzip2-x64` | 38 | bzip2 | bzip2-1.0.6 | MSYS2 CLANG64 bzip2 1.0.8 |
| `glibc-x86_64` | 7,000 | GNU C Library (libc, libm, libmvec, libpthread, librt, libdl, libresolv, libutil) | LGPL-2.1-or-later | Ubuntu libc6-dev 2.43 |
| `gcc-runtimes-x86_64` | 6,684 | libstdc++, libsupc++, libgcc, libgcc_eh, libatomic, libgomp, libquadmath | GPL-3.0-or-later WITH GCC-exception-3.1 | Ubuntu GCC 15.2.0 |
| `pcre2-x86_64` | 279 | PCRE2 (8-bit) | BSD-3-Clause WITH PCRE2-exception | Ubuntu libpcre2-dev 10.46 |
| `zlib-x86_64` | 122 | zlib | Zlib | Ubuntu zlib1g-dev 1.3.1 |
| `libffi-x86_64` | 67 | libffi | MIT | Ubuntu libffi-dev 3.5.2 |

`sextant/data/sigs/index.json` lists the same with the exact package versions.

## How it works

- `sextant/loader.py` maps the file into segments and collects entry points, symbols, imports and exports.
- `sextant/disasm.py` decodes instructions with SLEIGH and reads their p-code to classify them (jumps, calls,
  returns, conditional forms) and to find the addresses they reference.
- `sextant/analysis.py` finds the functions, their basic blocks, the cross-references and the strings.
- `sextant/typesys.py` parses C declarations, lays the types out for the binary's data model, and loads the system
  prototypes a program needs from the `.sxtl` libraries.
- `sextant/signatures.py` makes and applies the function signatures; `sextant/objfile.py` reads static libraries
  and object files (COFF, including /bigobj, and ELF).
- `sextant/decompiler.py` drives `sextant-decomp` (`native/decomp_server.cpp`): the image, the import stand-ins, the
  names, the types and prototypes, the read-only ranges and the processor context are sent over a pipe and the
  decompiler answers with C.
- `sextant/program.py` puts them together with the project database (`sextant/db.py`); the analysis itself is
  recomputed at each opening (it takes seconds) and only your changes are stored.
- `sextant/debugger.py` is the Windows debugger (Win32 debugging API), `sextant/remote.py` the GDB protocol client.
- `sextant/gui/` is the window; `sextant/gui/layout.py` lays the graphs out.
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
program linking zlib statically (with and without its symbols) the shipped signatures; Windows programs without C
library (x64 and 32-bit) the debugger; Linux programs without C library (x86-64 and AArch64) the GDB client under
QEMU and gdbserver when they are installed, and a GDB server written in the tests the protocol everywhere.

## Licences

Sextant is under the Apache License 2.0. `third_party/ghidra` holds parts of
[Ghidra](https://github.com/NationalSecurityAgency/ghidra) (the decompiler and the processor specifications), under
the Apache License 2.0 (see `third_party/ghidra/LICENSE` and `NOTICE`). pypcode is under the BSD 2-clause, Apache 2.0
and zlib licences, LIEF under the Apache License 2.0 and PySide6 under the LGPL v3. The shipped signatures are
derived from the libraries listed above, under their licences.

#!/bin/sh
# Rebuilds the sample binaries from src/sample.c with clang and lld (freestanding: no C library).
#   CLANG=/path/to/clang sh tests/samples/build.sh
set -e
cd "$(dirname "$0")"
CLANG=${CLANG:-clang}
FLAGS="-O2 -ffreestanding -nostdlib -fuse-ld=lld -fno-stack-protector"
for t in x86_64-linux-gnu i386-linux-gnu armv7a-linux-gnueabi aarch64-linux-gnu mips-linux-gnu mipsel-linux-gnu \
         powerpc-linux-gnu powerpc64le-linux-gnu riscv64-linux-gnu riscv32-linux-gnu; do
    "$CLANG" --target=$t $FLAGS -static -Wl,-e,_start -o sample-$t.elf src/sample.c
done
"$CLANG" --target=armv7a-linux-gnueabi -mthumb $FLAGS -static -Wl,-e,_start -o sample-thumbv7a-linux-gnueabi.elf src/sample.c
"$CLANG" --target=arm64-apple-macos11 $FLAGS -Wl,-e,__start -o sample-arm64.macho src/sample.c
"$CLANG" --target=x86_64-apple-macos11 $FLAGS -Wl,-e,__start -o sample-x86_64.macho src/sample.c
for t in x86_64-linux-gnu armv7a-linux-gnueabi; do
    "$CLANG" --target=$t $FLAGS -static -Wl,-e,_start -o structs-$t.elf src/structs.c
done
# signatures: the same library in a program with symbols (a) and in another, stripped (b)
for t in x86_64-linux-gnu i386-linux-gnu aarch64-linux-gnu; do
    "$CLANG" --target=$t $FLAGS -fno-builtin -static -Wl,-e,_start -o siglib-a-$t.elf src/sigs/main_a.c src/sigs/lib.c
    "$CLANG" --target=$t $FLAGS -fno-builtin -static -Wl,-e,_start -s -o siglib-b-$t.elf src/sigs/main_b.c src/sigs/lib.c
done
# the debugger's Windows programs (no C library, no imports)
for t in x86_64 i686; do
    "$CLANG" --target=$t-pc-windows-msvc -O1 -ffreestanding -nostdlib -fuse-ld=lld -fno-stack-protector \
        -Wl,/entry:start -Wl,/subsystem:console -o dbgtest-$t.exe src/dbgtest.c
    rm -f dbgtest-$t.lib
done
# the remote debugger's Linux programs (no C library)
for t in x86_64 aarch64; do
    "$CLANG" --target=$t-linux-gnu -O1 $FLAGS -static -Wl,-e,_start -o dbgtest-linux-$t.elf src/dbgtest_linux.c
done
# the bundled signatures' test: a Windows program linking zlib statically (MSYS2 CLANG64), with and without
# its symbols
"$CLANG" -O2 -static src/zlibtest.c -lz -o zlibtest-x64-symbols.exe
"$CLANG" -O2 -static -s src/zlibtest.c -lz -o zlibtest-x64.exe
# signatures of another version: zlib 1.3.1 (an older MSYS2 CLANG64 package, extracted into ./zlib-1.3.1) and
# signatures made from zlib 1.3.2 (`sextant sigmake zlib132-clang64.sxsig .../clang64/lib/libz.a`)
#   "$CLANG" -O2 -static -Izlib-1.3.1 src/zlibtest.c zlib-1.3.1/libz.a -o zlib131test-x64-symbols.exe
#   "$CLANG" -O2 -static -s -Izlib-1.3.1 src/zlibtest.c zlib-1.3.1/libz.a -o zlib131test-x64.exe
# Visual C++ programs (from a Visual Studio command prompt, x64 and x86):
#   cl /O2 /EHsc /MT src/msvctest.cpp /Fe:msvc-x64-MT.exe /link /MAP:msvc-x64-MT.map /INCREMENTAL:NO
# patch diffing: two versions of one program (the second fixes a bug, changes a constant, removes and adds a
# function)
for v in v1 v2; do
    "$CLANG" --target=x86_64-linux-gnu $FLAGS -fno-builtin -static -Wl,-e,entry -o patch-$v-x86_64.elf src/patch/$v.c
    "$CLANG" --target=x86_64-pc-windows-msvc $FLAGS -fno-builtin -Wl,/entry:entry -Wl,/subsystem:console \
        -o patch-$v-x64.exe src/patch/$v.c
    rm -f patch-$v-x64.lib
done
# pseudocode refinement: a structure reached only through pointers, arrays, a list, calls' results used once
"$CLANG" --target=x86_64-linux-gnu $FLAGS -fno-builtin -static -Wl,-e,_start -o refine-x86_64-linux-gnu.elf src/refine.c
"$CLANG" --target=x86_64-linux-gnu $FLAGS -fno-builtin -static -Wl,-e,_start -o heap-x86_64-linux-gnu.elf src/heap.c

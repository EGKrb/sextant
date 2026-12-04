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

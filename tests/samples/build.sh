#!/bin/sh
# Rebuild the sample binaries. Needs clang and lld from LLVM. The results are
# checked in, so that the tests need no compiler for other platforms.
set -e
cd "$(dirname "$0")"
PATH="$PATH:/c/Program Files/LLVM/bin"
FLAGS="-O1 -ffreestanding -fno-ident -fno-stack-protector -ffile-prefix-map=$PWD=. -Wall"

elf() { # name, target, more flags
    clang --target="$2" $FLAGS $3 -fPIC -fasynchronous-unwind-tables -c sample.c -o tmp.o
    ld.lld -shared -soname libsample.so --eh-frame-hdr -z now --build-id=none tmp.o -o "$1.so"
    llvm-strip --strip-all "$1.so" -o "$1-stripped.so"
}
macho() { # name, arch
    clang --target="$2-apple-macos11" $FLAGS -fPIC -c sample.c -o tmp.o
    ld64.lld -dylib -arch "$2" -platform_version macos 11.0 11.0 -no_fixup_chains -install_name @rpath/libsample.dylib \
        tmp.o libSystem.tbd -o "$1.dylib"
    llvm-strip -x "$1.dylib" -o "$1-stripped.dylib"
}

elf elf-x64 x86_64-linux-gnu
elf elf-x86 i686-linux-gnu
elf elf-arm64 aarch64-linux-gnu
FLAGS="$FLAGS -DV2" elf elf-x64-v2 x86_64-linux-gnu
FLAGS="$FLAGS -DV2" elf elf-arm64-v2 aarch64-linux-gnu
rm elf-x64-v2.so elf-arm64-v2.so
macho macho-x64 x86_64
macho macho-arm64 arm64

# An object file, which has relocations instead of addresses.
clang --target=x86_64-linux-gnu $FLAGS -fPIC -c sample.c -o object-x64.o

# Windows on arm64, with an import library for the host program.
printf 'LIBRARY host.exe\nEXPORTS\n puts\n host_value DATA\n' > tmp.def
llvm-lib -def:tmp.def -machine:arm64 -out:tmp.lib
clang --target=aarch64-windows-msvc $FLAGS -funwind-tables -Dhost_value='(*__imp_host_value)' -c sample.c -o tmp.o
lld-link -dll -noentry -nodefaultlib -Brepro -out:pe-arm64.dll tmp.o tmp.lib

# Structs, with everything in registers and with everything on the stack.
for opt in 1 0; do
    clang --target=x86_64-linux-gnu $FLAGS -O$opt -fPIC -fasynchronous-unwind-tables -c object.c -o tmp.o
    ld.lld -shared --eh-frame-hdr --build-id=none tmp.o -o object-elf-x64-O$opt.so
    clang --target=aarch64-linux-gnu $FLAGS -O$opt -fPIC -fasynchronous-unwind-tables -c object.c -o tmp.o
    ld.lld -shared --eh-frame-hdr --build-id=none tmp.o -o object-elf-arm64-O$opt.so
    clang --target=x86_64-windows-msvc $FLAGS -O$opt -funwind-tables -c object.c -o tmp.o
    lld-link -dll -noentry -nodefaultlib -Brepro -out:object-pe-x64-O$opt.dll tmp.o
done

rm -f tmp.* ./*.lib

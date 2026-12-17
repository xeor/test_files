#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

zig_cc() {
  uv run --quiet --with ziglang python -m ziglang cc -Os -s "$@" _source/c_hello_world.c
}

zig_cc -target x86_64-linux-musl -static -o c_hello_world_linux_elf_x86_64
zig_cc -target aarch64-linux-musl -static -o c_hello_world_linux_elf_aarch64
zig_cc -target aarch64-macos -o c_hello_world_osx_mach-o_arm64
zig_cc -target x86_64-windows-gnu -o c_hello_world_windows_pe_x86_64.exe

# More targets and variants
zig_cc -target aarch64-windows-gnu -o c_hello_world_windows_pe_aarch64.exe
zig_cc -target x86-windows-gnu -o c_hello_world_windows_pe_i386.exe
zig_cc -target x86-linux-musl -static -o c_hello_world_linux_elf_i386
zig_cc -target arm-linux-musleabihf -static -o c_hello_world_linux_elf_armhf
zig_cc -target riscv64-linux-musl -static -o c_hello_world_linux_elf_riscv64
zig_cc -target wasm32-wasi -o c_hello_world_wasi.wasm
uv run --quiet --with ziglang python -m ziglang cc -O0 -g -target x86_64-linux-musl -static -o c_hello_world_linux_elf_x86_64_debug_symbols _source/c_hello_world.c
uv run --quiet --with ziglang python -m ziglang cc -Os -target x86_64-linux-gnu.2.28 -o c_hello_world_linux_elf_x86_64_dynamic_glibc _source/c_hello_world.c
lipo -create c_hello_world_osx_mach-o_arm64 c_hello_world_osx_mach-o_x86_64 -output c_hello_world_osx_mach-o_universal
chmod 644 c_hello_world_*

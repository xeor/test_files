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

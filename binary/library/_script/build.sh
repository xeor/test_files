#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
zig() { uv run --quiet --with ziglang python -m ziglang "$@"; }

zig cc -Os -s -shared -fPIC -target x86_64-linux-gnu -o libhello_linux_x86_64.so _source/hello.c
zig cc -Os -s -shared -fPIC -target aarch64-linux-gnu -o libhello_linux_aarch64.so _source/hello.c
zig cc -Os -shared -target aarch64-macos -o libhello_macos_arm64.dylib _source/hello.c
zig cc -Os -s -shared -target x86_64-windows-gnu -o hello_windows_x86_64.dll _source/hello.c
rm -f hello.lib hello_windows_x86_64.pdb
zig cc -Os -c -target x86_64-linux-musl -o hello_linux_x86_64.o _source/hello.c
rm -f libhello_linux_x86_64.a
zig ar rcs libhello_linux_x86_64.a hello_linux_x86_64.o
chmod 644 ./*.so ./*.dylib ./*.dll ./*.a ./*.o

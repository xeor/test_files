#!/bin/sh
# More architectures (ppc64le, s390x, mips, mipsel, loongarch64), UEFI application, PE with version info and manifest,
# PE + PDB, Mach-O + dSYM, WebAssembly from .wat and a WebAssembly component (wasm-tools).
set -eu
cd "$(dirname "$0")/.."
zig() { uv run --quiet --with ziglang python -m ziglang "$@"; }

for t in powerpc64le s390x mips mipsel loongarch64; do
  abi=musl
  case $t in mips*) abi=musleabi ;; esac
  zig cc -Os -s -target "$t-linux-$abi" -static -o "c_hello_world_linux_elf_$t" _source/c_hello_world.c
done
zig cc -Os -s -target x86_64-uefi -nostdlib -ffreestanding -fshort-wchar -o uefi_hello_x86_64.efi _source/uefi_hello.c
(cd _source && zig cc -Os -s -target x86_64-windows-gnu -o ../c_hello_world_windows_pe_x86_64_version_info.exe c_hello_world.c version.rc)
zig cc -O0 -g -gcodeview -target x86_64-windows-gnu -o c_hello_world_windows_pe_x86_64_pdb.exe _source/c_hello_world.c
rm -rf c_hello_world_osx_mach-o_arm64_dsym.dSYM
zig cc -O0 -g -target aarch64-macos -o c_hello_world_osx_mach-o_arm64_dsym _source/c_hello_world.c
dsymutil c_hello_world_osx_mach-o_arm64_dsym -o c_hello_world_osx_mach-o_arm64_dsym.dSYM
wasm-tools parse _source/hello_wasi.wat -o wat_hello_wasi.wasm
wasm-tools parse _source/component.wat -o wasm_component_add.wasm
wasm-tools validate --features component-model wasm_component_add.wasm
chmod 644 c_hello_world_linux_elf_powerpc64le c_hello_world_linux_elf_s390x c_hello_world_linux_elf_mips \
  c_hello_world_linux_elf_mipsel c_hello_world_linux_elf_loongarch64 uefi_hello_x86_64.efi c_hello_world_windows_pe_x86_64_*.exe \
  c_hello_world_osx_mach-o_arm64_dsym

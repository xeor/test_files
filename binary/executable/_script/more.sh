#!/bin/sh
# Variants: static PIE, unsigned arm64 Mach-O, eBPF object, Go binary with build info and an old dependency,
# Rust binary with cargo-auditable dependency info (host target) and a dependency with a RustSec advisory.
set -eu
cd "$(dirname "$0")/.."
zig() { uv run --quiet --with ziglang python -m ziglang "$@"; }

zig cc -Os -s -target x86_64-linux-musl -fPIE -pie -static -o c_hello_world_linux_elf_x86_64_static_pie _source/c_hello_world.c
cp c_hello_world_osx_mach-o_arm64 c_hello_world_osx_mach-o_arm64_unsigned
codesign --remove-signature c_hello_world_osx_mach-o_arm64_unsigned
zig cc -O2 -target bpfel-freestanding -c -o bpf_xdp_pass.o _source/bpf_xdp_pass.c

(cd _source/hello_go && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w -buildid=' -o ../../go_hello_linux_x86_64_buildinfo .)

target=$(mktemp -d)
trap 'rm -rf "$target"' EXIT
(cd _source/hello_rust_auditable && CARGO_TARGET_DIR="$target" cargo auditable build --release --locked --quiet)
cp "$target/release/hello_rust_auditable" rust_hello_macos_arm64_cargo_auditable
chmod 644 c_hello_world_linux_elf_x86_64_static_pie c_hello_world_osx_mach-o_arm64_unsigned bpf_xdp_pass.o go_hello_linux_x86_64_buildinfo rust_hello_macos_arm64_cargo_auditable

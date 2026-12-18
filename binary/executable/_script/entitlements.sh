#!/bin/sh
# arm64 Mach-O, ad-hoc signed with hardened-runtime exceptions as entitlements (macOS host).
set -eu
cd "$(dirname "$0")/.."
out=c_hello_world_osx_mach-o_arm64_adhoc_entitlements
cp c_hello_world_osx_mach-o_arm64_unsigned "$out"
codesign -f -s - --entitlements _source/entitlements.plist -i example.testfiles.hello "$out"
chmod 644 "$out"

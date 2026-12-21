#!/bin/sh
# Certificate-signed macOS code, valid and tampered, with rcodesign (no Apple tools needed):
#   c_hello_world_osx_mach-o_arm64_cert_signed            Developer ID-style signature, hardened runtime, entitlements
#   c_hello_world_osx_mach-o_arm64_cert_signed_tampered   one byte of the "Hello" string changed after signing
#   ../package/test-files-hello-1.0.0_signed.pkg (+ _tampered: one byte in the middle of the Payload changed after signing)
# Signer: macos_signing_cert.pem (code signing EKU), issued by crypto/certificate/chain intermediate CA, key crypto/key/rsa_2048_private_pkcs1.pem.
# Runs in _script/Containerfile: _script/container.sh binary/executable sh _script/sign_macos.sh
set -eu
chain=../../crypto/certificate/chain
key=../../crypto/key/rsa_2048_private_pkcs1.pem
tmp=$(mktemp -d)
cat > "$tmp/cs.ext" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,codeSigning
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EXT
openssl req -new -key "$key" -subj '/CN=Developer ID Application: Test Files (TESTFILES1)/OU=TESTFILES1/O=Test Files/C=NO' -out "$tmp/cs.csr"
openssl x509 -req -in "$tmp/cs.csr" -CA "$chain/intermediate_ca_cert.pem" -CAkey "$chain/intermediate_ca_key.pem" -set_serial 0x7e57f11e5a \
    -not_before 20250101000000Z -not_after 20350101000000Z -extfile "$tmp/cs.ext" -out macos_signing_cert.pem 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in "$key" -out "$tmp/key.pem"
sign() {
    rcodesign sign --timestamp-url none --pem-file "$tmp/key.pem" --pem-file macos_signing_cert.pem \
        --pem-file "$chain/intermediate_ca_cert.pem" --pem-file "$chain/root_ca_cert.pem" "$@" > "$tmp/sign.log" 2>&1 \
        || { cat "$tmp/sign.log"; exit 1; }
}
out=c_hello_world_osx_mach-o_arm64_cert_signed
cp c_hello_world_osx_mach-o_arm64_unsigned "$out"
sign --code-signature-flags runtime --entitlements-xml-file _source/entitlements.plist --binary-identifier org.testfiles.hello --team-name TESTFILES1 "$out"
python3 - "$out" "${out}_tampered" <<'PY'
import sys
data = bytearray(open(sys.argv[1], 'rb').read())
position = data.index(b'Hello')
data[position] ^= 0x20
open(sys.argv[2], 'wb').write(data)
PY
chmod 755 "$out" "${out}_tampered"
pkg=../package/test-files-hello-1.0.0
cp "$pkg.pkg" "${pkg}_signed.pkg"
sign "${pkg}_signed.pkg"
python3 - "${pkg}_signed.pkg" "${pkg}_signed_tampered.pkg" <<'PY'
import struct, sys, zlib
import xml.etree.ElementTree as ElementTree
data = bytearray(open(sys.argv[1], 'rb').read())
header_size, _, toc_length = struct.unpack('>HHQ', data[4:16])
toc = ElementTree.fromstring(zlib.decompress(data[header_size:header_size + toc_length]))
payload = next(entry.find('data') for entry in toc.iter('file') if entry.findtext('name') == 'Payload')
offset, length = int(payload.findtext('offset')), int(payload.findtext('length'))
data[header_size + toc_length + offset + length // 2] ^= 0x01
open(sys.argv[2], 'wb').write(data)
PY
rcodesign verify "$out" > "$tmp/verify.log" 2>&1 && echo "$out: rcodesign verify ok" || { echo "$out: rcodesign verify failed"; cat "$tmp/verify.log"; }
rcodesign verify "${out}_tampered" > /dev/null 2>&1 && echo "${out}_tampered: verify ok (unexpected)" || echo "${out}_tampered: verify failed (expected)"
rcodesign print-signature-info "$out" | grep -E 'signing_time|team|identifier|flags|entitlements' | head -12
rm -rf "$tmp"

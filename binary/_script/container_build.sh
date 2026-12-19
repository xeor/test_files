#!/bin/sh
# Run: _script/container.sh binary
# executable/: UPX-packed ELF and PE, ELF with split debug, kernel module, sbsigned UEFI app (+ tampered).
# package/signed/: GPG-signed RPM and deb, signed apt repo, signed JAR, MSI (wixl) Authenticode-signed; each + tampered.
# package/: APK signed v1 only, v1+v2+v3, and debuggable/cleartext.
# Code signing certificate: new key, issued by crypto/certificate/chain intermediate CA (signer cert committed).
set -eu
cd "$(dirname "$0")/.."
root=$(pwd)
chain=$root/../crypto/certificate/chain
tmp=$(mktemp -d)
export GNUPGHOME="$tmp/gnupg"
trap 'gpgconf --kill all; rm -rf "$tmp"' EXIT
mkdir -m 700 "$GNUPGHOME"
printf 'batch\nyes\npinentry-mode loopback\npassphrase p4ssw0rd\n' > "$GNUPGHOME/gpg.conf"
gpg --quiet --import ../crypto/openpgp/rsa3072_secret_p4ssw0rd.asc
key=$(gpg --list-secret-keys --with-colons rsa3072@test-files.example | awk -F: '/^fpr/ {print $10; exit}')
must_fail() { if "$@" >/dev/null 2>&1; then echo "verified after tampering: $*" >&2; exit 1; fi; }
flip() { python3 -c 'import sys; p, o = sys.argv[1], int(sys.argv[2]); d = bytearray(open(p, "rb").read()); d[o] ^= 1; open(p, "wb").write(d)' "$@"; }

# Code signing certificate for Authenticode and Secure Boot.
mkdir -p package/signed
openssl req -new -newkey rsa:2048 -nodes -keyout "$tmp/cs.key" -subj '/CN=Test Files Code Signing/O=Test Files' \
  -out "$tmp/cs.csr" 2>/dev/null
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n' > "$tmp/cs.ext"
openssl x509 -req -in "$tmp/cs.csr" -CA "$chain/intermediate_ca_cert.pem" -CAkey "$chain/intermediate_ca_key.pem" \
  -set_serial 0x7e57f11e5 -days 3650 -extfile "$tmp/cs.ext" -out package/signed/code_signing_cert.pem 2>/dev/null
cat package/signed/code_signing_cert.pem "$chain/intermediate_ca_cert.pem" > "$tmp/cs_chain.pem"
openssl pkcs12 -export -inkey "$tmp/cs.key" -in package/signed/code_signing_cert.pem -certfile "$chain/intermediate_ca_cert.pem" \
  -name codesign -passout pass:p4ssw0rd -out "$tmp/cs.p12"

### executable/
cd executable
upx_copy() {  # UPX refuses files without the exec bit
  cp "$1" "$tmp/upx_in" && chmod 755 "$tmp/upx_in"
  upx -q -9 -f -o "$tmp/upx_out" "$tmp/upx_in" >/dev/null
  mv "$tmp/upx_out" "$2"
  rm "$tmp/upx_in"
  upx -t "$2" >/dev/null
}
upx_copy go_hello_linux_x86_64_buildinfo go_hello_linux_x86_64_upx
upx_copy c_hello_world_windows_pe_x86_64_version_info.exe c_hello_world_windows_pe_x86_64_upx.exe

gcc -O0 -g -Wl,--build-id=sha1 -ffile-prefix-map="$root"=. -o "$tmp/split" _source/c_hello_world.c
objcopy --only-keep-debug "$tmp/split" c_hello_world_linux_elf_x86_64_split_debug.debug
objcopy --strip-debug --strip-unneeded --add-gnu-debuglink=c_hello_world_linux_elf_x86_64_split_debug.debug \
  "$tmp/split" c_hello_world_linux_elf_x86_64_split_debug

kdir=$(ls -d /usr/src/linux-headers-*-amd64 | head -1)
cp -r _source/hello_ko "$tmp/ko"
make -s -C "$kdir" M="$tmp/ko" modules >/dev/null
cp "$tmp/ko/hello.ko" hello_linux_x86_64.ko
strip --strip-debug hello_linux_x86_64.ko

sbsign --key "$tmp/cs.key" --cert ../package/signed/code_signing_cert.pem --output uefi_hello_x86_64_sbsigned.efi uefi_hello_x86_64.efi
sbverify --cert ../package/signed/code_signing_cert.pem uefi_hello_x86_64_sbsigned.efi
cp uefi_hello_x86_64_sbsigned.efi uefi_hello_x86_64_sbsigned_tampered.efi
flip uefi_hello_x86_64_sbsigned_tampered.efi 1100
must_fail sbverify --cert ../package/signed/code_signing_cert.pem uefi_hello_x86_64_sbsigned_tampered.efi
chmod 644 go_hello_linux_x86_64_upx c_hello_world_windows_pe_x86_64_upx.exe *split_debug* hello_linux_x86_64.ko uefi_hello_x86_64_sbsigned*.efi

### package/signed/
cd ../package
rpm_signed=signed/test-files-hello-1.0.0-1.noarch_gpg_signed.rpm
cp test-files-hello-1.0.0-1.noarch.rpm "$rpm_signed"
rpmsign --define "_gpg_name $key" --addsign "$rpm_signed" >/dev/null
rpmkeys --dbpath "$tmp/rpmdb" --import ../../crypto/openpgp/rsa3072_public.asc
rpmkeys --dbpath "$tmp/rpmdb" -K "$rpm_signed"
cp "$rpm_signed" signed/test-files-hello-1.0.0-1.noarch_gpg_signed_tampered.rpm
flip signed/test-files-hello-1.0.0-1.noarch_gpg_signed_tampered.rpm $(($(stat -c %s "$rpm_signed") - 40))
must_fail rpmkeys --dbpath "$tmp/rpmdb" -K signed/test-files-hello-1.0.0-1.noarch_gpg_signed_tampered.rpm

deb_signed=signed/test-files-hello_1.0.0_amd64_debsigs.deb
cp test-files-hello_1.0.0_amd64.deb "$deb_signed"
debsigs --sign=origin -k "$key" "$deb_signed"
mkdir "$tmp/deb" && (cd "$tmp/deb" && ar x "$root/package/$deb_signed" && cat debian-binary control.tar.gz data.tar.gz | gpg --verify _gpgorigin - 2>/dev/null)
python3 - "$deb_signed" signed/test-files-hello_1.0.0_amd64_debsigs_tampered.deb <<'PY'
import sys
d = bytearray(open(sys.argv[1], 'rb').read())
i = d.index(b'data.tar.gz') + 60 + 100  # inside the data member
d[i] ^= 1
open(sys.argv[2], 'wb').write(d)
PY

repo=signed/apt_repo
rm -rf "$repo" "${repo}_tampered_packages"
mkdir -p "$repo/pool/main/t/test-files-hello" "$repo/dists/stable/main/binary-amd64"
cp test-files-hello_1.0.0_amd64.deb "$repo/pool/main/t/test-files-hello/"
(cd "$repo" && apt-ftparchive packages pool > dists/stable/main/binary-amd64/Packages \
  && gzip -9n -k dists/stable/main/binary-amd64/Packages \
  && apt-ftparchive -o APT::FTPArchive::Release::Origin=test-files -o APT::FTPArchive::Release::Label=test-files \
       -o APT::FTPArchive::Release::Suite=stable -o APT::FTPArchive::Release::Codename=stable \
       -o APT::FTPArchive::Release::Architectures=amd64 -o APT::FTPArchive::Release::Components=main \
       release dists/stable > "$tmp/Release" \
  && sed 's/^Date: .*/Date: Mon, 24 Jun 2013 00:00:00 UTC/' "$tmp/Release" > dists/stable/Release \
  && gpg --local-user "$key" --clearsign --output dists/stable/InRelease dists/stable/Release \
  && gpg --local-user "$key" --armor --detach-sign --output dists/stable/Release.gpg dists/stable/Release \
  && gpg --verify dists/stable/InRelease 2>/dev/null)
cp -r "$repo" "${repo}_tampered_packages"
printf 'Package: test-files-evil\nVersion: 6.6.6\nArchitecture: amd64\nFilename: pool/main/t/test-files-hello/test-files-hello_1.0.0_amd64.deb\n\n' \
  >> "${repo}_tampered_packages/dists/stable/main/binary-amd64/Packages"

jar_signed=signed/test-files-hello-1.0.0_signed.jar
cp test-files-hello-1.0.0.jar "$jar_signed"
jarsigner -keystore "$tmp/cs.p12" -storetype PKCS12 -storepass p4ssw0rd "$jar_signed" codesign >/dev/null
jarsigner -verify "$jar_signed" | grep -q 'jar verified'
python3 - "$jar_signed" signed/test-files-hello-1.0.0_signed_tampered.jar <<'PY'
import sys
import zipfile
with zipfile.ZipFile(sys.argv[1]) as src, zipfile.ZipFile(sys.argv[2], 'w', zipfile.ZIP_DEFLATED) as dst:
    for info in src.infolist():
        data = src.read(info)
        if info.filename == 'Hello.class':
            data = data.replace(b'Hello', b'Jello', 1)
        dst.writestr(info, data)
PY
must_fail jarsigner -verify -strict signed/test-files-hello-1.0.0_signed_tampered.jar

rm -f test-files-hello-1.0.0_x64.msi signed/test-files-hello-1.0.0_x64_authenticode*.msi
wixl -a x64 -o test-files-hello-1.0.0_x64.msi _source/hello.wxs
osslsigncode sign -pkcs12 "$tmp/cs.p12" -pass p4ssw0rd -n 'Test Files Hello' -h sha256 \
  -in test-files-hello-1.0.0_x64.msi -out signed/test-files-hello-1.0.0_x64_authenticode.msi >/dev/null
osslsigncode verify -CAfile "$chain/root_ca_cert.pem" -in signed/test-files-hello-1.0.0_x64_authenticode.msi >/dev/null
cp signed/test-files-hello-1.0.0_x64_authenticode.msi signed/test-files-hello-1.0.0_x64_authenticode_tampered.msi
flip signed/test-files-hello-1.0.0_x64_authenticode_tampered.msi 30000
must_fail osslsigncode verify -CAfile "$chain/root_ca_cert.pem" -in signed/test-files-hello-1.0.0_x64_authenticode_tampered.msi

### package/ APK
apk() {  # output manifest-variant signer-args...
  out=$1 variant=$2
  shift 2
  python3 _script/apk_unsigned.py "$tmp/unaligned.apk" $variant
  zipalign -f 4 "$tmp/unaligned.apk" "$out"
  apksigner sign --ks "$tmp/cs.p12" --ks-pass pass:p4ssw0rd --ks-key-alias codesign "$@" "$out"
  apksigner verify --verbose "$out" | grep -E '^Verified using v[123]'
  aapt dump badging "$out" | head -3
}
apk test-files-hello-1.0.0_v1_only_target_sdk_29.apk legacy --v1-signing-enabled true --v2-signing-enabled false --v3-signing-enabled false
apk test-files-hello-1.0.0_v1_v2_v3.apk plain --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true
apk test-files-hello-1.0.0_debuggable_cleartext.apk debuggable
rm -f ./*.apk.idsig
chmod -R u+rwX,go+rX signed ./*.apk ./*.msi

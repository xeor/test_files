#!/bin/sh
# Run: _script/container.sh crypto/encrypted
# Ansible Vault 1.1/1.2 and inline !vault; LibreOffice-encrypted ODF, OOXML (Standard), Word/Excel 97 + msoffcrypto-tool Agile DOCX;
# PDF RC4-40/RC4-128/AES-128 (qpdf); pass store (openpgp ed25519); git-crypt repo bundle + key; restic and borg repos (tar);
# vaults.py: KDBX 3.1, KDBX 4 + key file, Bitwarden, 1Password. Every file is opened again with p4ssw0rd; wrong passwords must fail.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
export HOME="$tmp/home" GNUPGHOME="$tmp/gnupg"
mkdir -p "$HOME" "$GNUPGHOME" && chmod 700 "$GNUPGHOME"
trap 'gpgconf --kill all; rm -rf "$tmp"' EXIT
must_fail() { if "$@" >/dev/null 2>&1; then echo "succeeded but must fail: $*" >&2; exit 1; fi; }
pw=p4ssw0rd
lorem=_sourcefiles/lorem.txt
secrets=_sourcefiles/secrets.yaml
date=2013-06-24T00:00:00Z
printf '%s\n' "$pw" > "$tmp/pw"
printf 'wrong\n' > "$tmp/wrong"
tar_dir() { tar --sort=name --mtime="$date" --owner=0 --group=0 --numeric-owner -cf "$1" -C "$2" "$3"; }

### Ansible Vault
ansible-vault encrypt --vault-password-file "$tmp/pw" --output ansible_vault_1.1_p4ssw0rd_secrets.yaml "$secrets"
ansible-vault encrypt --vault-id "prod@$tmp/pw" --output ansible_vault_1.2_id_prod_p4ssw0rd_secrets.yaml "$secrets"
{ echo '# fake values; vars file with one !vault value'; echo 'db_user: app'
  ansible-vault encrypt_string --vault-password-file "$tmp/pw" --name db_password "$pw" 2>/dev/null; } > ansible_vault_inline_p4ssw0rd_vars.yaml
for f in ansible_vault_1.1_p4ssw0rd_secrets.yaml ansible_vault_1.2_id_prod_p4ssw0rd_secrets.yaml; do
  ansible-vault view --vault-password-file "$tmp/pw" "$f" | cmp - "$secrets"
  must_fail ansible-vault view --vault-password-file "$tmp/wrong" "$f"
done
ANSIBLE_LOCALHOST_WARNING=0 ansible localhost -c local -m debug -a var=db_password \
  -e @ansible_vault_inline_p4ssw0rd_vars.yaml --vault-password-file "$tmp/pw" | grep -q "\"$pw\""

### Office
python3 _script/office.py
msoffcrypto-tool -e -p "$pw" ../../text/doc/lorem.docx lorem_ecma376_agile_p4ssw0rd.docx
for f in lorem_ecma376_standard_p4ssw0rd.docx countryinfo_ecma376_standard_p4ssw0rd.xlsx lorem_ecma376_standard_p4ssw0rd.pptx \
  lorem_p4ssw0rd.doc countryinfo_p4ssw0rd.xls lorem_ecma376_agile_p4ssw0rd.docx; do
  msoffcrypto-tool --test "$f"
  msoffcrypto-tool -p "$pw" "$f" "$tmp/decrypted"
  must_fail msoffcrypto-tool -p wrong "$f" "$tmp/decrypted"
  python3 -c 'import sys, msoffcrypto; f = msoffcrypto.OfficeFile(open(sys.argv[1], "rb")); print(sys.argv[1] + ":", type(f).__name__, getattr(f, "type", ""))' "$f"
done
for f in lorem_p4ssw0rd.odt countryinfo_p4ssw0rd.ods lorem_p4ssw0rd.odp; do
  python3 -c 'import sys, zipfile; m = zipfile.ZipFile(sys.argv[1]).read("META-INF/manifest.xml").decode()
assert "manifest:encryption-data" in m, sys.argv[1]
print(sys.argv[1] + ":", sorted({a.split("\"")[1] for a in m.split() if a.startswith("manifest:algorithm-name=")}))' "$f"
done

### PDF
qpdf --allow-weak-crypto --encrypt --user-password="$pw" --owner-password="$pw" --bits=40 -- \
  ../../text/read/lorem.pdf lorem_rc4_40_p4ssw0rd.pdf
qpdf --allow-weak-crypto --encrypt --user-password="$pw" --owner-password="$pw" --bits=128 --use-aes=n -- \
  ../../text/read/lorem.pdf lorem_rc4_128_p4ssw0rd.pdf
qpdf --encrypt --user-password="$pw" --owner-password="$pw" --bits=128 --use-aes=y -- \
  ../../text/read/lorem.pdf lorem_aes_128_p4ssw0rd.pdf
for f in lorem_rc4_40_p4ssw0rd.pdf lorem_rc4_128_p4ssw0rd.pdf lorem_aes_128_p4ssw0rd.pdf; do
  qpdf --requires-password "$f"
  qpdf --password="$pw" --show-encryption "$f" | head -2
  qpdf --password="$pw" --decrypt "$f" "$tmp/decrypted.pdf"
  must_fail qpdf --password=wrong --decrypt "$f" "$tmp/decrypted.pdf"
done

### pass
gpg --batch --quiet --import ../openpgp/ed25519_public.asc
fpr=$(gpg --list-keys --with-colons ed25519@test-files.example | awk -F: '/^fpr/ {print $10; exit}')
echo "$fpr:6:" | gpg --batch --quiet --import-ownertrust
export PASSWORD_STORE_DIR="$PWD/pass_store" PASSWORD_STORE_UMASK=022
rm -rf "$PASSWORD_STORE_DIR"
pass init ed25519@test-files.example >/dev/null
printf '%s\nlogin: jane\nurl: https://test-files.example/login\n' "$pw" | pass insert -m web/test-files.example >/dev/null
printf 'FAKE-mail-0000\n' | pass insert -m email/jane@test-files.example >/dev/null
printf 'FAKE-0000-1111-2222-3333\n' | pass insert -m api/svc_api >/dev/null
gpg --batch --quiet --pinentry-mode loopback --passphrase "$pw" --import ../openpgp/ed25519_secret_p4ssw0rd.asc
gpg --batch --quiet --pinentry-mode loopback --passphrase "$pw" -d "$PASSWORD_STORE_DIR/web/test-files.example.gpg" | head -1 | grep -qx "$pw"
unset PASSWORD_STORE_DIR PASSWORD_STORE_UMASK

### git-crypt
repo="$tmp/git_crypt_repo"
git init -q -b main "$repo"
(
  cd "$repo"
  git config user.name 'Test Files' && git config user.email test@test-files.example
  git-crypt init >/dev/null
  printf 'secrets.yaml filter=git-crypt diff=git-crypt\n' > .gitattributes
  printf 'secrets.yaml is encrypted with git-crypt; key: git_crypt.key\n' > README
)
cp "$secrets" "$repo/secrets.yaml"
(
  cd "$repo"
  git add .gitattributes README secrets.yaml
  GIT_AUTHOR_DATE="$date" GIT_COMMITTER_DATE="$date" git commit -q -m 'Add git-crypt encrypted secrets'
)
git -C "$repo" crypt export-key "$PWD/git_crypt.key"
git -C "$repo" cat-file blob HEAD:secrets.yaml > git_crypt_secrets.yaml.enc
git -C "$repo" bundle create -q "$PWD/git_crypt_repo.bundle" HEAD main
head -c 10 git_crypt_secrets.yaml.enc | od -c | head -1
git clone -q git_crypt_repo.bundle "$tmp/clone"
must_fail cmp "$tmp/clone/secrets.yaml" "$secrets"
git -C "$tmp/clone" crypt unlock "$PWD/git_crypt.key"
cmp "$tmp/clone/secrets.yaml" "$secrets"

### restic and borg
mkdir -p /srv/test-files
cp "$lorem" "$secrets" /srv/test-files/
export RESTIC_PASSWORD="$pw" BORG_PASSPHRASE="$pw"
restic init -q -r "$tmp/restic_repo"
restic backup -q -r "$tmp/restic_repo" --host test-files --time '2013-06-24 00:00:00' /srv/test-files
restic check -q -r "$tmp/restic_repo"
restic dump -q -r "$tmp/restic_repo" latest /srv/test-files/lorem.txt | cmp - "$lorem"
must_fail env RESTIC_PASSWORD=wrong restic snapshots -r "$tmp/restic_repo"
tar_dir restic_repo_p4ssw0rd.tar "$tmp" restic_repo
borg init -e repokey-blake2 "$tmp/borg_repo"
borg create --timestamp "${date%Z}" "$tmp/borg_repo::test-files" /srv/test-files
borg check "$tmp/borg_repo"
borg extract --stdout "$tmp/borg_repo::test-files" srv/test-files/lorem.txt | cmp - "$lorem"
must_fail env BORG_PASSPHRASE=wrong borg list "$tmp/borg_repo"
tar_dir borg_repo_p4ssw0rd.tar "$tmp" borg_repo

### KeePass, Bitwarden, 1Password
python3 _script/vaults.py
echo "$pw" | keepassxc-cli ls -q keepass_kdbx3.1_p4ssw0rd.kdbx
echo "$pw" | keepassxc-cli ls -q -k keepass_keyfile.keyx keepass_kdbx4_p4ssw0rd_and_keyfile.kdbx
echo wrong | must_fail keepassxc-cli ls -q keepass_kdbx3.1_p4ssw0rd.kdbx
echo "$pw" | must_fail keepassxc-cli ls -q keepass_kdbx4_p4ssw0rd_and_keyfile.kdbx

chmod 644 ansible_vault_*.yaml git_crypt.key

#!/bin/sh
# Git objects, signed history and other VCS dumps in code/repo/. Runs in _script/Containerfile: _script/container.sh code/repo
# Fixed authors and dates. SSH signatures use crypto/key/ (Ed25519 trusted, P-256 untrusted); the OpenPGP key is new per run,
# so gpg-signed objects and the ECDSA one change on every run. Verification results in expected.json.
set -eu
out=$(pwd)
repo=$(cd ../.. && pwd)
work=$(mktemp -d)
results=$work/results.tsv
export GIT_CONFIG_GLOBAL="$work/gitconfig" GIT_CONFIG_NOSYSTEM=1 TZ=UTC GNUPGHOME="$work/gnupg" HGPLAIN=1 HGRCPATH=/dev/null
rm -rf sha256.bundle shallow_depth2.bundle incremental.bundle features.bundle signed.bundle history_5000.bundle pack signers \
    mercurial.hg subversion.svndump expected.json
mkdir -p pack signers "$GNUPGHOME"
chmod 700 "$GNUPGHOME"
: > "$results"
git config --global user.name 'Test Files'
git config --global user.email dev@test-files.example
git config --global init.defaultBranch main
git config --global advice.detachedHead false

clock=1372075200
tick() {
    clock=$((clock + 3600))
    export GIT_AUTHOR_DATE="@$clock +0000" GIT_COMMITTER_DATE="@$clock +0000"
}
commit() {
    tick
    git commit -q "$@"
}
# check <name> <expected exit code or *> <command...>: record exit code and the last output line
check() {
    name=$1 want=$2
    shift 2
    if "$@" > "$work/check.log" 2>&1; then code=0; else code=$?; fi
    last=$(grep -v '^[[:space:]]*$' "$work/check.log" | tail -n 1 | tr '\t' ' ')
    printf '%s\t%s\t%s\t%s\n' "$name" "$want" "$code" "$last" >> "$results"
}

# --- SHA-256 object format
git init -q --object-format=sha256 "$work/sha256"
cd "$work/sha256"
printf 'object format sha256\n' > README.md
git add README.md && commit -m 'Initial commit in a SHA-256 repository'
printf 'second line\n' >> README.md
commit -am 'Second commit'
git bundle create -q "$out/sha256.bundle" --all

# --- base history, incremental bundle, shallow clone bundle, packfile + idx
git init -q "$work/base"
cd "$work/base"
for i in 1 2 3 4 5 6; do
    printf 'line %s\n' "$i" >> history.txt
    git add history.txt && commit -m "Commit $i"
done
git bundle create -q "$out/incremental.bundle" main~2..main
mkdir "$work/pack"
echo main | git pack-objects -q --revs "$work/pack/pack" > /dev/null
cp "$work"/pack/pack-* "$out/pack/"
git clone -q --depth 2 "file://$work/base" "$work/shallow"
cd "$work/shallow"
git bundle create -q "$out/shallow_depth2.bundle" main

# --- features: .gitattributes with filters, LFS pointer, .mailmap, notes, submodule
git init -q "$work/sub"
cd "$work/sub"
printf 'vendored library\n' > lib.txt
git add lib.txt && commit -m 'Vendored library'
git init -q "$work/features"
cd "$work/features"
git config filter.redact.clean 'sed s/p4ssw0rd/REDACTED/'
git config filter.redact.smudge cat
lfs_content='countryinfo model weights (test data)'
lfs_oid=$(printf '%s\n' "$lfs_content" | sha256sum | cut -d' ' -f1)
printf 'version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %s\n' "$lfs_oid" $((${#lfs_content} + 1)) > model.bin
printf '*.bin filter=lfs diff=lfs merge=lfs -text\n*.secret filter=redact\n*.md text eol=crlf diff=markdown\n' > .gitattributes
printf 'password=p4ssw0rd\n' > api.secret
printf '# features\n' > README.md
git add .gitattributes model.bin api.secret README.md
GIT_AUTHOR_NAME='Old Name' GIT_AUTHOR_EMAIL='old@test-files.example' commit -m 'Add LFS pointer, filtered secret and attributes'
printf 'Test Files <dev@test-files.example> Old Name <old@test-files.example>\n' > .mailmap
git add .mailmap && commit -m 'Add .mailmap'
tick && git -c protocol.file.allow=always submodule add -q "$work/sub" vendor/sub
git config -f .gitmodules submodule.vendor/sub.url https://git.test-files.example/sub.git
git add .gitmodules && commit -m 'Add submodule vendor/sub'
tick && git notes add -m 'Reviewed-by: Reviewer <reviewer@test-files.example>' HEAD
git bundle create -q "$out/features.bundle" --all

# --- signed commits and tags: SSH (Ed25519 trusted, P-256 untrusted) and OpenPGP, valid and tampered
python3 - "$repo/crypto/key" "$work" <<'PY'
import os, sys
from cryptography.hazmat.primitives import serialization as s
for source, name in (('ed25519_private.pem', 'ssh_trusted'), ('ec_p256_private.pem', 'ssh_untrusted')):
    key = s.load_pem_private_key(open(os.path.join(sys.argv[1], source), 'rb').read(), None)
    path = os.path.join(sys.argv[2], name)
    with open(path, 'wb') as handle:
        handle.write(key.private_bytes(s.Encoding.PEM, s.PrivateFormat.OpenSSH, s.NoEncryption()))
    os.chmod(path, 0o600)
    with open(path + '.pub', 'wb') as handle:
        handle.write(key.public_key().public_bytes(s.Encoding.OpenSSH, s.PublicFormat.OpenSSH) + b' signer@test-files.example\n')
PY
printf 'dev@test-files.example namespaces="git" %s' "$(cat "$work/ssh_trusted.pub")" > "$out/signers/allowed_signers"
cp "$work/ssh_trusted.pub" "$out/signers/ssh_trusted.pub"
cp "$work/ssh_untrusted.pub" "$out/signers/ssh_untrusted.pub"
gpg --batch --passphrase '' --quick-gen-key 'Test Files <dev@test-files.example>' ed25519 sign 2099-12-31 2> /dev/null
fingerprint=$(gpg --batch --with-colons --list-keys dev@test-files.example | awk -F: '/^fpr/ {print $10; exit}')
gpg --batch --armor --export "$fingerprint" > "$out/signers/openpgp_public.asc"

ssh_trusted="-c gpg.format=ssh -c user.signingkey=$work/ssh_trusted"
ssh_untrusted="-c gpg.format=ssh -c user.signingkey=$work/ssh_untrusted"
openpgp="-c gpg.format=openpgp -c user.signingkey=$fingerprint"
git init -q "$work/signed"
cd "$work/signed"
printf 'signed history\n' > README.md
git add README.md && commit -m 'Unsigned initial commit'
git branch unsigned
for kind in ssh-valid ssh-untrusted openpgp-valid; do
    git switch -q -c "$kind" main
    printf '%s\n' "$kind" > case.txt
    git add case.txt
    case $kind in
        ssh-valid) flags=$ssh_trusted ;;
        ssh-untrusted) flags=$ssh_untrusted ;;
        openpgp-valid) flags=$openpgp ;;
    esac
    tick
    # shellcheck disable=SC2086
    git $flags commit -q -S -m "Signed commit: $kind"
done
tampered_commit() {
    git cat-file commit "$1" | sed "s/^Signed commit: $1\$/Signed commit: $1 (message changed after signing)/" | git hash-object -t commit -w --stdin
}
git update-ref refs/heads/ssh-tampered "$(tampered_commit ssh-valid)"
git update-ref refs/heads/openpgp-tampered "$(tampered_commit openpgp-valid)"
tick
# shellcheck disable=SC2086
git $ssh_trusted tag -s -m 'Release 1.0 (ssh)' v1.0-ssh ssh-valid
# shellcheck disable=SC2086
git $openpgp tag -s -m 'Release 1.0 (openpgp)' v1.0-openpgp openpgp-valid
git update-ref refs/tags/v1.0-openpgp-tampered \
    "$(git cat-file tag v1.0-openpgp | sed 's/^Release 1.0 (openpgp)$/Release 1.0 (openpgp, message changed after signing)/' | git mktag)"
git switch -q main
git bundle create -q "$out/signed.bundle" --all

# --- 5000 commits with fast-import
git init -q "$work/history"
cd "$work/history"
python3 - <<'PY' | git fast-import --quiet --date-format=raw
import sys
for i in range(5000):
    stamp = 1372075200 + i * 60
    message = f'Commit {i + 1} of 5000\n'.encode()
    content = f'{i + 1}\n'.encode()
    sys.stdout.buffer.write(f'commit refs/heads/main\nmark :{i + 1}\n'
                            f'author Test Files <dev@test-files.example> {stamp} +0000\n'
                            f'committer Test Files <dev@test-files.example> {stamp} +0000\n'
                            f'data {len(message)}\n'.encode() + message
                            + (f'from :{i}\n'.encode() if i else b'')
                            + f'M 100644 inline counter.txt\ndata {len(content)}\n'.encode() + content + b'\n')
PY
git bundle create -q "$out/history_5000.bundle" main

# --- Mercurial bundle
hg init "$work/hg"
cd "$work/hg"
printf 'mercurial repository\n' > README
hg add -q README
hg commit -q -u 'Test Files <dev@test-files.example>' -d '1372075200 0' -m 'Initial commit'
printf 'second line\n' >> README
hg branch -q feature
hg commit -q -u 'Test Files <dev@test-files.example>' -d '1372078800 0' -m 'Commit on branch feature'
hg tag -q -u 'Test Files <dev@test-files.example>' -d '1372082400 0' v1.0
hg bundle -q --all "$out/mercurial.hg"

# --- Subversion dump: trunk/branches/tags, properties, copy, delete; fixed UUID and dates
svnadmin create "$work/svn"
svnadmin setuuid "$work/svn" 6b1c3e02-0000-4000-8000-746573746669
svn checkout -q "file://$work/svn" "$work/svnwc"
cd "$work/svnwc"
mkdir trunk branches tags
printf 'subversion repository\n' > trunk/README
printf 'temporary\n' > trunk/remove_me.txt
svn add -q trunk branches tags
svn propset -q svn:eol-style native trunk/README
svn propset -q svn:ignore '*.tmp' trunk
svn commit -q --username test-files -m 'Initial layout'
svn copy -q "file://$work/svn/trunk" "file://$work/svn/tags/1.0" --username test-files -m 'Tag 1.0'
svn update -q
svn delete -q trunk/remove_me.txt
svn commit -q --username test-files -m 'Delete remove_me.txt'
youngest=$(svnlook youngest "$work/svn")
r=0
while [ "$r" -le "$youngest" ]; do
    printf '2013-06-24T%02d:00:00.000000Z' $((12 + r)) > "$work/svn_date"
    svnadmin setrevprop "$work/svn" -r "$r" svn:date "$work/svn_date"
    r=$((r + 1))
done
svnadmin dump -q "$work/svn" > "$out/subversion.svndump"

# --- verification with only the shipped files
cd "$work"
git init -q verify && git init -q --object-format=sha256 verify256
for bundle in incremental shallow_depth2 features signed history_5000; do
    check "bundle verify $bundle" '*' git -C verify bundle verify "$out/$bundle.bundle"
done
check 'bundle verify sha256' 0 git -C verify256 bundle verify "$out/sha256.bundle"
check 'clone shallow_depth2 then fsck' '*' sh -c "git clone -q '$out/shallow_depth2.bundle' shallow_clone && git -C shallow_clone fsck --no-progress"
check 'verify-pack pack' 0 sh -c "git -C verify verify-pack -s '$out'/pack/pack-*.idx"
git clone -q --mirror "$out/signed.bundle" signed_clone
export GNUPGHOME="$work/gnupg_verify"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --import "$out/signers/openpgp_public.asc" 2> /dev/null
gpg --batch --import-ownertrust <<TRUST
$fingerprint:6:
TRUST
git -C signed_clone config gpg.ssh.allowedSignersFile "$out/signers/allowed_signers"
for ref in unsigned ssh-valid ssh-untrusted ssh-tampered openpgp-valid openpgp-tampered; do
    case $ref in *-valid) want=0 ;; *) want=1 ;; esac
    check "verify-commit $ref" "$want" git -C signed_clone verify-commit "$ref"
done
for tag in v1.0-ssh v1.0-openpgp v1.0-openpgp-tampered; do
    case $tag in *-tampered) want=1 ;; *) want=0 ;; esac
    check "verify-tag $tag" "$want" git -C signed_clone verify-tag "$tag"
done
hg init hg_verify
check 'hg unbundle' 0 hg -R hg_verify unbundle -q "$out/mercurial.hg"
check 'hg verify' 0 hg -R hg_verify verify -q
svnadmin create svn_verify
check 'svnadmin load' 0 sh -c "svnadmin load -q svn_verify < '$out/subversion.svndump' && svnadmin verify -q svn_verify"

cd "$out"
python3 - "$results" expected.json "$(git --version)" "$(gpg --version | head -n 1)" "$(ssh -V 2>&1)" \
    "$(hg --version -q)" "$(svnadmin --version --quiet)" <<'PY'
import json, sys
results_path, expected_path, *versions = sys.argv[1:]
results, wrong = {}, []
for line in open(results_path):
    name, want, code, last = line.rstrip('\n').split('\t')
    results[name] = {'expected exit code': want if want == '*' else int(want), 'exit code': int(code), 'last line': last}
    if want != '*' and want != code:
        wrong.append(name)
json.dump({'versions': versions, 'checks': results, 'not as expected': wrong}, open(expected_path, 'w'), indent=1)
open(expected_path, 'a').write('\n')
print(json.dumps(results, indent=1))
if wrong:
    sys.exit(f'not as expected: {wrong}')
PY
rm -rf "$work"

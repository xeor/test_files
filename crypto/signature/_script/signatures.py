#!/usr/bin/env python3
# Release artefact test-files-1.0.0.tar.gz with detached signatures and checksum files; *_tampered.tar.gz has one
# byte changed and must fail every check. Host part: checksums (GNU, binary mode, BSD tag, BLAKE2b, SRI, mismatch),
# ssh-keygen -Y (crypto/ssh/id_ed25519), cosign key bundle (crypto/key/ec_p256, offline, mise x cosign).
# Container part (minisign, signify, gpg): _script/container.sh crypto
import base64
import gzip
import hashlib
import io
import os
import subprocess
import tarfile
import tempfile
from pathlib import Path

out = Path(__file__).resolve().parent.parent
repo = out.parent.parent
ARTIFACT = 'test-files-1.0.0.tar.gz'
TAMPERED = 'test-files-1.0.0_tampered.tar.gz'
COSIGN = ['mise', 'x', 'cosign@3.1.6', '--', 'cosign']
MTIME = 1372032000


def run(*args, ok=True, **kwargs):
    result = subprocess.run([str(a) for a in args], cwd=out, capture_output=True, text=True, **kwargs)
    if (result.returncode == 0) != ok:
        raise RuntimeError(f'{args[:3]} exit {result.returncode}, expected {"success" if ok else "failure"}: '
                           f'{result.stdout}{result.stderr}')
    return result.stdout


def artifacts():
    lorem = (repo / 'crypto' / 'encrypted' / '_sourcefiles' / 'lorem.txt').read_bytes()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.USTAR_FORMAT) as tar:
        info = tarfile.TarInfo('test-files-1.0.0/lorem.txt')
        info.size, info.mtime, info.mode, info.uname, info.gname = len(lorem), MTIME, 0o644, 'root', 'root'
        tar.addfile(info, io.BytesIO(lorem))
    data = gzip.compress(buf.getvalue(), mtime=0)
    (out / ARTIFACT).write_bytes(data)
    tampered = bytearray(data)
    tampered[len(data) // 2] ^= 1
    (out / TAMPERED).write_bytes(bytes(tampered))
    return data


def checksums(data):
    sha256, sha512 = hashlib.sha256(data).hexdigest(), hashlib.sha512(data).hexdigest()
    (out / 'SHA256SUMS').write_text(f'{sha256}  {ARTIFACT}\n')
    (out / 'SHA256SUMS_binary_mode').write_text(f'{sha256} *{ARTIFACT}\n')
    (out / 'SHA512SUMS').write_text(f'{sha512}  {ARTIFACT}\n')
    (out / 'SHA256SUMS_bsd_tag').write_text(f'SHA256 ({ARTIFACT}) = {sha256}\n')
    (out / 'B2SUMS').write_text(f'{hashlib.blake2b(data).hexdigest()}  {ARTIFACT}\n')
    (out / 'SRI.txt').write_text(f'sha384-{base64.b64encode(hashlib.sha384(data).digest()).decode()}\n'
                                 f'sha512-{base64.b64encode(hashlib.sha512(data).digest()).decode()}\n')
    (out / 'SHA256SUMS_mismatch').write_text(f'{hashlib.sha256(b"other").hexdigest()}  {ARTIFACT}\n')
    run('shasum', '-a', '256', '-c', 'SHA256SUMS')
    run('shasum', '-a', '256', '-c', 'SHA256SUMS_bsd_tag')
    run('shasum', '-a', '512', '-c', 'SHA512SUMS')
    run('shasum', '-a', '256', '-c', 'SHA256SUMS_mismatch', ok=False)


def sshsig():
    key = repo / 'crypto' / 'ssh' / 'id_ed25519'
    sig = out / f'{ARTIFACT}.sshsig'
    sig.unlink(missing_ok=True)
    run('ssh-keygen', '-q', '-Y', 'sign', '-f', key, '-n', 'file', ARTIFACT)
    (out / f'{ARTIFACT}.sig').rename(sig)
    public = (repo / 'crypto' / 'ssh' / 'id_ed25519.pub').read_text().split()[:2]
    (out / 'allowed_signers').write_text(f'test-files@example namespaces="file" {" ".join(public)}\n')
    for name, ok in ((ARTIFACT, True), (TAMPERED, False)):
        with (out / name).open('rb') as f:
            run('ssh-keygen', '-Y', 'verify', '-f', 'allowed_signers', '-I', 'test-files@example', '-n', 'file',
                '-s', sig, ok=ok, stdin=f)


def cosign():
    env = {**os.environ, 'COSIGN_PASSWORD': 'p4ssw0rd'}
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        run(*COSIGN, 'import-key-pair', '--yes', '--key', repo / 'crypto' / 'key' / 'ec_p256_private.pem',
            '--output-key-prefix', tmp / 'cosign', env=env)
        (out / 'cosign.pub').write_bytes((tmp / 'cosign.pub').read_bytes())
        run(*COSIGN, 'signing-config', 'create', '--out', tmp / 'signing_config.json')
        run(*COSIGN, 'sign-blob', '--yes', '--key', tmp / 'cosign.key', '--signing-config', tmp / 'signing_config.json',
            '--bundle', f'{ARTIFACT}.sigstore.json', ARTIFACT, env=env)
    for name, ok in ((ARTIFACT, True), (TAMPERED, False)):
        run(*COSIGN, 'verify-blob', '--key', 'cosign.pub', '--insecure-ignore-tlog', '--bundle',
            f'{ARTIFACT}.sigstore.json', name, ok=ok)


def main():
    checksums(artifacts())
    sshsig()
    cosign()


if __name__ == '__main__':
    main()

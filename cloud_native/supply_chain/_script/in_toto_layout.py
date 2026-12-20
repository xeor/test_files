#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["in-toto", "securesystemslib[crypto]", "cryptography"]
# ///
# in-toto supply chain for countryinfo, in in_toto/<case>/: root.layout signed by the owner, links from the functionaries (fetch by alice,
# build by bob), public keys, and final_product/. Verified with in_toto.verifylib (which also runs the inspection that unpacks the archive).
# Cases: valid; tampered (the archive in final_product differs from the one bob's build link recorded). Results in in_toto/expected.json.
# Ed25519 keys from fixed seeds, no environment or streams recorded, deterministic archive, so output is stable.
import gzip
import hashlib
import io
import json
import os
import shutil
import tarfile
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from in_toto.exceptions import RuleVerificationError
from in_toto.models.layout import Inspection, Layout, Step
from in_toto.models.metadata import Metablock
from in_toto.runlib import in_toto_run
from in_toto.verifylib import in_toto_verify
from securesystemslib.signer import CryptoSigner, SSlibKey

out = Path(__file__).resolve().parent.parent / 'in_toto'
ARCHIVE = 'dist/countryinfo-1.0.0.tar.gz'
SOURCES = {'src/server.py': 'print("countryinfo")\n', 'src/requirements.txt': 'flask==3.1.2\n'}
BUILD = ('import gzip, io, tarfile, pathlib\n'
         'buffer = io.BytesIO()\n'
         'with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:\n'
         '    for path in sorted(pathlib.Path("src").iterdir()):\n'
         '        info = tarfile.TarInfo(path.name); data = path.read_bytes(); info.size = len(data); info.mtime = 0\n'
         '        archive.addfile(info, io.BytesIO(data))\n'
         'pathlib.Path("dist").mkdir(exist_ok=True)\n'
         f'pathlib.Path("{ARCHIVE}").write_bytes(gzip.compress(buffer.getvalue(), mtime=0))\n')


def signer(label):
    private = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f'test-files in-toto {label}'.encode()).digest())
    return CryptoSigner(private, SSlibKey.from_crypto(private.public_key()))


OWNER, ALICE, BOB = signer('owner'), signer('alice'), signer('bob')


def key_dict(key_signer):
    return {key_signer.public_key.keyid: key_signer.public_key.to_dict() | {'keyid': key_signer.public_key.keyid}}


def layout():
    fetch = Step(name='fetch', expected_products=[['CREATE', 'src/server.py'], ['CREATE', 'src/requirements.txt'], ['DISALLOW', '*']],
                 pubkeys=[ALICE.public_key.keyid], expected_command=['true'], threshold=1)
    build = Step(name='build', expected_materials=[['MATCH', 'src/*', 'WITH', 'PRODUCTS', 'FROM', 'fetch'], ['DISALLOW', '*']],
                 expected_products=[['CREATE', ARCHIVE], ['ALLOW', 'src/*'], ['DISALLOW', '*']], pubkeys=[BOB.public_key.keyid],
                 expected_command=['python3', '-c', BUILD], threshold=1)
    untar = Inspection(name='untar', run=['tar', 'xzf', ARCHIVE],
                       expected_materials=[['MATCH', ARCHIVE, 'WITH', 'PRODUCTS', 'FROM', 'build'], ['ALLOW', 'keys/*'], ['ALLOW', 'root.layout'],
                                           ['ALLOW', '*.link'], ['DISALLOW', '*']],
                       expected_products=[['MATCH', 'server.py', 'IN', '', 'WITH', 'PRODUCTS', 'IN', 'src', 'FROM', 'fetch'],
                                          ['MATCH', 'requirements.txt', 'IN', '', 'WITH', 'PRODUCTS', 'IN', 'src', 'FROM', 'fetch'],
                                          ['ALLOW', ARCHIVE], ['ALLOW', 'keys/*'], ['ALLOW', 'root.layout'], ['ALLOW', '*.link'], ['DISALLOW', '*']])
    signed = Layout(steps=[fetch, build], inspect=[untar], keys=key_dict(ALICE) | key_dict(BOB), expires='2099-12-31T00:00:00Z',
                    readme='countryinfo release: alice fetches the source, bob builds the archive; the inspection unpacks it.')
    metablock = Metablock(signed=signed)
    metablock.create_signature(OWNER)
    return metablock


def build(case):
    target = out / case
    shutil.rmtree(target, ignore_errors=True)
    (target / 'keys').mkdir(parents=True)
    work = Path(tempfile.mkdtemp())
    for path, text in SOURCES.items():
        (work / path).parent.mkdir(parents=True, exist_ok=True)
        (work / path).write_text(text)
    cwd = os.getcwd()
    os.chdir(work)
    try:
        fetch_link = in_toto_run('fetch', [], list(SOURCES), ['true'], signer=ALICE)
        build_link = in_toto_run('build', ['src'], ['src', 'dist'], ['python3', '-c', BUILD], signer=BOB)
    finally:
        os.chdir(cwd)
    fetch_link.dump(str(target / f'fetch.{ALICE.public_key.keyid[:8]}.link'))
    build_link.dump(str(target / f'build.{BOB.public_key.keyid[:8]}.link'))
    layout().dump(str(target / 'root.layout'))
    for name, key_signer in (('owner', OWNER), ('alice', ALICE), ('bob', BOB)):
        (target / 'keys' / f'{name}.pub.json').write_text(json.dumps(key_dict(key_signer), indent=1) + '\n')
    product = target / 'final_product' / ARCHIVE
    product.parent.mkdir(parents=True)
    if case == 'tampered':
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w', format=tarfile.PAX_FORMAT) as archive:
            data = b'print("countryinfo, with a backdoor marker")\n'
            info = tarfile.TarInfo('server.py')
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        product.write_bytes(gzip.compress(buffer.getvalue(), mtime=0))
    else:
        shutil.copyfile(work / ARCHIVE, product)
    shutil.rmtree(work)


def verify(case):
    source = out / case
    work = Path(tempfile.mkdtemp())
    shutil.copytree(source / 'final_product', work, dirs_exist_ok=True)
    for path in source.glob('*.link'):
        shutil.copyfile(path, work / path.name)
    cwd = os.getcwd()
    os.chdir(work)
    try:
        in_toto_verify(Metablock.load(str(source / 'root.layout')), key_dict(OWNER), link_dir_path='.', persist_inspection_links=False)
        return {'result': 'ok'}
    except RuleVerificationError as error:
        return {'result': type(error).__name__, 'message': str(error).replace(str(work), '<work>')}
    finally:
        os.chdir(cwd)
        shutil.rmtree(work)


if __name__ == '__main__':
    expected_results = {'valid': 'ok', 'tampered': 'RuleVerificationError'}
    results = {}
    for case in expected_results:
        build(case)
        results[case] = verify(case)
        if results[case]['result'] != expected_results[case]:
            raise AssertionError(f'{case}: expected {expected_results[case]}, got {results[case]}')
    (out / 'expected.json').write_text(json.dumps({'verifier': 'in_toto.verifylib.in_toto_verify', 'layout key': 'keys/owner.pub.json',
                                                  'results': results}, indent=1) + '\n')
    print(json.dumps(results, indent=1))

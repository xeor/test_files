#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["tuf", "securesystemslib[crypto]", "cryptography"]
# ///
# TUF repositories in tuf/<case>/ (repository/metadata, repository/targets, client/root.json and any other client-trusted metadata), made with
# python-tuf and verified with its ngclient Updater through a fetcher that reads the files. Ed25519 keys from fixed seeds, so output is stable.
# Cases: valid, expired (timestamp expired), rollback (client trusts timestamp v3, repository serves v2),
#        missing_threshold (targets role threshold 2, signed by one key). Updater result per case in tuf/expected.json.
import hashlib
import json
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from securesystemslib.signer import CryptoSigner, SSlibKey
from tuf.api.exceptions import DownloadHTTPError, RepositoryError
from tuf.api.metadata import Metadata, MetaFile, Root, Snapshot, TargetFile, Targets, Timestamp
from tuf.api.serialization.json import JSONSerializer
from tuf.ngclient import Updater
from tuf.ngclient.fetcher import FetcherInterface

out = Path(__file__).resolve().parent.parent / 'tuf'
BASE_URL = 'https://tuf.test-files.example/'
VALID_UNTIL = datetime(2099, 12, 31, tzinfo=timezone.utc)
EXPIRED = datetime(2020, 1, 1, tzinfo=timezone.utc)
TARGET_NAME = 'countryinfo-1.0.0.tar.gz'
TARGET = b'countryinfo 1.0.0 release archive (test data)\n'
ROLES = ('root', 'targets', 'snapshot', 'timestamp')


def signer(label):
    private = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f'test-files tuf {label}'.encode()).digest())
    return CryptoSigner(private, SSlibKey.from_crypto(private.public_key()))


SIGNERS = {role: signer(role) for role in ROLES} | {'targets-2': signer('targets-2')}


def build(case):
    root_dir = out / case
    shutil.rmtree(root_dir, ignore_errors=True)
    metadata_dir, targets_dir, client_dir = root_dir / 'repository/metadata', root_dir / 'repository/targets', root_dir / 'client'
    for directory in (metadata_dir, targets_dir, client_dir):
        directory.mkdir(parents=True)

    root = Root(expires=VALID_UNTIL, consistent_snapshot=False)
    for role in ROLES:
        root.add_key(SIGNERS[role].public_key, role)
    if case == 'missing_threshold':
        root.add_key(SIGNERS['targets-2'].public_key, 'targets')
        root.roles['targets'].threshold = 2
    targets = Targets(expires=VALID_UNTIL)
    targets.targets[TARGET_NAME] = TargetFile.from_data(TARGET_NAME, TARGET, ['sha256'])
    (targets_dir / TARGET_NAME).write_bytes(TARGET)

    def sign(signed, role):
        metadata = Metadata(signed)
        metadata.sign(SIGNERS[role])
        return metadata

    def write(metadata, name, directory=metadata_dir):
        metadata.to_file(str(directory / f'{name}.json'), JSONSerializer(compact=False))
        return (directory / f'{name}.json').read_bytes()

    root_bytes = write(sign(root, 'root'), 'root')
    write(sign(root, 'root'), '1.root')
    (client_dir / 'root.json').write_bytes(root_bytes)
    targets_bytes = write(sign(targets, 'targets'), 'targets')
    snapshot = Snapshot(expires=VALID_UNTIL, meta={'targets.json': MetaFile(version=1, length=len(targets_bytes))})
    snapshot_bytes = write(sign(snapshot, 'snapshot'), 'snapshot')
    timestamp = Timestamp(expires=EXPIRED if case == 'expired' else VALID_UNTIL, snapshot_meta=MetaFile(version=1, length=len(snapshot_bytes)))
    if case == 'rollback':
        timestamp.version = 2
        newer = Timestamp(expires=VALID_UNTIL, snapshot_meta=MetaFile(version=1, length=len(snapshot_bytes)))
        newer.version = 3
        write(sign(newer, 'timestamp'), 'timestamp', client_dir)
    write(sign(timestamp, 'timestamp'), 'timestamp')


class LocalFetcher(FetcherInterface):
    def __init__(self, repository):
        self.repository = repository

    def _fetch(self, url):
        path = self.repository / url.removeprefix(BASE_URL)
        if not path.is_file():
            raise DownloadHTTPError(f'not found: {url}', 404)
        return iter([path.read_bytes()])


def verify(case):
    root_dir = out / case
    work = Path(tempfile.mkdtemp())
    shutil.copytree(root_dir / 'client', work / 'metadata')
    (work / 'download').mkdir()
    updater = Updater(str(work / 'metadata'), BASE_URL + 'metadata/', str(work / 'download'), BASE_URL + 'targets/',
                      fetcher=LocalFetcher(root_dir / 'repository'), bootstrap=(root_dir / 'client/root.json').read_bytes())
    try:
        updater.refresh()
        info = updater.get_targetinfo(TARGET_NAME)
        path = updater.download_target(info)
        return {'result': 'ok', 'target sha256': hashlib.sha256(Path(path).read_bytes()).hexdigest()}
    except RepositoryError as error:
        return {'result': type(error).__name__, 'message': str(error)}
    finally:
        shutil.rmtree(work)


if __name__ == '__main__':
    expected_results = {'valid': 'ok', 'expired': 'ExpiredMetadataError', 'rollback': 'BadVersionNumberError', 'missing_threshold': 'UnsignedMetadataError'}
    results = {}
    for case in expected_results:
        build(case)
        results[case] = verify(case)
        if results[case]['result'] != expected_results[case]:
            raise AssertionError(f'{case}: expected {expected_results[case]}, got {results[case]}')
    (out / 'expected.json').write_text(json.dumps({'client': 'python-tuf ngclient', 'base url': BASE_URL, 'results': results}, indent=1) + '\n')
    print(json.dumps(results, indent=1))

#!/usr/bin/env python3
"""OCI image layout with one layer: the static hello world from binary/executable. podman run oci:<dir>"""
import gzip
import hashlib
import io
import json
import shutil
import tarfile
from pathlib import Path

base = Path(__file__).resolve().parent.parent
repo = base.parent.parent
out = base / 'oci_layout'
shutil.rmtree(out, ignore_errors=True)
blobs = out / 'blobs' / 'sha256'
blobs.mkdir(parents=True)


def blob(data):
    digest = hashlib.sha256(data).hexdigest()
    (blobs / digest).write_bytes(data)
    return {'digest': f'sha256:{digest}', 'size': len(data)}


binary = (repo / 'binary' / 'executable' / 'c_hello_world_linux_elf_x86_64').read_bytes()
tar = io.BytesIO()
with tarfile.open(fileobj=tar, mode='w', format=tarfile.PAX_FORMAT) as tf:
    info = tarfile.TarInfo('hello')
    info.size, info.mode = len(binary), 0o755
    tf.addfile(info, io.BytesIO(binary))
layer_tar = tar.getvalue()
layer = blob(gzip.compress(layer_tar, mtime=0)) | {'mediaType': 'application/vnd.oci.image.layer.v1.tar+gzip'}

config = blob(json.dumps({
    'architecture': 'amd64',
    'os': 'linux',
    'config': {'Entrypoint': ['/hello'], 'User': '65534:65534'},
    'rootfs': {'type': 'layers', 'diff_ids': [f'sha256:{hashlib.sha256(layer_tar).hexdigest()}']},
    'history': [{'created_by': 'cloud_native/container/_script/oci_layout.py'}],
}, separators=(',', ':')).encode()) | {'mediaType': 'application/vnd.oci.image.config.v1+json'}

manifest = blob(json.dumps({
    'schemaVersion': 2,
    'mediaType': 'application/vnd.oci.image.manifest.v1+json',
    'config': config,
    'layers': [layer],
    'annotations': {'org.opencontainers.image.title': 'hello'},
}, separators=(',', ':')).encode()) | {
    'mediaType': 'application/vnd.oci.image.manifest.v1+json',
    'platform': {'architecture': 'amd64', 'os': 'linux'},
    'annotations': {'org.opencontainers.image.ref.name': 'latest'},
}

(out / 'oci-layout').write_text(json.dumps({'imageLayoutVersion': '1.0.0'}))
(out / 'index.json').write_text(json.dumps({
    'schemaVersion': 2,
    'mediaType': 'application/vnd.oci.image.index.v1+json',
    'manifests': [manifest],
}, indent=2) + '\n')

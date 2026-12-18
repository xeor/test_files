#!/usr/bin/env python3
# oci_layout/ as one tarball in the format `docker save` writes since Docker 25: OCI layout plus Docker's manifest.json.
# Loads with `docker load` / `podman load`, and is a valid oci-archive.
import io
import json
import tarfile
from pathlib import Path

container = Path(__file__).resolve().parent.parent
layout = container / 'oci_layout'
MTIME = 1372032000
REPO_TAG = 'test-files/hello:latest'

index = json.loads((layout / 'index.json').read_text())
manifest_digest = index['manifests'][0]['digest']
manifest = json.loads((layout / 'blobs' / 'sha256' / manifest_digest.split(':')[1]).read_text())


def blob_path(digest):
    return 'blobs/sha256/' + digest.split(':')[1]


docker_manifest = [{'Config': blob_path(manifest['config']['digest']), 'RepoTags': [REPO_TAG],
                    'Layers': [blob_path(layer['digest']) for layer in manifest['layers']]}]
index['manifests'][0].setdefault('annotations', {})['io.containerd.image.name'] = f'docker.io/{REPO_TAG}'


def add(tar, name, data):
    info = tarfile.TarInfo(name)
    info.size, info.mtime, info.mode = len(data), MTIME, 0o644
    tar.addfile(info, io.BytesIO(data))


with tarfile.open(container / 'oci_layout_docker_save.tar', 'w', format=tarfile.PAX_FORMAT) as tar:
    for directory in ('blobs/', 'blobs/sha256/'):
        info = tarfile.TarInfo(directory)
        info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, MTIME
        tar.addfile(info)
    for blob in sorted((layout / 'blobs' / 'sha256').iterdir()):
        add(tar, f'blobs/sha256/{blob.name}', blob.read_bytes())
    add(tar, 'oci-layout', (layout / 'oci-layout').read_bytes())
    add(tar, 'index.json', json.dumps(index, separators=(',', ':')).encode())
    add(tar, 'manifest.json', json.dumps(docker_manifest, separators=(',', ':')).encode())

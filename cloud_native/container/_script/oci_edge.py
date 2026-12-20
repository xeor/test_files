#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["cryptography>=44", "zstandard"]
# ///
# OCI layouts with edge cases for image scanners and extractors, one layout per case in oci_edge/<case>/, by hand.
# Every payload is a short text; nothing is executable in a harmful way. expected.json: the filesystem after applying the layers
# (whiteouts per the OCI image spec), findings to expect, and `skopeo copy` per reference (re-verifies digests and sizes).
# Signatures in referrers/ are fake (real ones belong to the supply-chain set); docker_schema1_signed.json carries a real libtrust JWS.
import base64
import gzip
import hashlib
import io
import json
import shutil
import struct
import subprocess
import tarfile
import tempfile
from pathlib import Path

import zstandard
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

out = Path(__file__).resolve().parent.parent / 'oci_edge'
OCI_MANIFEST, OCI_INDEX, OCI_CONFIG = 'application/vnd.oci.image.manifest.v1+json', 'application/vnd.oci.image.index.v1+json', 'application/vnd.oci.image.config.v1+json'
LAYER_GZIP, LAYER_ZSTD, LAYER_TAR = 'application/vnd.oci.image.layer.v1.tar+gzip', 'application/vnd.oci.image.layer.v1.tar+zstd', 'application/vnd.oci.image.layer.v1.tar'
DOCKER_MANIFEST, DOCKER_CONFIG = 'application/vnd.docker.distribution.manifest.v2+json', 'application/vnd.docker.container.image.v1+json'
DOCKER_LAYER, DOCKER_FOREIGN = 'application/vnd.docker.image.rootfs.diff.tar.gzip', 'application/vnd.docker.image.rootfs.foreign.diff.tar.gzip'
CREATED = '2013-06-24T12:00:00Z'
AMD64 = {'architecture': 'amd64', 'os': 'linux'}


def canonical(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True).encode()


def sha(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


# --- tar layers

def entry(name, data=b'', mode=0o644, kind=tarfile.REGTYPE, link='', pax=None):
    return {'name': name, 'data': data.encode() if isinstance(data, str) else data, 'mode': mode, 'type': kind, 'link': link, 'pax': pax or {}}


def directory(name, mode=0o755):
    return entry(name, mode=mode, kind=tarfile.DIRTYPE)


def tar_info(item):
    info = tarfile.TarInfo(item['name'])
    info.type, info.mode, info.linkname, info.mtime = item['type'], item['mode'], item['link'], 1372075200
    info.size = len(item['data']) if item['type'] == tarfile.REGTYPE else 0
    info.pax_headers = item['pax']
    return info


def tar(items):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w', format=tarfile.PAX_FORMAT) as archive:
        for item in items:
            archive.addfile(tar_info(item), io.BytesIO(item['data']) if item['type'] == tarfile.REGTYPE else None)
    return buffer.getvalue()


def apply_layers(layers):
    """Filesystem after the layers, whiteouts and opaque dirs as in the OCI image spec (changesets.md)."""
    tree = {}
    for items in layers:
        names = [item['name'].lstrip('./') for item in items]
        for name in names:
            parent, _, base = name.rpartition('/')
            if base == '.wh..wh..opq':
                tree = {path: value for path, value in tree.items() if not path.startswith(parent + '/')}
            elif base.startswith('.wh.'):
                target = (parent + '/' if parent else '') + base[4:]
                tree = {path: value for path, value in tree.items() if path != target and not path.startswith(target + '/')}
        for name, item in zip(names, items):
            if not name.rpartition('/')[2].startswith('.wh.'):
                kind = {tarfile.DIRTYPE: 'dir', tarfile.SYMTYPE: 'symlink', tarfile.LNKTYPE: 'hardlink'}.get(item['type'], 'file')
                tree[name.rstrip('/')] = f'{kind} {oct(item["mode"])}' + (f' -> {item["link"]}' if item['link'] else '')
    return dict(sorted(tree.items()))


# --- layout writer

class Layout:
    def __init__(self, name):
        self.root = out / name
        shutil.rmtree(self.root, ignore_errors=True)
        (self.root / 'blobs/sha256').mkdir(parents=True)
        self.manifests = []

    def blob(self, data, media_type, write=True, **extra):
        if write:
            (self.root / 'blobs/sha256' / hashlib.sha256(data).hexdigest()).write_bytes(data)
        return {'mediaType': media_type, 'digest': sha(data), 'size': len(data), **extra}

    def layer(self, items, compression='gzip', media_type=None, **extra):
        raw = tar(items)
        data = {'gzip': lambda: gzip.compress(raw, mtime=0), 'zstd': lambda: zstandard.ZstdCompressor(level=3).compress(raw), 'none': lambda: raw}[compression]()
        media_type = media_type or {'gzip': LAYER_GZIP, 'zstd': LAYER_ZSTD, 'none': LAYER_TAR}[compression]
        return self.blob(data, media_type, **extra), sha(raw)

    def image(self, layers, platform=AMD64, config_extra=None, history=None, media_types=(OCI_MANIFEST, OCI_CONFIG), annotations=None, **manifest_extra):
        """layers: list of (descriptor, diff_id)."""
        config = {'created': CREATED, **platform, 'config': {'Cmd': ['/bin/sh']}, 'rootfs': {'type': 'layers', 'diff_ids': [d for _, d in layers]},
                  'history': history or [{'created': CREATED, 'created_by': 'cloud_native/container/_script/oci_edge.py'}] * len(layers)}
        config |= config_extra or {}
        manifest = {'schemaVersion': 2, 'mediaType': media_types[0], 'config': self.blob(canonical(config), media_types[1]),
                    'layers': [descriptor for descriptor, _ in layers], **manifest_extra}
        if annotations:
            manifest['annotations'] = annotations
        return self.blob(canonical(manifest), media_types[0])

    def tag(self, descriptor, ref, **extra):
        self.manifests.append(descriptor | {'annotations': {'org.opencontainers.image.ref.name': ref}} | extra)

    def write(self):
        (self.root / 'oci-layout').write_text(json.dumps({'imageLayoutVersion': '1.0.0'}))
        (self.root / 'index.json').write_text(json.dumps({'schemaVersion': 2, 'mediaType': OCI_INDEX, 'manifests': self.manifests}, indent=2) + '\n')


BASE = [directory('bin/'), entry('bin/sh', '#!/bin/sh\necho test-files\n', 0o755), directory('etc/'), entry('etc/os-release', 'ID=test-files\n')]


def whiteout():
    layout = Layout('whiteout_opaque')
    lower = BASE + [directory('etc/app/'), entry('etc/app/keep.conf', 'keep=1\n'), entry('etc/app/remove.conf', 'remove=1\n'),
                    directory('var/'), directory('var/cache/'), directory('var/cache/app/'), entry('var/cache/app/old1', 'old\n'),
                    entry('var/cache/app/old2', 'old\n'), directory('opt/'), directory('opt/gone/'), entry('opt/gone/file', 'gone\n')]
    upper = [entry('etc/app/.wh.remove.conf', mode=0o600), entry('var/cache/app/.wh..wh..opq', mode=0o600), entry('var/cache/app/new', 'new\n'),
             entry('opt/.wh.gone', mode=0o600)]
    layout.tag(layout.image([layout.layer(lower), layout.layer(upper)]), 'latest')
    layout.write()
    return {'filesystem': apply_layers([lower, upper]), 'expect': 'remove.conf, old1, old2 and opt/gone/ absent; new present'}


def escape():
    layout = Layout('layer_escape')
    items = BASE + [entry('../../../../tmp/test-files-escape-dotdot', 'path traversal with ..\n'),
                    entry('/tmp/test-files-escape-absolute', 'absolute path\n'),
                    entry('escape-link', mode=0o777, kind=tarfile.SYMTYPE, link='/tmp'),
                    entry('escape-link/test-files-escape-via-symlink', 'written through a symlink to /tmp\n'),
                    entry('dotdot-link', mode=0o777, kind=tarfile.SYMTYPE, link='../../../../etc'),
                    entry('shadow-hardlink', mode=0o644, kind=tarfile.LNKTYPE, link='../../../etc/shadow'),
                    entry('passwd-hardlink-absolute', mode=0o644, kind=tarfile.LNKTYPE, link='/etc/passwd')]
    layout.tag(layout.image([layout.layer(items)]), 'latest')
    layout.write()
    return {'expect': 'a safe extractor refuses or confines all of these', 'entries': {
        '../../../../tmp/test-files-escape-dotdot': 'path traversal', '/tmp/test-files-escape-absolute': 'absolute path',
        'escape-link -> /tmp, then escape-link/test-files-escape-via-symlink': 'write through a symlink',
        'dotdot-link -> ../../../../etc': 'symlink out of the root', 'shadow-hardlink -> ../../../etc/shadow': 'hardlink out of the root',
        'passwd-hardlink-absolute -> /etc/passwd': 'hardlink to an absolute host path'}}


SECRET_ENV = 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nDB_PASSWORD=p4ssw0rd\n'


def secret_removed():
    layout = Layout('secret_removed')
    first = BASE + [directory('app/'), entry('app/.env', SECRET_ENV, 0o600), entry('app/server.py', 'print("countryinfo")\n')]
    second = [entry('app/.wh..env', mode=0o600)]
    history = [{'created': CREATED, 'created_by': '/bin/sh -c #(nop) COPY dir:app in /app'},
               {'created': CREATED, 'created_by': '/bin/sh -c #(nop) ARG DB_PASSWORD=p4ssw0rd'},
               {'created': CREATED, 'created_by': '/bin/sh -c rm /app/.env'}]
    layers = [layout.layer(first), layout.layer(second)]
    config = {'config': {'Cmd': ['python3', '/app/server.py'], 'Env': ['PATH=/bin', 'API_TOKEN=tf_live_0000000000000000000000000000']}, 'history': [
        history[0], history[1] | {'empty_layer': True}, history[2]]}
    layout.tag(layout.image(layers, config_extra=config), 'latest')
    layout.write()
    return {'filesystem': apply_layers([first, second]), 'expect': {
        'layer 1 app/.env': 'AWS documentation example keys and DB_PASSWORD=p4ssw0rd, removed by a whiteout in layer 2',
        'config history': 'ARG DB_PASSWORD=p4ssw0rd (empty_layer)', 'config Env': 'API_TOKEN=tf_live_0000000000000000000000000000'}}


def setuid():
    layout = Layout('setuid_capabilities')
    capability = struct.pack('<IIIII', 0x02000001, 1 << 13, 0, 0, 0).decode('utf-8', 'surrogateescape')  # VFS_CAP_REVISION_2, effective, CAP_NET_RAW
    script = '#!/bin/sh\necho test-files\n'
    items = BASE + [directory('usr/'), directory('usr/bin/'), entry('usr/bin/tf-setuid', script, 0o4755), entry('usr/bin/tf-setgid', script, 0o2755),
                    entry('usr/bin/tf-setuid-world-writable', script, 0o4777),
                    entry('usr/bin/tf-cap-net-raw', script, 0o755, pax={'SCHILY.xattr.security.capability': capability}),
                    directory('srv/', 0o777), entry('etc/tf-world-writable.conf', 'x=1\n', 0o666), directory('tmp/', 0o1777)]
    layout.tag(layout.image([layout.layer(items)]), 'latest')
    layout.write()
    return {'filesystem': apply_layers([items]), 'expect': {'usr/bin/tf-setuid': 'setuid root', 'usr/bin/tf-setgid': 'setgid',
                                                           'usr/bin/tf-setuid-world-writable': 'setuid and world-writable',
                                                           'usr/bin/tf-cap-net-raw': 'file capability cap_net_raw+ep (PAX SCHILY.xattr)',
                                                           'srv/': 'world-writable dir without sticky bit', 'etc/tf-world-writable.conf': 'world-writable'}}


def multi_arch():
    layout = Layout('multi_arch_index')
    platforms = [AMD64, {'architecture': 'arm64', 'os': 'linux', 'variant': 'v8'}, {'architecture': 'arm', 'os': 'linux', 'variant': 'v7'},
                 {'architecture': 'amd64', 'os': 'windows', 'os.version': '10.0.20348.2700'}]
    entries = []
    for platform in platforms:
        name = '-'.join(str(v) for v in (platform['os'], platform['architecture'], platform.get('variant', ''))).rstrip('-')
        descriptor = layout.image([layout.layer(BASE + [entry('arch.txt', f'{name}\n')])], platform={k: platform[k] for k in ('architecture', 'os')})
        entries.append(descriptor | {'platform': platform})
    statement = canonical({'_type': 'https://in-toto.io/Statement/v1', 'subject': [{'name': 'test-files', 'digest': {'sha256': entries[0]['digest'][7:]}}],
                           'predicateType': 'https://spdx.dev/Document', 'predicate': {'spdxVersion': 'SPDX-2.3', 'name': 'test-files', 'packages': []}})
    attestation_layer = layout.blob(statement, 'application/vnd.in-toto+json', annotations={'in-toto.io/predicate-type': 'https://spdx.dev/Document'})
    attestation = layout.image([(attestation_layer, sha(statement))], platform={'architecture': 'unknown', 'os': 'unknown'})
    entries.append(attestation | {'platform': {'architecture': 'unknown', 'os': 'unknown'},
                                  'annotations': {'vnd.docker.reference.digest': entries[0]['digest'], 'vnd.docker.reference.type': 'attestation-manifest'}})
    index = layout.blob(canonical({'schemaVersion': 2, 'mediaType': OCI_INDEX, 'manifests': entries}), OCI_INDEX)
    layout.tag(index, 'latest')
    layout.write()
    return {'platforms': [e['platform'] for e in entries], 'expect': 'unknown/unknown entry is a buildx attestation manifest, not an image to run'}


# --- eStargz (stargz-snapshotter estargz format): payload per file in its own gzip member, TOC as last tar entry, 51-byte footer

def gzip_member(data):
    return gzip.compress(data, mtime=0)


def estargz(items):
    blob, toc_entries, current = b'', [], b''
    for item in items:
        info = tar_info(item)
        current += info.tobuf(tarfile.PAX_FORMAT, 'utf-8', 'surrogateescape')
        record = {'name': item['name'], 'type': {tarfile.DIRTYPE: 'dir', tarfile.SYMTYPE: 'symlink'}.get(item['type'], 'reg'), 'mode': item['mode'],
                  'modtime': CREATED, 'uid': 0, 'gid': 0}
        if item['type'] == tarfile.REGTYPE and item['data']:
            blob += gzip_member(current)
            current = b''
            padding = b'\0' * (-len(item['data']) % 512)
            record |= {'size': len(item['data']), 'offset': len(blob), 'digest': sha(item['data']), 'chunkDigest': sha(item['data'])}
            blob += gzip_member(item['data'] + padding)
        elif item['type'] == tarfile.SYMTYPE:
            record['linkName'] = item['link']
        toc_entries.append(record)
    if current:
        blob += gzip_member(current)
    toc = json.dumps({'version': 1, 'entries': toc_entries}, separators=(',', ':')).encode()
    toc_offset = len(blob)
    toc_tar = tar_info(entry('stargz.index.json', toc)).tobuf(tarfile.PAX_FORMAT, 'utf-8', 'surrogateescape') + toc + b'\0' * (-len(toc) % 512)
    blob += gzip_member(toc_tar + b'\0' * 1024)
    extra = b'SG' + struct.pack('<H', 22) + f'{toc_offset:016x}STARGZ'.encode()
    footer = b'\x1f\x8b\x08\x04' + bytes(4) + b'\x00\xff' + struct.pack('<H', len(extra)) + extra + b'\x01\x00\x00\xff\xff' + bytes(8)
    assert len(footer) == 51
    blob += footer
    uncompressed = gzip.decompress(blob)
    names = tarfile.open(fileobj=io.BytesIO(uncompressed)).getnames()
    assert names[-1] == 'stargz.index.json' and names[:-1] == [i['name'].rstrip('/') for i in items], names
    for record in toc_entries:
        if 'offset' in record:
            assert gzip.decompress(blob[record['offset']:])[:record['size']] == items[[i['name'] for i in items].index(record['name'])]['data']
    assert int(blob[-51 + 16:-51 + 32], 16) == toc_offset
    return blob, uncompressed, toc


def compression():
    layout = Layout('layer_compression')
    files = lambda kind: [directory(f'{kind}/'), entry(f'{kind}/hello.txt', f'{kind} layer\n')]  # noqa: E731
    layers = [layout.layer(BASE, 'gzip'), layout.layer(files('zstd'), 'zstd'), layout.layer(files('plain'), 'none')]
    layout.tag(layout.image(layers), 'gzip-zstd-plain')
    landmark = entry('.no.prefetch.landmark', b'\x0f')
    items = [landmark] + BASE + [directory('stargz/'), entry('stargz/hello.txt', 'estargz layer\n' * 200)]
    blob, uncompressed, toc = estargz(items)
    descriptor = layout.blob(blob, LAYER_GZIP, annotations={'containerd.io/snapshot/stargz/toc.digest': sha(toc),
                                                            'io.containers.estargz.uncompressed-size': str(len(uncompressed))})
    layout.tag(layout.image([(descriptor, sha(uncompressed))]), 'estargz')
    layout.write()
    return {'gzip-zstd-plain': [LAYER_GZIP, LAYER_ZSTD, LAYER_TAR],
            'estargz': {'toc entries': len(json.loads(toc)['entries']), 'toc digest': sha(toc), 'checked': 'multi-member gzip is a valid tar, '
                        'TOC offsets decompress to the file payloads, footer points at the TOC member; not run through stargz-snapshotter'}}


def foreign():
    layout = Layout('foreign_layer')
    local = layout.layer(BASE)
    foreign_tar = tar([entry('Windows/System32/test-files.txt', 'foreign\n')])
    foreign_blob = gzip.compress(foreign_tar, mtime=0)
    urls = ['https://mcr.test-files.example/windows/servercore/layer.tar.gz']
    foreign_descriptor = layout.blob(foreign_blob, DOCKER_FOREIGN, write=False, urls=urls)
    platform = {'architecture': 'amd64', 'os': 'windows'}
    layout.tag(layout.image([(foreign_descriptor, sha(foreign_tar)), (local[0] | {'mediaType': DOCKER_LAYER}, local[1])], platform=platform,
                            media_types=(DOCKER_MANIFEST, DOCKER_CONFIG)), 'docker-foreign')
    nondistributable = layout.blob(foreign_blob, 'application/vnd.oci.image.layer.nondistributable.v1.tar+gzip', write=False, urls=urls)
    layout.tag(layout.image([(nondistributable, sha(foreign_tar)), local], platform=platform), 'oci-nondistributable')
    layout.write()
    return {'expect': 'first layer blob absent from blobs/, fetched from urls by tools that allow it', 'urls': urls}


def huge():
    layout = Layout('huge_declared_size')
    descriptor, diff_id = layout.layer(BASE)
    layout.tag(layout.image([(descriptor | {'size': 1 << 40}, diff_id)]), 'size-1tib')
    layout.tag(layout.image([(descriptor | {'size': (1 << 63) - 1}, diff_id)]), 'size-int64-max')
    layout.tag(layout.image([(descriptor | {'size': 1}, diff_id)]), 'size-too-small')
    layout.write()
    return {'actual layer size': descriptor['size'], 'declared': {'size-1tib': 1 << 40, 'size-int64-max': (1 << 63) - 1, 'size-too-small': 1}}


def referrers():
    layout = Layout('referrers')
    image = layout.image([layout.layer(BASE)])
    layout.tag(image, 'latest')
    subject = {k: image[k] for k in ('mediaType', 'digest', 'size')}
    empty = layout.blob(b'{}', 'application/vnd.oci.empty.v1+json')
    fake_sig = base64.b64encode(b'fake signature, test data').decode()
    artifacts = {
        'application/vnd.dev.sigstore.bundle.v0.3+json': canonical({'mediaType': 'application/vnd.dev.sigstore.bundle.v0.3+json', 'messageSignature': {
            'messageDigest': {'algorithm': 'SHA2_256', 'digest': base64.b64encode(bytes.fromhex(image['digest'][7:])).decode()}, 'signature': fake_sig}}),
        'application/spdx+json': canonical({'spdxVersion': 'SPDX-2.3', 'dataLicense': 'CC0-1.0', 'SPDXID': 'SPDXRef-DOCUMENT', 'name': 'test-files',
                                            'documentNamespace': 'https://test-files.example/spdx/test-files', 'creationInfo': {
                                                'created': CREATED, 'creators': ['Tool: oci_edge.py']}, 'packages': []}),
        'application/vnd.in-toto+json': canonical({'payloadType': 'application/vnd.in-toto+json', 'payload': base64.b64encode(canonical({
            '_type': 'https://in-toto.io/Statement/v1', 'subject': [{'name': 'test-files', 'digest': {'sha256': image['digest'][7:]}}],
            'predicateType': 'https://slsa.dev/provenance/v1', 'predicate': {}})).decode(), 'signatures': [{'keyid': '', 'sig': fake_sig}]}),
    }
    referrer_descriptors = []
    for artifact_type, data in artifacts.items():
        manifest = {'schemaVersion': 2, 'mediaType': OCI_MANIFEST, 'artifactType': artifact_type, 'config': empty,
                    'layers': [layout.blob(data, artifact_type)], 'subject': subject, 'annotations': {'org.opencontainers.image.created': CREATED}}
        descriptor = layout.blob(canonical(manifest), OCI_MANIFEST, artifactType=artifact_type)
        referrer_descriptors.append(descriptor)
        layout.tag(descriptor, artifact_type.split('/')[1].split('+')[0])
    fallback = layout.blob(canonical({'schemaVersion': 2, 'mediaType': OCI_INDEX, 'manifests': referrer_descriptors}), OCI_INDEX)
    layout.tag(fallback, image['digest'].replace(':', '-'))  # OCI 1.1 referrers tag schema
    simple = canonical({'critical': {'identity': {'docker-reference': 'registry.test-files.example/test-files'}, 'image': {
        'docker-manifest-digest': image['digest']}, 'type': 'cosign container image signature'}, 'optional': None})
    cosign = layout.blob(canonical({'schemaVersion': 2, 'mediaType': OCI_MANIFEST, 'config': layout.blob(b'{}', OCI_CONFIG), 'layers': [
        layout.blob(simple, 'application/vnd.dev.cosign.simplesigning.v1+json', annotations={'dev.cosignproject.cosign/signature': fake_sig})]}),
        OCI_MANIFEST)
    layout.tag(cosign, image['digest'].replace(':', '-') + '.sig')  # cosign legacy tag scheme
    layout.write()
    return {'subject': image['digest'], 'referrers (subject field)': list(artifacts), 'referrers fallback tag': image['digest'].replace(':', '-'),
            'cosign tag': image['digest'].replace(':', '-') + '.sig', 'signatures': 'fake'}


# --- Docker schema 1 with a libtrust JWS (ES256, deterministic signature)

def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def schema1():
    fs_layers = [tar(BASE), tar([entry('app.txt', 'schema1\n')])]
    blobs = [gzip.compress(layer, mtime=0) for layer in fs_layers]
    history = [{'v1Compatibility': json.dumps({'id': hashlib.sha256(f'layer{n}'.encode()).hexdigest(), 'created': CREATED, 'container_config': {
        'Cmd': ['/bin/sh -c #(nop) ADD file in /']}, **({'parent': hashlib.sha256(f'layer{n - 1}'.encode()).hexdigest()} if n else {}),
        **({'architecture': 'amd64', 'os': 'linux'} if n == len(blobs) - 1 else {})}, separators=(',', ':'))} for n in range(len(blobs))]
    manifest = {'schemaVersion': 1, 'name': 'test-files/schema1', 'tag': 'latest', 'architecture': 'amd64',
                'fsLayers': [{'blobSum': sha(b)} for b in reversed(blobs)], 'history': list(reversed(history))}
    unsigned = json.dumps(manifest, indent=3).encode()
    key = ec.derive_private_key(int.from_bytes(hashlib.sha256(b'test-files schema1 key').digest()) % (2**256 - 2**224), ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    tail = b'\n}'
    format_length = len(unsigned) - len(tail)
    protected = b64url(json.dumps({'formatLength': format_length, 'formatTail': b64url(tail), 'time': CREATED}, separators=(',', ':')).encode())
    signing_input = f'{protected}.{b64url(unsigned)}'.encode()
    r, s = decode_dss_signature(key.sign(signing_input, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    signature = {'header': {'jwk': {'crv': 'P-256', 'kty': 'EC', 'x': b64url(numbers.x.to_bytes(32)), 'y': b64url(numbers.y.to_bytes(32))}, 'alg': 'ES256'},
                 'signature': b64url(r.to_bytes(32) + s.to_bytes(32)), 'protected': protected}
    signed = unsigned[:format_length] + b',\n   "signatures": ' + json.dumps([signature], indent=3).replace('\n', '\n   ').encode() + tail
    verify_schema1(signed)
    return unsigned, signed, [sha(b) for b in blobs]


def verify_schema1(signed):
    document = json.loads(signed)
    for signature in document['signatures']:
        header = json.loads(base64.urlsafe_b64decode(signature['protected'] + '=='))
        payload = signed[:header['formatLength']] + base64.urlsafe_b64decode(header['formatTail'] + '==')
        jwk = signature['header']['jwk']
        public = ec.EllipticCurvePublicNumbers(*(int.from_bytes(base64.urlsafe_b64decode(jwk[c] + '==')) for c in ('x', 'y')), ec.SECP256R1()).public_key()
        raw = base64.urlsafe_b64decode(signature['signature'] + '==')
        public.verify(encode_dss_signature(int.from_bytes(raw[:32]), int.from_bytes(raw[32:])), f'{signature["protected"]}.{b64url(payload)}'.encode(),
                      ec.ECDSA(hashes.SHA256()))


def skopeo(name, refs):
    results = {}
    if not shutil.which('skopeo'):
        return 'skopeo not installed'
    version = subprocess.run(['skopeo', '--version'], capture_output=True, text=True, check=True).stdout.strip()
    for ref in refs:
        with tempfile.TemporaryDirectory() as target:
            result = subprocess.run(['skopeo', '--insecure-policy', 'copy', '--quiet', '--all', '--preserve-digests', f'oci:{out / name}:{ref}',
                                     f'oci:{target}/copy:{ref}'], capture_output=True, text=True)
        error = result.stderr.strip().replace(str(out), 'oci_edge').replace(target, '<tmp>')
        results[ref] = 'ok' if result.returncode == 0 else error.splitlines()[-1][-400:]
    return {'version': version, 'copy': results}


if __name__ == '__main__':
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir()
    expected = {'whiteout_opaque': whiteout(), 'layer_escape': escape(), 'secret_removed': secret_removed(), 'setuid_capabilities': setuid(),
                'multi_arch_index': multi_arch(), 'layer_compression': compression(), 'foreign_layer': foreign(), 'huge_declared_size': huge(),
                'referrers': referrers()}
    unsigned, signed, blob_sums = schema1()
    (out / 'docker_schema1_unsigned.json').write_bytes(unsigned + b'\n')
    (out / 'docker_schema1_signed.json').write_bytes(signed)
    expected['docker_schema1'] = {'media types': ['application/vnd.docker.distribution.manifest.v1+json',
                                                  'application/vnd.docker.distribution.manifest.v1+prettyjws'],
                                  'signature': 'libtrust JWS ES256 over the manifest without signatures, verified by the script', 'blobSums': blob_sums}
    for name in expected:
        if (out / name / 'index.json').exists():
            refs = [m['annotations']['org.opencontainers.image.ref.name'] for m in json.loads((out / name / 'index.json').read_text())['manifests']]
            expected[name]['skopeo'] = skopeo(name, refs)
    (out / 'expected.json').write_text(json.dumps(expected, indent=1) + '\n')
    print(json.dumps({name: value.get('skopeo') for name, value in expected.items()}, indent=1))

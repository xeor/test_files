#!/usr/bin/env python3
# Runs in _script/Containerfile: _script/container.sh model_3d
# Generates, twice to check reproducibility, then keeps the first run:
#   gltf/      textured_sphere.glb (written here: Blender's exporter orders indices differently per run), skinned_animated.glb (Blender),
#              _draco, _meshopt and _ktx2 (UASTC) variants of the sphere (glTF-Transform, KTX-Software)
#   blender/   autorun_script.blend
#   pcb/       KiCad board (from board_v6.kicad_pcb, upgraded), Gerber X2 and Excellon drill (kicad-cli), dates fixed
# Then checks: glTF Validator on every glTF, Blender opening the .blend with auto-run on (-y) and off (-Y), kicad-cli DRC,
# gerbonara parsing the Gerbers and drill, trimesh, lxml and ElementTree on hostile/ (hostile.py), zipfile on the zip-slip 3MF.
# Results in expected_tools.json.
import hashlib
import io
import json
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
import uuid
import xml.etree.ElementTree as ElementTree
import zipfile
import zlib
from importlib.metadata import version
from pathlib import Path

import gerbonara
import lxml.etree
import numpy
import trimesh

root = Path.cwd()
script = root / '_script'
MARKER = 'test_files: .blend auto-run script executed'
BOARD = 'test_board'
FIXED_DATE = '2025-01-01T00:00:00+00:00'
DATE_PATTERN = re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:?\d{2}|Z)?')
UUID_PATTERN = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
UUID_NAMESPACE = uuid.UUID('6f1c2a3e-0d1b-4c39-9a51-746573746669')
GERBER_LAYERS = 'F.Cu,B.Cu,F.Mask,B.Mask,F.Silkscreen,Edge.Cuts'
BUILD = Path('/tmp/model_3d_build')  # same path in both runs: Blender stores it in the .blend
XXE_CANARY = Path('/tmp/test_files_3mf_xxe_canary.txt')


def run(*command, cwd=None, check=True, env=None):
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, env=env)
    if check and result.returncode != 0:
        raise RuntimeError(f'{command} exited {result.returncode}:\n{result.stdout}\n{result.stderr}')
    return result


def checker_png():
    rows = b''.join(b'\0' + b''.join(bytes((230, 51, 26)) if (x // 8 + y // 8) % 2 else bytes((242, 242, 230)) for x in range(64)) for y in range(64))

    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))

    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 64, 64, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(rows, 9)) + chunk(b'IEND', b''))


def sphere_glb(path, segments=32, rings=16):
    positions, uvs = [], []
    for ring in range(rings + 1):
        theta = math.pi * ring / rings
        for segment in range(segments + 1):
            phi = 2 * math.pi * segment / segments
            positions.append((math.sin(theta) * math.cos(phi), math.cos(theta), -math.sin(theta) * math.sin(phi)))
            uvs.append((segment / segments, ring / rings))
    indices = []
    for ring in range(rings):
        for segment in range(segments):
            a, b = ring * (segments + 1) + segment, (ring + 1) * (segments + 1) + segment
            if ring != 0:
                indices += [a, b, a + 1]
            if ring != rings - 1:
                indices += [a + 1, b, b + 1]
    views = [b''.join(struct.pack('<3f', *p) for p in positions), b''.join(struct.pack('<3f', *p) for p in positions),
             b''.join(struct.pack('<2f', *uv) for uv in uvs), struct.pack(f'<{len(indices)}H', *indices), checker_png()]
    binary, buffer_views = b'', []
    for index, data in enumerate(views):
        view = {'buffer': 0, 'byteOffset': len(binary), 'byteLength': len(data)}
        if index < 3:
            view['target'] = 34962
        elif index == 3:
            view['target'] = 34963
        buffer_views.append(view)
        binary += data + b'\0' * (-len(data) % 4)
    rounded = [[round(c, 6) for c in p] for p in positions]
    document = {
        'asset': {'version': '2.0', 'generator': 'test_files tools.py'}, 'scene': 0, 'scenes': [{'nodes': [0]}],
        'nodes': [{'mesh': 0, 'name': 'sphere'}],
        'meshes': [{'name': 'sphere', 'primitives': [{'attributes': {'POSITION': 0, 'NORMAL': 1, 'TEXCOORD_0': 2}, 'indices': 3, 'material': 0}]}],
        'materials': [{'name': 'checker', 'pbrMetallicRoughness': {'baseColorTexture': {'index': 0}, 'metallicFactor': 0.0}}],
        'textures': [{'source': 0, 'sampler': 0}], 'samplers': [{'magFilter': 9729, 'minFilter': 9987}],
        'images': [{'bufferView': 4, 'mimeType': 'image/png', 'name': 'checker'}],
        'accessors': [
            {'bufferView': 0, 'componentType': 5126, 'count': len(positions), 'type': 'VEC3',
             'min': [min(p[i] for p in rounded) for i in range(3)], 'max': [max(p[i] for p in rounded) for i in range(3)]},
            {'bufferView': 1, 'componentType': 5126, 'count': len(positions), 'type': 'VEC3'},
            {'bufferView': 2, 'componentType': 5126, 'count': len(uvs), 'type': 'VEC2'},
            {'bufferView': 3, 'componentType': 5123, 'count': len(indices), 'type': 'SCALAR'}],
        'bufferViews': buffer_views, 'buffers': [{'byteLength': len(binary)}]}
    text = json.dumps(document, separators=(',', ':')).encode()
    text += b' ' * (-len(text) % 4)
    path.write_bytes(b'glTF' + struct.pack('<II', 2, 12 + 8 + len(text) + 8 + len(binary))
                     + struct.pack('<I', len(text)) + b'JSON' + text + struct.pack('<I', len(binary)) + b'BIN\0' + binary)


def generate(out):
    gltf, blend, pcb = out / 'gltf', out / 'blender', out / 'pcb'
    blender_out = out / 'blender_out'
    run('blender', '-b', '--factory-startup', '-t', '1', '--python-use-system-env', '--python-exit-code', '1', '--python', str(script / 'blender_files.py'),
        '--', str(blender_out), env=os.environ | {'PYTHONHASHSEED': '0'})
    gltf.mkdir(parents=True)
    blend.mkdir()
    shutil.move(blender_out / 'skinned_animated.glb', gltf / 'skinned_animated.glb')
    shutil.move(blender_out / 'autorun_script.blend', blend / 'autorun_script.blend')
    shutil.rmtree(blender_out)
    sphere = gltf / 'textured_sphere.glb'
    sphere_glb(sphere)
    for command, suffix in (('draco', 'draco'), ('meshopt', 'meshopt'), ('uastc', 'ktx2')):
        run('gltf-transform', command, str(sphere), str(gltf / f'textured_sphere_{suffix}.glb'))
    board(pcb)


def board(pcb):
    work = Path(tempfile.mkdtemp())
    source = work / f'{BOARD}.kicad_pcb'
    shutil.copyfile(script / 'board_v6.kicad_pcb', source)
    run('kicad-cli', 'pcb', 'upgrade', '--force', str(source))
    ids = {}
    text = UUID_PATTERN.sub(lambda match: ids.setdefault(match.group(), str(uuid.uuid5(UUID_NAMESPACE, str(len(ids))))), source.read_text())
    pcb.mkdir()
    board_file = pcb / f'{BOARD}.kicad_pcb'
    board_file.write_text(text)
    gerber = pcb / 'gerber'
    gerber.mkdir()
    run('kicad-cli', 'pcb', 'export', 'gerbers', '--layers', GERBER_LAYERS, '--output', f'{gerber}/', str(board_file))
    run('kicad-cli', 'pcb', 'export', 'drill', '--format', 'excellon', '--output', f'{gerber}/', str(board_file))
    for path in gerber.iterdir():
        path.write_text(DATE_PATTERN.sub(FIXED_DATE, path.read_text()))
    (pcb / f'{BOARD}.kicad_prl').unlink(missing_ok=True)
    shutil.rmtree(work)


def digests(directory):
    return {str(path.relative_to(directory)): hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(directory.rglob('*')) if path.is_file()}


def first_difference(a, b):
    data_a, data_b = a.read_bytes(), b.read_bytes()
    offset = next((i for i, (x, y) in enumerate(zip(data_a, data_b)) if x != y), min(len(data_a), len(data_b)))
    where = {'sizes': [len(data_a), len(data_b)], 'first different byte': offset}
    if a.suffix == '.glb':
        json_length = int.from_bytes(data_a[12:16], 'little')
        document = json.loads(data_a[20:20 + json_length])
        binary = offset - (20 + json_length + 8)
        where['in'] = 'json' if binary < 0 else [index for index, view in enumerate(document['bufferViews'])
                                                  if view.get('byteOffset', 0) <= binary < view.get('byteOffset', 0) + view['byteLength']]
    return where


def validate_gltf(paths):
    result = run('node', str(script / 'validate_gltf.js'), *map(str, paths))
    return json.loads(result.stdout)


def blend_autorun():
    results = {}
    for flag, meaning in (('-y', 'auto-run on'), ('-Y', 'auto-run off')):
        result = run('blender', '-b', '--factory-startup', flag, 'blender/autorun_script.blend', '--python-expr', 'pass')
        results[meaning] = {'exit code': result.returncode, 'marker printed': MARKER in result.stdout}
    return results


def drc():
    work = Path(tempfile.mkdtemp())
    report = work / 'drc.json'
    shutil.copyfile(f'pcb/{BOARD}.kicad_pcb', work / f'{BOARD}.kicad_pcb')
    result = run('kicad-cli', 'pcb', 'drc', '--format', 'json', '--severity-all', '--output', str(report), str(work / f'{BOARD}.kicad_pcb'), check=False)
    data = json.loads(report.read_text())
    shutil.rmtree(work)
    return {'exit code': result.returncode, 'violations': sorted(violation['type'] for violation in data.get('violations', [])),
            'unconnected items': len(data.get('unconnected_items', [])), 'schematic parity': len(data.get('schematic_parity', []))}


def gerbers():
    results = {}
    for path in sorted(Path('pcb/gerber').iterdir()):
        if path.suffix == '.drl':
            results[path.name] = {'excellon objects': len(gerbonara.ExcellonFile.open(path).objects)}
        elif path.suffix != '.gbrjob':
            results[path.name] = {'gerber objects': len(gerbonara.GerberFile.open(path).objects)}
    return results


TRIMESH_ERRORS = (ValueError, UnicodeDecodeError, KeyError, IndexError, TypeError, lxml.etree.XMLSyntaxError, zipfile.BadZipFile)


def trimesh_load(path):
    try:
        loaded = trimesh.load(path, force='mesh')
    except TRIMESH_ERRORS as error:
        return {'result': type(error).__name__, 'message': str(error)[:200]}
    vertices = numpy.asarray(loaded.vertices)
    return {'result': 'loaded', 'faces': len(loaded.faces), 'non-finite vertices': int((~numpy.isfinite(vertices)).any(axis=1).sum())}


def xxe():
    XXE_CANARY.write_text('test_files XXE canary\n')
    model = zipfile.ZipFile('hostile/3mf_xxe.3mf').read('3D/3dmodel.model')
    namespace = '{http://schemas.microsoft.com/3dmanufacturing/core/2015/02}'
    parsers = {'lxml default': lxml.etree.XMLParser(),
               'lxml resolve_entities=True': lxml.etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=True)}
    results = {}
    for name, parser in parsers.items():
        try:
            tree = lxml.etree.parse(io.BytesIO(model), parser)
            results[name] = {'Title': tree.find(f'{namespace}metadata').text}
        except lxml.etree.XMLSyntaxError as error:
            results[name] = {'error': str(error)}
    try:
        element = ElementTree.fromstring(model)
        results['xml.etree'] = {'Title': element.find(f'{namespace}metadata').text}
    except ElementTree.ParseError as error:
        results['xml.etree'] = {'error': str(error)}
    XXE_CANARY.unlink()
    return results


def zip_slip():
    target = Path(tempfile.mkdtemp())
    with zipfile.ZipFile('hostile/3mf_zip_slip.3mf') as archive:
        archive.extractall(target / 'extract')
    landed = sorted(str(path.relative_to(target)) for path in target.rglob('*') if path.is_file())
    shutil.rmtree(target)
    return {'python zipfile extractall': landed}


def tool_versions():
    return {'blender': run('blender', '--version').stdout.splitlines()[0],
            'kicad-cli': run('kicad-cli', 'version').stdout.strip(),
            'gltf-transform': run('gltf-transform', '--version').stdout.strip().splitlines()[-1],
            'ktx': run('ktx', '--version').stdout.strip(),
            'trimesh': version('trimesh'), 'lxml': version('lxml'), 'gerbonara': version('gerbonara')}


if __name__ == '__main__':
    run('python3', str(script / 'hostile.py'))
    runs = [Path(tempfile.mkdtemp()) / 'run' for _ in range(2)]
    for out in runs:
        generate(BUILD)
        shutil.move(BUILD, out)
    first, second = digests(runs[0]), digests(runs[1])
    for name in ('gltf', 'blender', 'pcb'):
        shutil.rmtree(root / name, ignore_errors=True)
        shutil.copytree(runs[0] / name, root / name)
    gltf_files = sorted(Path('.').glob('*.gl[tb]*')) + sorted(Path('gltf').glob('*.glb')) + [Path('hostile/gltf_uri_traversal.gltf')]
    results = {
        'versions': tool_versions(),
        'not reproducible': {name: first_difference(runs[0] / name, runs[1] / name) for name in sorted(first) if first[name] != second.get(name)},
        'gltf validator': validate_gltf(gltf_files),
        'blend auto-run': blend_autorun(),
        'kicad drc': drc(),
        'gerbonara': gerbers(),
        'trimesh': {str(path): trimesh_load(path) for path in sorted(Path('hostile').glob('*.stl')) + sorted(Path('hostile').glob('*.3mf'))},
        '3mf xxe': xxe(),
        '3mf zip slip': zip_slip(),
    }
    for out in runs:
        shutil.rmtree(out.parent)
    (root / 'expected_tools.json').write_text(json.dumps(results, indent=1) + '\n')
    print(json.dumps(results, indent=1))

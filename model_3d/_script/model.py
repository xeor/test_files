#!/usr/bin/env python3
# A unit cube (12 triangles) in common 3D formats
import base64
import json
import struct
import zipfile
from pathlib import Path

out = Path(__file__).resolve().parent.parent
vertices = [(x, y, z) for x in (0.0, 1.0) for y in (0.0, 1.0) for z in (0.0, 1.0)]
quads = [(0, 1, 3, 2), (4, 6, 7, 5), (0, 4, 5, 1), (2, 3, 7, 6), (0, 2, 6, 4), (1, 5, 7, 3)]
triangles = [tri for a, b, c, d in quads for tri in ((a, b, c), (a, c, d))]


def normal(tri):
    (ax, ay, az), (bx, by, bz), (cx, cy, cz) = (vertices[i] for i in tri)
    ux, uy, uz, vx, vy, vz = bx - ax, by - ay, bz - az, cx - ax, cy - ay, cz - az
    return uy * vz - uz * vy, uz * vx - ux * vz, ux * vy - uy * vx


stl = 'solid cube\n'
for tri in triangles:
    stl += '  facet normal {:g} {:g} {:g}\n    outer loop\n'.format(*normal(tri))
    stl += ''.join('      vertex {:g} {:g} {:g}\n'.format(*vertices[i]) for i in tri)
    stl += '    endloop\n  endfacet\n'
(out / 'cube_ascii.stl').write_text(stl + 'endsolid cube\n')
binary = b'test_files binary STL cube'.ljust(80, b'\0') + struct.pack('<I', len(triangles))
for tri in triangles:
    binary += struct.pack('<12fH', *normal(tri), *(c for i in tri for c in vertices[i]), 0)
(out / 'cube_binary.stl').write_bytes(binary)
# Binary STL whose header starts with "solid": naive detectors take it for ASCII
(out / 'cube_binary_header_starts_with_solid.stl').write_bytes(b'solid cube'.ljust(80, b' ') + binary[80:])

(out / 'cube.mtl').write_text('newmtl red\nKd 1.0 0.0 0.0\n')
obj = 'mtllib cube.mtl\no cube\n' + ''.join('v {:g} {:g} {:g}\n'.format(*v) for v in vertices)
obj += 'usemtl red\n' + ''.join(f'f {a + 1} {b + 1} {c + 1} {d + 1}\n' for a, b, c, d in quads)
(out / 'cube.obj').write_text(obj)

(out / 'cube.off').write_text(
    f'OFF\n{len(vertices)} {len(quads)} 0\n' + ''.join('{:g} {:g} {:g}\n'.format(*v) for v in vertices)
    + ''.join(f'4 {a} {b} {c} {d}\n' for a, b, c, d in quads)
)
header = f'element vertex {len(vertices)}\nproperty float x\nproperty float y\nproperty float z\nelement face {len(quads)}\nproperty list uchar int vertex_indices\nend_header\n'
(out / 'cube_ascii.ply').write_text(
    'ply\nformat ascii 1.0\n' + header + ''.join('{:g} {:g} {:g}\n'.format(*v) for v in vertices) + ''.join(f'4 {a} {b} {c} {d}\n' for a, b, c, d in quads)
)
(out / 'cube_binary.ply').write_bytes(
    ('ply\nformat binary_little_endian 1.0\n' + header).encode()
    + b''.join(struct.pack('<3f', *v) for v in vertices) + b''.join(struct.pack('<B4i', 4, *q) for q in quads)
)

positions = b''.join(struct.pack('<3f', *v) for v in vertices)
indices = b''.join(struct.pack('<3H', *t) for t in triangles)
buffer = positions + indices


def gltf(uri):
    return {
        'asset': {'version': '2.0', 'generator': 'test_files'},
        'scene': 0,
        'scenes': [{'nodes': [0]}],
        'nodes': [{'mesh': 0, 'name': 'cube'}],
        'meshes': [{'primitives': [{'attributes': {'POSITION': 0}, 'indices': 1, 'material': 0}]}],
        'materials': [{'pbrMetallicRoughness': {'baseColorFactor': [1, 0, 0, 1]}}],
        'buffers': [{'byteLength': len(buffer), **({'uri': uri} if uri else {})}],
        'bufferViews': [
            {'buffer': 0, 'byteOffset': 0, 'byteLength': len(positions), 'target': 34962},
            {'buffer': 0, 'byteOffset': len(positions), 'byteLength': len(indices), 'target': 34963},
        ],
        'accessors': [
            {'bufferView': 0, 'componentType': 5126, 'count': len(vertices), 'type': 'VEC3', 'min': [0, 0, 0], 'max': [1, 1, 1]},
            {'bufferView': 1, 'componentType': 5123, 'count': len(indices) // 2, 'type': 'SCALAR'},
        ],
    }


(out / 'cube.bin').write_bytes(buffer)
(out / 'cube.gltf').write_text(json.dumps(gltf('cube.bin'), indent=2) + '\n')
(out / 'cube_embedded.gltf').write_text(json.dumps(gltf('data:application/octet-stream;base64,' + base64.b64encode(buffer).decode()), indent=2) + '\n')
document = json.dumps(gltf(None), separators=(',', ':')).encode()
document += b' ' * (-len(document) % 4)
padded = buffer + b'\0' * (-len(buffer) % 4)
glb = struct.pack('<II', len(document), 0x4E4F534A) + document + struct.pack('<II', len(padded), 0x004E4942) + padded
(out / 'cube.glb').write_bytes(struct.pack('<4sII', b'glTF', 2, 12 + len(glb)) + glb)

points = ', '.join('({:g}, {:g}, {:g})'.format(*v) for v in vertices)
(out / 'cube.usda').write_text(
    '#usda 1.0\n(\n    defaultPrim = "Cube"\n    upAxis = "Z"\n)\n\ndef Mesh "Cube"\n{\n'
    f'    int[] faceVertexCounts = [{", ".join("4" for _ in quads)}]\n'
    f'    int[] faceVertexIndices = [{", ".join(str(i) for q in quads for i in q)}]\n'
    f'    point3f[] points = [{points}]\n'
    '    color3f[] primvars:displayColor = [(1, 0, 0)]\n}\n'
)

model = (
    '<?xml version="1.0" encoding="UTF-8"?>\n<model unit="millimeter" xmlns="http://schemas.microsoft.com/3dmanufacturing/core/2015/02">\n'
    ' <resources>\n  <object id="1" type="model">\n   <mesh>\n    <vertices>\n'
    + ''.join('     <vertex x="{:g}" y="{:g}" z="{:g}"/>\n'.format(*(c * 10 for c in v)) for v in vertices)
    + '    </vertices>\n    <triangles>\n'
    + ''.join(f'     <triangle v1="{a}" v2="{b}" v3="{c}"/>\n' for a, b, c in triangles)
    + '    </triangles>\n   </mesh>\n  </object>\n </resources>\n <build>\n  <item objectid="1"/>\n </build>\n</model>\n'
)
with zipfile.ZipFile(out / 'cube.3mf', 'w', zipfile.ZIP_DEFLATED) as package:
    for name, text in (
        ('[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8"?>\n<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="model" ContentType="application/vnd.ms-package.3dmanufacturing-3dmodel+xml"/></Types>\n'),
        ('_rels/.rels', '<?xml version="1.0" encoding="UTF-8"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Target="/3D/3dmodel.model" Id="rel0" Type="http://schemas.microsoft.com/3dmanufacturing/2013/01/3dmodel"/></Relationships>\n'),
        ('3D/3dmodel.model', model),
    ):
        package.writestr(zipfile.ZipInfo(name, (2013, 6, 24, 0, 0, 0)), text)

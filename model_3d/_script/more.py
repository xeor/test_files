#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["cadquery-ocp", "usd-core", "ezdxf"]
# ///
# More 3D/CAD formats of the unit cube: COLLADA, X3D, 3DS, FBX (binary and ASCII), STEP and IGES (OpenCASCADE, 10 mm),
# DXF (ASCII R2018, binary, R12), USDC and USDZ (OpenUSD), G-code (10 mm cube, Marlin).
import os
import re
import struct
import sys
import zipfile
from pathlib import Path

if os.environ.get('PYTHONHASHSEED') != '0':  # ezdxf orders some DXF objects by set iteration: fix the hash seed
    os.execve(sys.executable, [sys.executable, *sys.argv], {**os.environ, 'PYTHONHASHSEED': '0'})

import ezdxf
from OCP.BRepPrimAPI import BRepPrimAPI_MakeBox
from OCP.IFSelect import IFSelect_RetDone
from OCP.IGESControl import IGESControl_Writer
from OCP.Interface import Interface_Static
from OCP.STEPControl import STEPControl_AsIs, STEPControl_Writer
from pxr import Usd

out = Path(__file__).resolve().parent.parent
vertices = [(x, y, z) for x in (0.0, 1.0) for y in (0.0, 1.0) for z in (0.0, 1.0)]
quads = [(0, 1, 3, 2), (4, 6, 7, 5), (0, 4, 5, 1), (2, 3, 7, 6), (0, 2, 6, 4), (1, 5, 7, 3)]
triangles = [tri for a, b, c, d in quads for tri in ((a, b, c), (a, c, d))]
flat_vertices = [c for v in vertices for c in v]
DATE = '2013-06-24T12:00:00'


def numbers(values):
    return ' '.join(f'{v:g}' for v in values)


# --- COLLADA 1.4.1
(out / 'cube.dae').write_text(f'''<?xml version="1.0" encoding="utf-8"?>
<COLLADA xmlns="http://www.collada.org/2005/11/COLLADASchema" version="1.4.1">
  <asset><contributor><authoring_tool>test_files</authoring_tool></contributor><created>{DATE}</created><modified>{DATE}</modified>
    <unit name="meter" meter="1"/><up_axis>Z_UP</up_axis></asset>
  <library_geometries>
    <geometry id="cube-mesh" name="cube">
      <mesh>
        <source id="cube-positions">
          <float_array id="cube-positions-array" count="{len(flat_vertices)}">{numbers(flat_vertices)}</float_array>
          <technique_common><accessor source="#cube-positions-array" count="{len(vertices)}" stride="3">
            <param name="X" type="float"/><param name="Y" type="float"/><param name="Z" type="float"/></accessor></technique_common>
        </source>
        <vertices id="cube-vertices"><input semantic="POSITION" source="#cube-positions"/></vertices>
        <triangles count="{len(triangles)}"><input semantic="VERTEX" source="#cube-vertices" offset="0"/>
          <p>{numbers(i for tri in triangles for i in tri)}</p></triangles>
      </mesh>
    </geometry>
  </library_geometries>
  <library_visual_scenes>
    <visual_scene id="scene"><node id="cube" name="cube"><instance_geometry url="#cube-mesh"/></node></visual_scene>
  </library_visual_scenes>
  <scene><instance_visual_scene url="#scene"/></scene>
</COLLADA>
''')

# --- X3D 3.3
coord_index = ' '.join(f'{a} {b} {c} {d} -1' for a, b, c, d in quads)
(out / 'cube.x3d').write_text(f'''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE X3D PUBLIC "ISO//Web3D//DTD X3D 3.3//EN" "http://www.web3d.org/specifications/x3d-3.3.dtd">
<X3D profile="Interchange" version="3.3">
  <head><meta name="generator" content="test_files"/></head>
  <Scene>
    <Shape>
      <Appearance><Material diffuseColor="1 0 0"/></Appearance>
      <IndexedFaceSet solid="true" coordIndex="{coord_index}">
        <Coordinate point="{', '.join(numbers(v) for v in vertices)}"/>
      </IndexedFaceSet>
    </Shape>
  </Scene>
</X3D>
''')


# --- 3DS (Autodesk 3D Studio): chunk = id u16, length u32 (with header), data
def chunk(chunk_id, data):
    return struct.pack('<HI', chunk_id, 6 + len(data)) + data


trimesh_3ds = (chunk(0x4110, struct.pack('<H', len(vertices)) + b''.join(struct.pack('<3f', *v) for v in vertices))
               + chunk(0x4120, struct.pack('<H', len(triangles)) + b''.join(struct.pack('<4H', *tri, 0) for tri in triangles)))
editor = chunk(0x3D3E, struct.pack('<I', 3)) + chunk(0x4000, b'cube\0' + chunk(0x4100, trimesh_3ds))
(out / 'cube.3ds').write_bytes(chunk(0x4D4D, chunk(0x0002, struct.pack('<I', 3)) + chunk(0x3D3D, editor)))

# --- FBX 7.4: one node tree, written as binary and as ASCII. Node: (name, [properties], [children])
GEOMETRY_ID, MODEL_ID = 1000, 2000
polygon_index = [i if n < 3 else -i - 1 for a, b, c, d in quads for n, i in enumerate((a, b, c, d))]  # last index of a polygon: -(i+1)
fbx_tree = [
    ('FBXHeaderExtension', [], [('FBXHeaderVersion', [('I', 1003)], []), ('FBXVersion', [('I', 7400)], []),
                                ('Creator', [('S', 'test_files')], [])]),
    ('GlobalSettings', [], [('Version', [('I', 1000)], [])]),
    ('Objects', [], [
        ('Geometry', [('L', GEOMETRY_ID), ('S', ('Geometry', 'cube')), ('S', 'Mesh')],
         [('Vertices', [('d', flat_vertices)], []), ('PolygonVertexIndex', [('i', polygon_index)], []), ('GeometryVersion', [('I', 124)], [])]),
        ('Model', [('L', MODEL_ID), ('S', ('Model', 'cube')), ('S', 'Mesh')], [('Version', [('I', 232)], [])]),
    ]),
    ('Connections', [], [('C', [('S', 'OO'), ('L', GEOMETRY_ID), ('L', MODEL_ID)], []), ('C', [('S', 'OO'), ('L', MODEL_ID), ('L', 0)], [])]),
]


def fbx_binary_property(kind, value):
    if kind == 'S':
        raw = (value[1] + '\x00\x01' + value[0]).encode() if isinstance(value, tuple) else value.encode()  # binary: name\0\1Class
        return b'S' + struct.pack('<I', len(raw)) + raw
    if kind in 'di':
        packed = struct.pack(f'<{len(value)}{kind}', *value)
        return kind.encode() + struct.pack('<III', len(value), 0, len(packed)) + packed
    return kind.encode() + struct.pack({'I': '<i', 'L': '<q', 'D': '<d'}[kind], value)


def fbx_binary_node(node, offset):
    name, properties, children = node
    props = b''.join(fbx_binary_property(k, v) for k, v in properties)
    head_len = 13 + len(name)
    body, position = b'', offset + head_len + len(props)
    for child in children:
        encoded = fbx_binary_node(child, position)
        body += encoded
        position += len(encoded)
    if children or not properties:
        body += bytes(13)  # null record ends the nested list
    end = offset + head_len + len(props) + len(body)
    return struct.pack('<IIIB', end, len(properties), len(props), len(name)) + name.encode() + props + body


binary = b'Kaydara FBX Binary  \x00\x1a\x00' + struct.pack('<I', 7400)
for node in fbx_tree:
    binary += fbx_binary_node(node, len(binary))
binary += bytes(13)
footer = b'\xfa\xbc\xab\x09\xd0\xc8\xd4\x66\xb1\x76\xfb\x83\x1c\xf7\x26\x7e' + bytes(4)
binary += footer + bytes(-(len(binary) + len(footer)) % 16) + struct.pack('<I', 7400) + bytes(120)
binary += b'\xf8\x5a\x8c\x6a\xde\xf5\xd9\x7e\xec\xe9\x0c\xe3\x75\x8f\x29\x0b'
(out / 'cube_binary.fbx').write_bytes(binary)


def fbx_ascii_value(kind, value):
    if kind == 'S':
        return f'"{value[0]}::{value[1]}"' if isinstance(value, tuple) else f'"{value}"'
    return str(value)


def fbx_ascii_node(node, depth):
    name, properties, children = node
    indent = '\t' * depth
    array = [(k, v) for k, v in properties if k in 'di']
    if array:
        kind, values = array[0]
        joined = ','.join(f'{v:g}' if kind == 'd' else str(v) for v in values)
        return f'{indent}{name}: *{len(values)} {{\n{indent}\ta: {joined}\n{indent}}}\n'
    line = f'{indent}{name}: ' + ', '.join(fbx_ascii_value(k, v) for k, v in properties)
    if children or not properties:
        return line + ' {\n' + ''.join(fbx_ascii_node(c, depth + 1) for c in children) + f'{indent}}}\n'
    return line + '\n'


(out / 'cube_ascii.fbx').write_text('; FBX 7.4.0 project file\n; test_files\n' + ''.join(fbx_ascii_node(n, 0) for n in fbx_tree))

# --- STEP AP214 and IGES 5.3 of a 10 mm cube (OpenCASCADE), dates fixed so the files are reproducible
box = BRepPrimAPI_MakeBox(10.0, 10.0, 10.0).Shape()
Interface_Static.SetCVal_s('write.step.schema', 'AP214IS')
Interface_Static.SetCVal_s('write.step.product.name', 'test_files cube 10 mm')
step_writer = STEPControl_Writer()
step_writer.Transfer(box, STEPControl_AsIs)
step_path = out / 'cube_10mm.step'
if step_writer.Write(str(step_path)) != IFSelect_RetDone:
    raise RuntimeError('STEP write failed')
step = re.sub(r"FILE_NAME\('([^']*)','[^']*'", rf"FILE_NAME('\1','{DATE}'", step_path.read_text())
step_path.write_text(step)
iges_writer = IGESControl_Writer('MM', 0)
iges_writer.AddShape(box)
iges_writer.ComputeModel()
iges_path = out / 'cube_10mm.igs'
if not iges_writer.Write(str(iges_path)):
    raise RuntimeError('IGES write failed')
iges = re.sub(r'15H\d{8}\.\d{6}', '15H20130624.120000', iges_path.read_text())  # file and model dates, same length
iges_path.write_text(iges)

# --- DXF: layers, 2D entities, text with æøå, a block reference and the cube as a polyface mesh; R2018 ASCII, binary, R12
ezdxf.options.write_fixed_meta_data_for_testing = True  # fixed dates, GUIDs and ezdxf metadata: reproducible files
for version, name, binary_format in (('R2018', 'drawing_r2018.dxf', False), ('R2018', 'drawing_r2018_binary.dxf', True),
                                     ('R12', 'drawing_r12.dxf', False)):
    doc = ezdxf.new(version, setup=False)
    doc.header['$INSUNITS'] = 4  # mm
    if version != 'R12':
        doc.header['$FINGERPRINTGUID'] = '{13062400-0000-4000-8000-746573746669}'
        doc.header['$VERSIONGUID'] = '{13062400-0001-4000-8000-746573746669}'
    doc.layers.add('OUTLINE', color=1)
    doc.layers.add('TEXT', color=5)
    msp = doc.modelspace()
    msp.add_line((0, 0), (100, 0), dxfattribs={'layer': 'OUTLINE'})
    msp.add_circle((50, 50), radius=20, dxfattribs={'layer': 'OUTLINE'})
    msp.add_arc((50, 50), radius=30, start_angle=0, end_angle=90, dxfattribs={'layer': 'OUTLINE'})
    if version == 'R12':
        msp.add_polyline2d([(0, 0), (100, 0), (100, 100), (0, 100)], close=True, dxfattribs={'layer': 'OUTLINE'})
    else:
        msp.add_lwpolyline([(0, 0), (100, 0), (100, 100), (0, 100)], close=True, dxfattribs={'layer': 'OUTLINE'})
    msp.add_text('test_files Blåbærsyltetøy', dxfattribs={'layer': 'TEXT', 'height': 5}).set_placement((5, 105))
    block = doc.blocks.new(name='MARK')
    block.add_line((-2, 0), (2, 0))
    block.add_line((0, -2), (0, 2))
    msp.add_blockref('MARK', (50, 50))
    mesh = msp.add_polyface()
    for a, b, c, d in quads:
        mesh.append_face([tuple(10 * x for x in vertices[i]) for i in (a, b, c, d)])
    mesh.optimize()
    doc.saveas(out / name, fmt='bin' if binary_format else 'asc')

# --- OpenUSD: binary crate (.usdc) and USDZ package from cube.usda
stage = Usd.Stage.Open(str(out / 'cube.usda'))
stage.Export(str(out / 'cube.usdc'))
# USDZ: zip, entries stored, data 64-byte aligned (padding extra field 0x1986 as OpenUSD writes it), fixed date
with zipfile.ZipFile(out / 'cube.usdz', 'w', zipfile.ZIP_STORED) as usdz:
    info = zipfile.ZipInfo('cube.usdc', date_time=(2013, 6, 24, 12, 0, 0))
    padding = -(30 + len(info.filename) + 4) % 64
    info.extra = struct.pack('<HH', 0x1986, padding) + bytes(padding)
    usdz.writestr(info, (out / 'cube.usdc').read_bytes())

# --- G-code (Marlin): 10 mm cube, 3 layers of 0.2 mm, one perimeter each
gcode = [';FLAVOR:Marlin', ';Generated by test_files', ';Layer height: 0.2', 'M140 S60', 'M104 S200', 'M190 S60', 'M109 S200',
         'G28 ; home', 'G90 ; absolute positions', 'M82 ; absolute extrusion', 'G92 E0', 'G1 Z0.3 F3000']
extruded = 0.0
square = [(100, 100), (110, 100), (110, 110), (100, 110), (100, 100)]
for layer in range(3):
    z = 0.2 * (layer + 1)
    gcode += [f';LAYER:{layer}', f'G0 X{square[0][0]} Y{square[0][1]} Z{z:.1f} F6000']
    for x, y in square[1:]:
        extruded += 0.33
        gcode.append(f'G1 X{x} Y{y} E{extruded:.5f} F1500')
gcode += ['G1 E{:.5f} F2400 ; retract'.format(extruded - 1), 'G0 Z10', 'M104 S0', 'M140 S0', 'M84 ; motors off']
(out / 'cube_10mm_marlin.gcode').write_text('\n'.join(gcode) + '\n')

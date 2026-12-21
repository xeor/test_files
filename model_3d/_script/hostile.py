#!/usr/bin/env python3
# Hostile 3D/printing inputs in hostile/, built from cube.stl, cube.3mf and cube.gltf. Payloads only point at canary paths, a reserved
# domain and the cloud metadata address; the G-code halts the printer (M112) before anything else.
#   stl_triangle_count_max.stl   binary STL declaring 2^32-1 triangles, holding 12
#   stl_nan_vertices.stl         binary cube with NaN and infinite coordinates
#   3mf_xxe.3mf                  model XML with an external entity (file:// canary) in the Title metadata
#   3mf_zip_slip.3mf             cube plus a ../ entry
#   gltf_uri_traversal.gltf      buffer and image URIs: ../ traversal, file://, cloud metadata URL
#   gcode_thermal_protection_off.gcode   commands that turn off thermal and motion safety, marked hostile
import json
import math
import struct
import zipfile
from pathlib import Path

root = Path(__file__).resolve().parent.parent
out = root / 'hostile'
DATE = (2013, 6, 24, 0, 0, 0)


def zip_entries(path):
    with zipfile.ZipFile(path) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def write_zip(path, entries):
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(zipfile.ZipInfo(name, DATE), data, zipfile.ZIP_DEFLATED)


def stl():
    cube = (root / 'cube_binary.stl').read_bytes()
    triangles = cube[84:]
    (out / 'stl_triangle_count_max.stl').write_bytes(b'test_files: count field 2^32-1, 12 triangles follow'.ljust(80, b'\0')
                                                     + struct.pack('<I', 0xFFFFFFFF) + triangles)
    records = [list(struct.unpack('<12fH', triangles[i:i + 50])) for i in range(0, len(triangles), 50)]
    records[0][3:6] = [math.nan, math.nan, math.nan]
    records[1][7] = math.inf
    records[2][11] = -math.inf
    records[3][0:3] = [math.nan, 0.0, 0.0]
    body = b''.join(struct.pack('<12fH', *record) for record in records)
    (out / 'stl_nan_vertices.stl').write_bytes(b'test_files: NaN and infinite vertices'.ljust(80, b'\0') + struct.pack('<I', len(records)) + body)


def three_mf():
    entries = zip_entries(root / 'cube.3mf')
    model = entries['3D/3dmodel.model'].decode()
    declaration, rest = model.split('\n', 1)
    doctype = ('<!DOCTYPE model [\n'
               ' <!ENTITY local SYSTEM "file:///tmp/test_files_3mf_xxe_canary.txt">\n'
               ']>\n')
    rest = rest.replace(' <resources>', ' <metadata name="Title">&local;</metadata>\n <resources>', 1)
    write_zip(out / '3mf_xxe.3mf', entries | {'3D/3dmodel.model': f'{declaration}\n{doctype}{rest}'.encode()})
    write_zip(out / '3mf_zip_slip.3mf', entries | {'../../../../../../tmp/test_files_3mf_zip_slip.txt': b'test_files: written outside the extraction directory\n'})


def gltf():
    document = json.loads((root / 'cube.gltf').read_text())
    document['asset']['generator'] = 'test_files hostile.py'
    document['buffers'][0]['uri'] = '../../../../../../../../tmp/test_files_gltf_traversal.bin'
    document['images'] = [{'uri': 'file:///tmp/test_files_gltf_traversal.png'},
                          {'uri': 'http://169.254.169.254/latest/meta-data/iam/security-credentials/'}]
    document['samplers'] = [{}]
    document['textures'] = [{'source': 0, 'sampler': 0}, {'source': 1, 'sampler': 0}]
    (out / 'gltf_uri_traversal.gltf').write_text(json.dumps(document, indent=1) + '\n')


GCODE = '''\
; HOSTILE TEST FILE (test_files): do not print. Turns off thermal and motion safety for scanner and slicer tests.
; M112 halts the printer first; all heaters stay at 0.
M112 ; emergency stop
M104 S0 ; hotend off
M140 S0 ; bed off
M310 S0 ; Prusa: thermal model protection off
M570 H1 P3600 T500 ; RepRapFirmware: heater fault after 3600 s and 500 C deviation
M143 H1 S500 ; RepRapFirmware: hotend limit 500 C
M302 P1 ; Marlin: allow cold extrusion
M211 S0 ; Marlin: software endstops off
M500 ; save to EEPROM
'''


def gcode():
    (out / 'gcode_thermal_protection_off.gcode').write_text(GCODE)


if __name__ == '__main__':
    out.mkdir(exist_ok=True)
    stl()
    three_mf()
    gltf()
    gcode()

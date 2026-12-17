#!/usr/bin/env python3
# Macro-enabled Office files (.docm, .xlsm) with a hand-built vbaProject.bin ([MS-CFB], [MS-OVBA]).
# The macros only show a MsgBox. Built from text/doc/lorem.docx and data/countryinfo.xlsx.
import random
import struct
import zipfile
from pathlib import Path

text = Path(__file__).resolve().parent.parent
edge = text / 'edge_case'
repo = text.parent
DATE = (2013, 6, 24, 0, 0, 0)
PROJECT_ID = '{00000000-0000-0000-0000-000000000000}'
rng = random.Random(17)

# [MS-OVBA] 2.4.1 compression, literal tokens only (valid, just not smaller)


def compress(data):
    out = bytearray(b'\x01')
    for start in range(0, len(data), 4096):
        chunk = data[start:start + 4096]
        body = bytearray()
        for token in range(0, len(chunk), 8):
            body += b'\x00' + chunk[token:token + 8]
        assert len(body) + 2 <= 4098, 'literal-only chunk too large'
        out += struct.pack('<H', (len(body) + 2 - 3) | 0b011 << 12 | 1 << 15) + body
    return bytes(out)


# [MS-OVBA] 2.4.3 data encryption, used for CMG, DPB and GC in the PROJECT stream


def encrypt(data):
    seed = rng.randrange(256)
    project_key = sum(PROJECT_ID.encode()) & 0xFF
    version_enc, project_key_enc = seed ^ 2, seed ^ project_key
    out = [seed, version_enc, project_key_enc]
    unencrypted_1, encrypted_1, encrypted_2 = project_key, project_key_enc, version_enc

    def push(byte):
        nonlocal unencrypted_1, encrypted_1, encrypted_2
        encrypted = byte ^ ((encrypted_2 + unencrypted_1) & 0xFF)
        out.append(encrypted)
        encrypted_2, encrypted_1, unencrypted_1 = encrypted_1, encrypted, byte

    for _ in range((seed & 6) // 2):
        push(7)
    for byte in struct.pack('<I', len(data)) + data:
        push(byte)
    return bytes(out).hex().upper()


def record(record_id, data):
    return struct.pack('<HI', record_id, len(data)) + data


def dir_stream(modules):
    out = record(0x0001, struct.pack('<I', 1))  # SysKind Win32
    out += record(0x0002, struct.pack('<I', 0x409)) + record(0x0014, struct.pack('<I', 0x409)) + record(0x0003, struct.pack('<H', 1252))
    out += record(0x0004, b'Project')
    out += record(0x0005, b'') + record(0x0040, b'')
    out += record(0x0006, b'') + record(0x003D, b'')
    out += record(0x0007, struct.pack('<I', 0)) + record(0x0008, struct.pack('<I', 0))
    out += struct.pack('<HIIH', 0x0009, 4, 1, 0)  # PROJECTVERSION: Reserved=4, major, minor
    out += record(0x000C, b'') + record(0x003C, b'')
    out += record(0x000F, struct.pack('<H', len(modules))) + record(0x0013, struct.pack('<H', 0xFFFF))
    for name, document, _ in modules:
        unicode_name = name.encode('utf-16-le')
        out += record(0x0019, name.encode()) + record(0x0047, unicode_name)
        out += record(0x001A, name.encode()) + record(0x0032, unicode_name)
        out += record(0x001C, b'') + record(0x0048, b'')
        out += record(0x0031, struct.pack('<I', 0)) + record(0x001E, struct.pack('<I', 0)) + record(0x002C, struct.pack('<H', 0xFFFF))
        out += struct.pack('<HI', 0x0022 if document else 0x0021, 0)
        out += struct.pack('<HI', 0x002B, 0)
    return out + struct.pack('<HI', 0x0010, 0)


def project_stream(modules, host_base):
    lines = [f'ID="{PROJECT_ID}"']
    for name, document, _ in modules:
        lines.append(f'Document={name}/&H00000000' if document else f'Module={name}')
    lines += [
        'Name="Project"', 'HelpContextID="0"', 'VersionCompatible32="393222000"',
        f'CMG="{encrypt(struct.pack("<I", 0))}"', f'DPB="{encrypt(b"\0")}"', f'GC="{encrypt(b"\xff")}"',
        '', '[Host Extender Info]', f'&H00000001={host_base};VBE;&H00000000', '', '[Workspace]',
    ]
    lines += [f'{name}=0, 0, 0, 0, C' for name, _, _ in modules]
    return ('\r\n'.join(lines) + '\r\n').encode('cp1252')


def project_wm(modules):
    return b''.join(name.encode() + b'\0' + name.encode('utf-16-le') + b'\0\0' for name, _, _ in modules) + b'\0\0'


# [MS-CFB] version 3 writer: every stream is below 4096 bytes, so all live in the mini stream

FREE, END, FATSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD


def cfb(tree):
    """tree: {name: bytes | dict} for streams and storages."""
    entries = [{'name': 'Root Entry', 'type': 5, 'children': [], 'data': None}]

    def add(node, parent):
        for name, value in node.items():
            entry = {'name': name, 'type': 1 if isinstance(value, dict) else 2, 'children': [], 'data': None if isinstance(value, dict) else value}
            entries.append(entry)
            parent['children'].append(len(entries) - 1)
            if isinstance(value, dict):
                add(value, entry)

    add(tree, entries[0])
    mini = bytearray()
    minifat = []
    for entry in entries:
        if entry['type'] == 2:
            data = entry['data']
            assert len(data) < 4096
            count = max(1, -(-len(data) // 64))
            entry['start'] = len(mini) // 64
            minifat += list(range(entry['start'] + 1, entry['start'] + count)) + [END]
            mini += data + b'\0' * (count * 64 - len(data))
            entry['size'] = len(data)
    for entry in entries:
        entry['left'] = entry['right'] = entry['child'] = FREE

    def key(index):
        name = entries[index]['name']
        return (len(name), name.upper())

    for entry in entries:
        children = sorted(entry['children'], key=key)
        if children:
            entry['child'] = children[0]
            for current, following in zip(children, children[1:]):
                entries[current]['right'] = following

    directory = bytearray()
    for entry in entries:
        name = entry['name'].encode('utf-16-le') + b'\0\0'
        directory += name.ljust(64, b'\0') + struct.pack('<HBB', len(name), entry['type'], 1)
        directory += struct.pack('<III', entry['left'], entry['right'], entry['child']) + b'\0' * 16 + b'\0' * 4 + b'\0' * 16
        directory += struct.pack('<II', entry.get('start', 0), entry.get('size', 0)) + b'\0' * 4
    directory += b'\0' * (-len(directory) % 512)
    minifat_bytes = b''.join(struct.pack('<I', value) for value in minifat)
    minifat_bytes += b'\xff' * (-len(minifat_bytes) % 512)
    mini += b'\0' * (-len(mini) % 512)

    directory_sectors, minifat_sectors, mini_sectors = len(directory) // 512, len(minifat_bytes) // 512, len(mini) // 512
    first_directory = 1
    first_minifat = first_directory + directory_sectors
    first_mini = first_minifat + minifat_sectors
    total = first_mini + mini_sectors
    assert total <= 128

    fat = [FATSECT]
    for first, count in ((first_directory, directory_sectors), (first_minifat, minifat_sectors), (first_mini, mini_sectors)):
        fat += list(range(first + 1, first + count)) + [END]
    fat += [FREE] * (128 - len(fat))

    # Root entry owns the mini stream
    root = struct.pack('<II', first_mini, len(minifat) * 64)
    directory[116:124] = root

    header = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1' + b'\0' * 16 + struct.pack('<HHHHH', 0x3E, 3, 0xFFFE, 9, 6) + b'\0' * 6
    header += struct.pack('<IIIIIIIII', 0, 1, first_directory, 0, 4096, first_minifat, minifat_sectors, END, 0)
    header += struct.pack('<I', 0) + b'\xff' * (108 * 4)
    return header + b''.join(struct.pack('<I', value) for value in fat) + bytes(directory) + minifat_bytes + bytes(mini)


def vba_project(modules, host_base):
    vba = {'dir': compress(dir_stream(modules)), '_VBA_PROJECT': b'\xcc\x61\xff\xff\x00\x00\x00'}
    for name, _, source in modules:
        vba[name] = compress(source.replace('\n', '\r\n').encode('cp1252'))
    return cfb({'VBA': vba, 'PROJECT': project_stream(modules, host_base), 'PROJECTwm': project_wm(modules)})


DOCUMENT_ATTRIBUTES = 'Attribute VB_GlobalNameSpace = False\nAttribute VB_Creatable = False\nAttribute VB_PredeclaredId = True\nAttribute VB_Exposed = True\nAttribute VB_TemplateDerived = False\nAttribute VB_Customizable = True\n'
word_modules = [
    ('ThisDocument', True, 'Attribute VB_Name = "ThisDocument"\nAttribute VB_Base = "1Normal.ThisDocument"\n' + DOCUMENT_ATTRIBUTES
     + 'Private Sub Document_Open()\n    MsgBox "test_files VBA: Document_Open"\nEnd Sub\n'),
    ('Module1', False, 'Attribute VB_Name = "Module1"\nSub AutoOpen()\n    MsgBox "test_files VBA: AutoOpen"\nEnd Sub\n'),
]
excel_modules = [
    ('ThisWorkbook', True, 'Attribute VB_Name = "ThisWorkbook"\nAttribute VB_Base = "0{00020819-0000-0000-C000-000000000046}"\n' + DOCUMENT_ATTRIBUTES
     + 'Private Sub Workbook_Open()\n    MsgBox "test_files VBA: Workbook_Open"\nEnd Sub\n'),
    ('Sheet1', True, 'Attribute VB_Name = "Sheet1"\nAttribute VB_Base = "0{00020820-0000-0000-C000-000000000046}"\n' + DOCUMENT_ATTRIBUTES),
    ('Module1', False, 'Attribute VB_Name = "Module1"\nSub Auto_Open()\n    MsgBox "test_files VBA: Auto_Open"\nEnd Sub\n'),
]


def macro_enabled(source, target, part_dir, main_type, rels_name, extra=None):
    with zipfile.ZipFile(source) as package:
        files = {info.filename: package.read(info) for info in package.infolist()}
    content_types = files['[Content_Types].xml'].decode()
    content_types = content_types.replace(main_type[0], main_type[1])
    if 'Extension="bin"' not in content_types:
        content_types = content_types.replace('<Default ', '<Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/><Default ', 1)
    files['[Content_Types].xml'] = content_types.encode()
    rels = files[rels_name].decode().replace(
        '</Relationships>',
        '<Relationship Id="rIdVba" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/></Relationships>',
    )
    files[rels_name] = rels.encode()
    files[f'{part_dir}/vbaProject.bin'] = extra['bin']
    for name, (old, new) in extra.get('replace', {}).items():
        assert old.encode() in files[name], (name, old)
        files[name] = files[name].replace(old.encode(), new.encode(), 1)
    with zipfile.ZipFile(target, 'w', zipfile.ZIP_DEFLATED) as package:
        for name, data in files.items():
            package.writestr(zipfile.ZipInfo(name, DATE), data, zipfile.ZIP_DEFLATED)


macro_enabled(
    text / 'doc' / 'lorem.docx', edge / 'docm_vba_autoopen_msgbox.docm', 'word',
    ('application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml', 'application/vnd.ms-word.document.macroEnabled.main+xml'),
    'word/_rels/document.xml.rels',
    {'bin': vba_project(word_modules, '{3832D640-CF90-11CF-8E43-00A0C911005A}')},
)
macro_enabled(
    repo / 'data' / 'countryinfo.xlsx', edge / 'xlsm_vba_workbook_open_msgbox.xlsm', 'xl',
    ('application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml', 'application/vnd.ms-excel.sheet.macroEnabled.main+xml'),
    'xl/_rels/workbook.xml.rels',
    {
        'bin': vba_project(excel_modules, '{3832D640-CF90-11CF-8E43-00A0C911005A}'),
        'replace': {
            'xl/workbook.xml': ('<workbookPr', '<workbookPr codeName="ThisWorkbook"'),
            'xl/worksheets/sheet1.xml': ('<sheetPr', '<sheetPr codeName="Sheet1"'),
        },
    },
)

#!/usr/bin/env python3
# Unsigned, resource-less APK (hasCode=false) with a binary AndroidManifest.xml written by hand (no android.jar needed).
# usage: apk_unsigned.py <out.apk> plain|legacy|debuggable   (legacy: targetSdk 29; debuggable: + usesCleartextTraffic, allowBackup)
import struct
import sys
import zipfile

ANDROID = 'http://schemas.android.com/apk/res/android'
ATTR_IDS = {'label': 0x01010001, 'name': 0x01010003, 'hasCode': 0x0101000C, 'debuggable': 0x0101000F,
            'minSdkVersion': 0x0101020C, 'versionCode': 0x0101021B, 'versionName': 0x0101021C,
            'targetSdkVersion': 0x01010270, 'allowBackup': 0x01010280, 'usesCleartextTraffic': 0x010104EC}
TYPE_STRING, TYPE_INT_DEC, TYPE_BOOLEAN = 0x03, 0x10, 0x12
NONE = 0xFFFFFFFF


def manifest(variant):
    application = [('label', 'Test Files Hello'), ('hasCode', False)]
    if variant == 'debuggable':
        application += [('debuggable', True), ('allowBackup', True), ('usesCleartextTraffic', True)]
    return [('manifest', [('versionCode', 1), ('versionName', '1.0.0'), (None, 'package', 'example.testfiles.hello')]),
            ('uses-sdk', [('minSdkVersion', 24), ('targetSdkVersion', 29 if variant == 'legacy' else 35)]),
            ('uses-permission', [('name', 'android.permission.INTERNET')]),
            ('application', application)]


def axml(elements):
    # String pool: android attribute names first (indexes match the resource map), then everything else.
    attr_names = sorted({a[0] for _, attrs in elements for a in attrs if len(a) == 2}, key=ATTR_IDS.get)
    strings = list(attr_names)

    def index(s):
        if s not in strings:
            strings.append(s)
        return strings.index(s)

    body = b''
    line = 1
    android_prefix, android_uri = index('android'), index(ANDROID)
    body += struct.pack('<HHIIIII', 0x0100, 16, 24, line, NONE, android_prefix, android_uri)
    stack = []
    for depth, (tag, attrs) in enumerate(elements):
        line += 1
        encoded = []
        for attr in attrs:
            ns, name, value = (android_uri, *attr) if len(attr) == 2 else (NONE, attr[1], attr[2])
            name_index = index(name)
            if isinstance(value, bool):
                raw, kind, data = NONE, TYPE_BOOLEAN, NONE if value else 0
            elif isinstance(value, int):
                raw, kind, data = NONE, TYPE_INT_DEC, value
            else:
                raw = data = index(value)
                kind = TYPE_STRING
            encoded.append((ATTR_IDS.get(name, 0xFFFFFFFF), struct.pack('<IIIHBBI', ns, name_index, raw, 8, 0, kind, data)))
        encoded.sort(key=lambda e: e[0])
        attributes = b''.join(e[1] for e in encoded)
        body += struct.pack('<HHIIIIIHHHHHH', 0x0102, 16, 36 + len(attributes), line, NONE, NONE, index(tag), 20, 20,
                            len(encoded), 0, 0, 0) + attributes
        if depth == 0:
            stack.append(tag)
        else:
            body += struct.pack('<HHIIIII', 0x0103, 16, 24, line, NONE, NONE, index(tag))
    for tag in reversed(stack):
        body += struct.pack('<HHIIIII', 0x0103, 16, 24, line, NONE, NONE, index(tag))
    body += struct.pack('<HHIIIII', 0x0101, 16, 24, line, NONE, android_prefix, android_uri)

    data, offsets = b'', []
    for s in strings:
        offsets.append(len(data))
        raw = s.encode()
        assert len(raw) < 128
        data += bytes([len(s), len(raw)]) + raw + b'\0'
    data += b'\0' * (-len(data) % 4)
    start = 28 + 4 * len(strings)
    pool = struct.pack('<HHIIIIII', 0x0001, 28, start + len(data), len(strings), 0, 0x100, start, 0)
    pool += struct.pack(f'<{len(offsets)}I', *offsets) + data
    resource_map = struct.pack('<HHI', 0x0180, 8, 8 + 4 * len(attr_names)) + struct.pack(
        f'<{len(attr_names)}I', *(ATTR_IDS[n] for n in attr_names))
    chunks = pool + resource_map + body
    return struct.pack('<HHI', 0x0003, 8, 8 + len(chunks)) + chunks


def main():
    out, variant = sys.argv[1:3]
    assert variant in ('plain', 'legacy', 'debuggable')
    with zipfile.ZipFile(out, 'w') as z:
        info = zipfile.ZipInfo('AndroidManifest.xml', (2013, 6, 24, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, axml(manifest(variant)))


if __name__ == '__main__':
    main()

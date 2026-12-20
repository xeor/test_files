# Shared by generators: minimal [MS-CFB] (OLE2 compound file) writer.
import struct

# [MS-CFB] version 3 writer: every stream is below 4096 bytes, so all live in the mini stream

FREE, END, FATSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD


def cfb(tree, root_clsid=bytes(16)):
    """tree: {name: bytes | dict} for streams and storages; root_clsid: 16 bytes (GUID bytes_le) for the Root Entry."""
    assert len(root_clsid) == 16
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
        if entry['type'] == 2 and not entry['data']:
            entry['start'], entry['size'] = END, 0  # empty streams own no sectors
        elif entry['type'] == 2:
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
        clsid = root_clsid if entry['type'] == 5 else bytes(16)
        directory += struct.pack('<III', entry['left'], entry['right'], entry['child']) + clsid + b'\0' * 4 + b'\0' * 16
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

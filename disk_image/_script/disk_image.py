#!/usr/bin/env python3
# Small disk images: FAT12 filesystem, MBR and GPT disks with that filesystem as partition, the GPT disk as VM images (qemu-img).
import struct
import subprocess
import uuid
import zlib
from pathlib import Path

out = Path(__file__).resolve().parent.parent
repo = out.parent
SECTOR = 512
FAT_SECTORS = 256  # 128 KiB filesystem
files = {'lorem1.txt': (repo / 'archive_compressed' / '_sourcefiles' / 'lorem1.txt').read_bytes(),
         'dir/lorem2.txt': (repo / 'archive_compressed' / '_sourcefiles' / 'lorem2.txt').read_bytes()}

# FAT12 filesystem built by hand (no partition table, like a floppy or USB stick image)
# Layout: boot sector, FAT 1, FAT 2, root directory (64 entries, 4 sectors), clusters of one sector from sector 7
FAT_DATE = (2013 - 1980) << 9 | 6 << 5 | 24
LOWER_NAME_AND_EXT = 0x18  # NT flag: show the 8.3 name in lower case


def dir_entry(name83, attr, cluster, size, nt_flags=0):
    return struct.pack('<11sBBBHHHHHHHI', name83.encode(), attr, nt_flags, 0, 0, FAT_DATE, FAT_DATE, 0, 0, FAT_DATE, cluster, size)


def fat12(clusters):
    """clusters: {cluster: next or 0xFFF} -> FAT12 bytes for one sector."""
    values = {0: 0xFF8, 1: 0xFFF, **clusters}
    table = bytearray(SECTOR)
    for n in range(0, max(values) + 1, 2):
        a, b = values.get(n, 0), values.get(n + 1, 0)
        table[n * 3 // 2:n * 3 // 2 + 3] = bytes([a & 0xFF, (a >> 8) | (b & 0xF) << 4, b >> 4])
    return bytes(table)


boot = bytearray(SECTOR)
boot[0:62] = (b'\xeb\x3c\x90' + b'TESTFILE' + struct.pack('<HBHBHHBHHHII', SECTOR, 1, 1, 2, 64, FAT_SECTORS, 0xF8, 1, 32, 2, 0, 0)
              + struct.pack('<BBBI', 0x80, 0, 0x29, 0x13062400) + b'TESTFILES  ' + b'FAT12   ')
boot[510:512] = b'\x55\xaa'
lorem1, lorem2 = files['lorem1.txt'], files['dir/lorem2.txt']
root_dir = (dir_entry('TESTFILES  ', 0x08, 0, 0) + dir_entry('LOREM1  TXT', 0x20, 2, len(lorem1), LOWER_NAME_AND_EXT)
            + dir_entry('DIR        ', 0x10, 3, 0, LOWER_NAME_AND_EXT)).ljust(4 * SECTOR, b'\0')
sub_dir = (dir_entry('.          ', 0x10, 3, 0) + dir_entry('..         ', 0x10, 0, 0)
           + dir_entry('LOREM2  TXT', 0x20, 4, len(lorem2), LOWER_NAME_AND_EXT)).ljust(SECTOR, b'\0')
table = fat12({2: 0xFFF, 3: 0xFFF, 4: 0xFFF})
filesystem_bytes = (bytes(boot) + table + table + root_dir + lorem1.ljust(SECTOR, b'\0') + sub_dir
                    + lorem2.ljust(SECTOR, b'\0')).ljust(FAT_SECTORS * SECTOR, b'\0')
(out / 'fat12_128KiB.img').write_bytes(filesystem_bytes)

# MBR disk: one FAT12 partition (type 0x01) starting at sector 8
start = 8
mbr_disk = bytearray(SECTOR * (start + FAT_SECTORS))
entry = struct.pack('<B3sB3sII', 0x80, b'\xfe\xff\xff', 0x01, b'\xfe\xff\xff', start, FAT_SECTORS)
mbr_disk[446:462] = entry
mbr_disk[440:444] = struct.pack('<I', 0x13062400)  # disk signature
mbr_disk[510:512] = b'\x55\xaa'
mbr_disk[start * SECTOR:] = filesystem_bytes
(out / 'mbr_disk_fat12_partition.img').write_bytes(bytes(mbr_disk))

# GPT disk: protective MBR, header + 128 entries, FAT12 partition (Microsoft basic data), backup entries + header
BASIC_DATA = uuid.UUID('EBD0A0A2-B9E5-4433-87C0-68B6B72699C7')
disk_guid, part_guid = uuid.UUID('13062400-0000-4000-8000-746573746669'), uuid.UUID('13062400-0001-4000-8000-746573746669')
first_usable, entries_sectors = 34, 32
part_start = 40
part_end = part_start + FAT_SECTORS - 1
last_usable = part_end + 7
total = last_usable + 1 + entries_sectors + 1
entries = bytearray(128 * 128)
entries[:128] = (BASIC_DATA.bytes_le + part_guid.bytes_le + struct.pack('<QQQ', part_start, part_end, 0)
                 + 'TEST FILES'.encode('utf-16-le').ljust(72, b'\0'))
entries_crc = zlib.crc32(entries)


def gpt_header(current, backup, entries_lba):
    header = bytearray(struct.pack('<8sIIIIQQQQ16sQIII', b'EFI PART', 0x00010000, 92, 0, 0, current, backup,
                                   first_usable, last_usable, disk_guid.bytes_le, entries_lba, 128, 128, entries_crc))
    header[16:20] = struct.pack('<I', zlib.crc32(header))
    return bytes(header).ljust(SECTOR, b'\0')


disk = bytearray(total * SECTOR)
protective = struct.pack('<B3sB3sII', 0, b'\x00\x02\x00', 0xEE, b'\xff\xff\xff', 1, min(total - 1, 0xFFFFFFFF))
disk[446:462] = protective
disk[510:512] = b'\x55\xaa'
disk[SECTOR:2 * SECTOR] = gpt_header(1, total - 1, 2)
disk[2 * SECTOR:2 * SECTOR + len(entries)] = entries
disk[part_start * SECTOR:(part_end + 1) * SECTOR] = filesystem_bytes
backup_entries = total - 1 - entries_sectors
disk[backup_entries * SECTOR:(total - 1) * SECTOR] = entries
disk[(total - 1) * SECTOR:] = gpt_header(total - 1, 1, backup_entries)
gpt = out / 'gpt_disk_fat12_partition.img'
gpt.write_bytes(bytes(disk))

# VM disk formats of the GPT disk
for fmt, suffix, options in [('qcow2', 'qcow2', ['-o', 'cluster_size=4096']), ('vmdk', 'vmdk', ['-o', 'subformat=streamOptimized']),
                             ('vpc', 'vhd', ['-o', 'subformat=fixed'])]:
    target = out / f'gpt_disk_fat12_partition.{suffix}'
    target.unlink(missing_ok=True)
    subprocess.run(['qemu-img', 'convert', '-q', '-f', 'raw', '-O', fmt, *options, str(gpt), str(target)], check=True)

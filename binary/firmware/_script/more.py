#!/usr/bin/env python3
# More firmware containers for the same 512-byte blob: UF2, DfuSe, flattened device tree (.dtb), FIT image (.itb),
# Android boot.img v0, ESP32 app image, uImage + squashfs combined image (binwalk), Intel HEX edge cases.
import gzip
import hashlib
import struct
import zlib
from pathlib import Path

out = Path(__file__).resolve().parent.parent
repo = out.parent.parent
LOAD = 0x08000000
MTIME = 1372032000
payload = (out / 'firmware_0x08000000.bin').read_bytes()


def uf2(data, address, family=0x57755A57):  # STM32F4
    blocks = [data[i:i + 256] for i in range(0, len(data), 256)]
    return b''.join(struct.pack('<IIIIIIII', 0x0A324655, 0x9E5D5157, 0x2000, address + i * 256, len(b), i, len(blocks),
                                family) + b.ljust(476, b'\0') + struct.pack('<I', 0x0AB16F30)
                    for i, b in enumerate(blocks))


def dfuse(data, address, vid=0x0483, pid=0xDF11):
    element = struct.pack('<II', address, len(data)) + data
    target = struct.pack('<6sBI255sII', b'Target', 0, 1, b'test_files firmware', len(element), 1) + element
    body = struct.pack('<5sBIB', b'DfuSe', 1, 11 + len(target) + 16, 1) + target
    body += struct.pack('<HHHH3sB', 0xFFFF, pid, vid, 0x011A, b'UFD', 16)
    return body + struct.pack('<I', zlib.crc32(body) ^ 0xFFFFFFFF)


class Fdt:
    # Flattened device tree v17: header, empty memory reservation map, structure block, strings block.
    def __init__(self):
        self.struct, self.strings, self.offsets = b'', b'', {}

    def name(self, prop):
        if prop not in self.offsets:
            self.offsets[prop] = len(self.strings)
            self.strings += prop.encode() + b'\0'
        return self.offsets[prop]

    def node(self, name, props=(), children=()):
        self.struct += struct.pack('>I', 1) + pad4(name.encode() + b'\0')
        for prop, value in props:
            if isinstance(value, str):
                value = value.encode() + b'\0'
            elif isinstance(value, int):
                value = struct.pack('>I', value)
            self.struct += struct.pack('>III', 3, len(value), self.name(prop)) + pad4(value)
        for child in children:
            self.node(*child)
        self.struct += struct.pack('>I', 2)

    def blob(self):
        structure = self.struct + struct.pack('>I', 9)
        rsvmap = b'\0' * 16
        off_rsv = 40
        off_struct = off_rsv + len(rsvmap)
        off_strings = off_struct + len(structure)
        total = off_strings + len(self.strings)
        return struct.pack('>10I', 0xD00DFEED, total, off_struct, off_strings, off_rsv, 17, 16, 0, len(self.strings),
                           len(structure)) + rsvmap + structure + self.strings


def pad4(b):
    return b + b'\0' * (-len(b) % 4)


def dtb():
    fdt = Fdt()
    fdt.node('', [('#address-cells', 1), ('#size-cells', 1), ('model', 'test_files board'),
                  ('compatible', b'test-files,board\0st,stm32f4\0')], [
        ('chosen', [('stdout-path', '/soc/serial@40011000')]),
        ('memory@20000000', [('device_type', 'memory'), ('reg', struct.pack('>II', 0x20000000, 0x20000))]),
        ('soc', [('#address-cells', 1), ('#size-cells', 1), ('ranges', b''), ('compatible', 'simple-bus')], [
            ('serial@40011000', [('compatible', 'st,stm32-uart'), ('reg', struct.pack('>II', 0x40011000, 0x400)),
                                 ('status', 'okay')]),
            ('flash@8000000', [('compatible', 'st,stm32f4-flash'), ('reg', struct.pack('>II', LOAD, 0x100000))]),
        ]),
    ])
    return fdt.blob()


def fit(device_tree):
    fdt = Fdt()
    fdt.node('', [('timestamp', MTIME), ('description', 'test_files FIT image'), ('#address-cells', 1)], [
        ('images', [], [
            ('firmware-1', [('description', 'test_files firmware'), ('data', payload), ('type', 'firmware'),
                            ('arch', 'arm'), ('os', 'u-boot'), ('compression', 'none'), ('load', LOAD), ('entry', LOAD)],
             [('hash-1', [('value', struct.pack('>I', zlib.crc32(payload))), ('algo', 'crc32')])]),
            ('fdt-1', [('description', 'test_files board'), ('data', device_tree), ('type', 'flat_dt'), ('arch', 'arm'),
                       ('compression', 'none')],
             [('hash-1', [('value', hashlib.sha256(device_tree).digest()), ('algo', 'sha256')])]),
        ]),
        ('configurations', [('default', 'conf-1')], [
            ('conf-1', [('description', 'firmware with device tree'), ('firmware', 'firmware-1'), ('fdt', 'fdt-1')]),
        ]),
    ])
    return fdt.blob()


def cpio_newc(entries):
    data, ino = b'', 1
    for name, mode, body in entries + [('TRAILER!!!', 0, b'')]:
        n = name.encode() + b'\0'
        header = b'070701' + b''.join(b'%08X' % v for v in (
            ino, mode, 0, 0, 1, MTIME, len(body), 0, 0, 0, 0, len(n), 0))
        data += header + n + b'\0' * (-(110 + len(n)) % 4) + body + b'\0' * (-len(body) % 4)
        ino += 1
    return data + b'\0' * (-len(data) % 512)


def android_boot(page=2048):
    # Header v0 (AOSP mkbootimg): kernel, ramdisk (gzip cpio with an /init that only echoes), no second stage.
    kernel = payload
    ramdisk = gzip.compress(cpio_newc([('init', 0o100755, b'#!/bin/sh\necho test-files-code-execution\n')]), mtime=0)
    sha = hashlib.sha1()
    for part in (kernel, ramdisk, b''):
        sha.update(part)
        sha.update(struct.pack('<I', len(part)))
    base = 0x10000000
    header = struct.pack('<8s10I16s512s32s1024s', b'ANDROID!', len(kernel), base + 0x8000, len(ramdisk),
                         base + 0x1000000, 0, base + 0xF00000, base + 0x100, page, 0, 0, b'test_files',
                         b'console=ttyS0 androidboot.hardware=test_files', sha.digest().ljust(32, b'\0'), b'')
    return b''.join(part + b'\0' * (-len(part) % page) for part in (header, kernel, ramdisk))


def esp32():
    # esp_image_header_t + extended header, two segments (DROM, IRAM), checksum byte, appended SHA-256.
    segments = [(0x3F400020, payload[:256]), (0x40080000, payload[256:])]
    image = struct.pack('<BBBBI', 0xE9, len(segments), 2, 0x20, 0x40080000)  # DIO, 4 MB, 40 MHz
    image += struct.pack('<B3sHBHH4sB', 0xEE, b'\0\0\0', 0, 0, 0, 0xFFFF, b'\0' * 4, 1)
    checksum = 0xEF
    for address, data in segments:
        image += struct.pack('<II', address, len(data)) + data
        for byte in data:
            checksum ^= byte
    image += b'\0' * (15 - len(image) % 16) + bytes([checksum])
    return image + hashlib.sha256(image).digest()


def combined():
    # What binwalk is for: uImage kernel at 0, squashfs root filesystem at 64 KiB.
    header = bytearray(struct.pack('>IIIIIIIBBBB32s', 0x27051956, 0, MTIME, len(payload), LOAD, LOAD,
                                   zlib.crc32(payload), 5, 2, 2, 0, b'test_files kernel'))  # Linux, ARM, kernel
    struct.pack_into('>I', header, 4, zlib.crc32(header))
    squashfs = (repo / 'archive_compressed' / 'archive' / '2_files_lorem.squashfs').read_bytes()
    return (bytes(header) + payload).ljust(0x10000, b'\xff') + squashfs


def hex_record(kind, offset, body, bad=False):
    raw = bytes([len(body), offset >> 8, offset & 0xFF, kind]) + body
    return f':{raw.hex().upper()}{((-sum(raw)) + bad) & 0xFF:02X}\n'


def intel_hex_edge_cases():
    # Extended segment (02) and extended linear (04) records, data crossing a 64 KiB boundary, start segment (03).
    lines = [hex_record(2, 0, struct.pack('>H', 0x1000))]  # base 0x10000
    lines += [hex_record(0, i, payload[i:i + 16]) for i in range(0, 64, 16)]
    lines.append(hex_record(4, 0, struct.pack('>H', 0x0800)))
    lines += [hex_record(0, 0xFFE0 + i, payload[i:i + 16]) for i in range(0, 32, 16)]
    lines.append(hex_record(4, 0, struct.pack('>H', 0x0801)))
    lines += [hex_record(0, i, payload[32 + i:48 + i]) for i in range(0, 32, 16)]
    lines.append(hex_record(3, 0, struct.pack('>HH', 0x1000, 0)))
    good = ''.join(lines) + hex_record(1, 0, b'')
    (out / 'firmware_extended_addresses.hex').write_text(good)
    bad = lines[:4] + [hex_record(0, 48, payload[48:64], bad=True)] + lines[5:]
    (out / 'firmware_bad_checksum_broken.hex').write_text(''.join(bad) + hex_record(1, 0, b''))


def main():
    (out / 'firmware_0x08000000_stm32f4.uf2').write_bytes(uf2(payload, LOAD))
    (out / 'firmware_0x08000000.dfu').write_bytes(dfuse(payload, LOAD))
    device_tree = dtb()
    (out / 'test_files_board.dtb').write_bytes(device_tree)
    (out / 'firmware_fit_image.itb').write_bytes(fit(device_tree))
    (out / 'android_boot_v0.img').write_bytes(android_boot())
    (out / 'firmware_esp32.bin').write_bytes(esp32())
    (out / 'firmware_combined_uimage_squashfs.bin').write_bytes(combined())
    intel_hex_edge_cases()


if __name__ == '__main__':
    main()

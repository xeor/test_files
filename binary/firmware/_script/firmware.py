#!/usr/bin/env python3
# The same 512-byte firmware blob (load address 0x08000000, STM32 flash) as raw binary, Intel HEX, Motorola S-record
# and U-Boot legacy uImage.
import struct
import zlib
from pathlib import Path

out = Path(__file__).resolve().parent.parent
LOAD = 0x08000000
MTIME = 1372032000
payload = (b'test_files firmware\0' + bytes(range(256)) * 2)[:512]

(out / 'firmware_0x08000000.bin').write_bytes(payload)


def intel_hex(data, address):
    def record(kind, offset, body):
        raw = bytes([len(body), offset >> 8, offset & 0xFF, kind]) + body
        return f':{raw.hex().upper()}{(-sum(raw)) & 0xFF:02X}\n'
    lines = [record(4, 0, struct.pack('>H', address >> 16))]
    for i in range(0, len(data), 16):
        lines.append(record(0, (address + i) & 0xFFFF, data[i:i + 16]))
    lines.append(record(5, 0, struct.pack('>I', address)))  # start linear address
    return ''.join(lines) + record(1, 0, b'')


def srecord(data, address):
    def record(kind, body):
        raw = bytes([len(body) + 1]) + body
        return f'S{kind}{raw.hex().upper()}{(~sum(raw)) & 0xFF:02X}\n'
    lines = [record(0, b'\0\0' + b'test_files')]
    for i in range(0, len(data), 16):
        lines.append(record(3, struct.pack('>I', address + i) + data[i:i + 16]))
    lines.append(record(5, struct.pack('>H', (len(data) + 15) // 16)))
    return ''.join(lines) + record(7, struct.pack('>I', address))


(out / 'firmware_0x08000000.hex').write_text(intel_hex(payload, LOAD))
(out / 'firmware_0x08000000.srec').write_text(srecord(payload, LOAD))

# U-Boot legacy image: 64-byte header (CRC32 of header and data), OS firmware, ARM, type firmware, no compression
IH_OS_FIRMWARE, IH_ARCH_ARM, IH_TYPE_FIRMWARE, IH_COMP_NONE = 17, 2, 5, 0
header = bytearray(struct.pack('>IIIIIIIBBBB32s', 0x27051956, 0, MTIME, len(payload), LOAD, LOAD, zlib.crc32(payload),
                               IH_OS_FIRMWARE, IH_ARCH_ARM, IH_TYPE_FIRMWARE, IH_COMP_NONE, b'test_files firmware'))
struct.pack_into('>I', header, 4, zlib.crc32(header))
(out / 'firmware_0x08000000.uimage').write_bytes(bytes(header) + payload)

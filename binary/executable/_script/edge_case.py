#!/usr/bin/env python3
# DOS COM and MZ hello world, PE with overlay and with a high-entropy section, and malformed ELF/PE/Mach-O
# patched from the hello world binaries (edge_case/).
import random
import struct
from pathlib import Path

out = Path(__file__).resolve().parent.parent
edge = out / 'edge_case'
edge.mkdir(exist_ok=True)
elf = (out / 'c_hello_world_linux_elf_x86_64').read_bytes()
pe = (out / 'c_hello_world_windows_pe_x86_64.exe').read_bytes()
macho = (out / 'c_hello_world_osx_mach-o_arm64').read_bytes()
fat = (out / 'c_hello_world_osx_mach-o_universal').read_bytes()
MESSAGE = b'Hello world\r\n$'


def dos():
    # mov ah,9; mov dx,0x108; int 21h; ret
    (out / 'dos_hello_world.com').write_bytes(b'\xb4\x09\xba\x08\x01\xcd\x21\xc3' + MESSAGE)
    # push cs; pop ds; mov ah,9; mov dx,0x0e; int 21h; mov ax,4c00h; int 21h
    code = b'\x0e\x1f\xb4\x09\xba\x0e\x00\xcd\x21\xb8\x00\x4c\xcd\x21' + MESSAGE
    size = 32 + len(code)
    header = struct.pack('<2s13H', b'MZ', size % 512, (size + 511) // 512, 0, 2, 0x10, 0xFFFF, 0, 0x100, 0, 0, 0,
                         0x1C, 0).ljust(32, b'\0')
    (out / 'dos_hello_world_mz.exe').write_bytes(header + code)


def pe_layout(data):
    offset = struct.unpack_from('<I', data, 0x3C)[0]
    count, optional = struct.unpack_from('<H', data, offset + 6)[0], struct.unpack_from('<H', data, offset + 20)[0]
    return offset, count, offset + 24 + optional


def pe_variants():
    (out / 'c_hello_world_windows_pe_x86_64_overlay.exe').write_bytes(
        pe + b'TEST-FILES OVERLAY\0' + bytes(range(256)) * 4)

    # New section .packed with 16 KiB of random bytes (entropy ~8), like packer output.
    data = bytearray(pe)
    offset, count, table = pe_layout(data)
    opt = offset + 24
    section_align, file_align = struct.unpack_from('<II', data, opt + 32)
    last = struct.unpack_from('<8sIIII', data, table + 40 * (count - 1))
    virtual = -(-(last[2] + last[1]) // section_align) * section_align
    raw = -(-len(data) // file_align) * file_align
    body = random.Random(0).randbytes(16384)
    assert table + 40 * (count + 1) <= struct.unpack_from('<I', data, opt + 60)[0]
    struct.pack_into('<8sIIIIIIHHI', data, table + 40 * count, b'.packed', len(body), virtual, len(body), raw, 0, 0, 0,
                     0, 0x40000040)  # initialized data, readable
    struct.pack_into('<H', data, offset + 6, count + 1)
    struct.pack_into('<I', data, opt + 56, virtual + -(-len(body) // section_align) * section_align)  # SizeOfImage
    data += b'\0' * (raw - len(data)) + body
    (out / 'c_hello_world_windows_pe_x86_64_high_entropy_section.exe').write_bytes(bytes(data))


def elf_malformed():
    shoff = struct.unpack_from('<Q', elf, 0x28)[0]
    phoff = struct.unpack_from('<Q', elf, 0x20)[0]
    phnum, shnum, shstrndx = (struct.unpack_from('<H', elf, o)[0] for o in (0x38, 0x3C, 0x3E))
    (edge / 'elf_truncated.elf').write_bytes(elf[:len(elf) // 2])

    data = bytearray(elf)
    struct.pack_into('<H', data, 0x3C, 0xFFFF)
    (edge / 'elf_e_shnum_huge.elf').write_bytes(bytes(data))

    data = bytearray(elf)
    struct.pack_into('<Q', data, 0x28, 0x7FFFFFFFFFFF0000)
    (edge / 'elf_e_shoff_past_end.elf').write_bytes(bytes(data))

    # Section name offsets past the end of .shstrtab.
    data = bytearray(elf)
    for i in range(shnum):
        if i:
            struct.pack_into('<I', data, shoff + 64 * i, 0xFFFFFF00 + i)
    assert shstrndx < shnum
    (edge / 'elf_section_name_past_string_table.elf').write_bytes(bytes(data))

    # Second PT_LOAD moved onto the first one's virtual addresses.
    data = bytearray(elf)
    loads = [phoff + 56 * i for i in range(phnum) if struct.unpack_from('<I', data, phoff + 56 * i)[0] == 1]
    first_vaddr = struct.unpack_from('<Q', data, loads[0] + 16)[0]
    struct.pack_into('<QQ', data, loads[1] + 16, first_vaddr, first_vaddr)
    (edge / 'elf_overlapping_load_segments.elf').write_bytes(bytes(data))


def pe_malformed():
    (edge / 'pe_truncated.exe').write_bytes(pe[:len(pe) // 2])
    offset, count, table = pe_layout(pe)
    data = bytearray(pe)
    struct.pack_into('<H', data, offset + 6, 0)
    (edge / 'pe_zero_sections.exe').write_bytes(bytes(data))

    data = bytearray(pe)
    struct.pack_into('<I', data, 0x3C, len(pe) + 0x1000)
    (edge / 'pe_e_lfanew_past_end.exe').write_bytes(bytes(data))

    # .rdata raw data range overlaps .text and runs past the end of the file.
    data = bytearray(pe)
    struct.pack_into('<II', data, table + 40 + 16, 0x100000, struct.unpack_from('<I', data, table + 20)[0])
    (edge / 'pe_section_raw_data_past_end.exe').write_bytes(bytes(data))


def macho_malformed():
    (edge / 'macho_truncated').write_bytes(macho[:len(macho) // 2])
    data = bytearray(macho)
    struct.pack_into('<I', data, 16, 0xFFFF)  # ncmds
    (edge / 'macho_ncmds_huge').write_bytes(bytes(data))

    # Fat header: second slice starts inside the first one.
    data = bytearray(fat)
    first_offset = struct.unpack_from('>I', data, 8 + 8)[0]
    struct.pack_into('>I', data, 8 + 20 + 8, first_offset + 64)
    (edge / 'macho_fat_overlapping_slices').write_bytes(bytes(data))


def main():
    dos()
    pe_variants()
    elf_malformed()
    pe_malformed()
    macho_malformed()


if __name__ == '__main__':
    main()

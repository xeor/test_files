#!/usr/bin/env python3
# edge_case/zip_quine_r.zip: a zip whose only entry, r.zip, decompresses to the zip itself (Russ Cox, "Zip Files All The Way Down").
# Deflate program of 5-byte operations: Lit(n) = stored block with the next n operations as data, Rep(n) = fixed Huffman block copying
# the last n operations. The CRC-32 that has to match the file it sits in is solved as a linear system over GF(2).
import struct
import zlib
from pathlib import Path

out = Path(__file__).resolve().parent.parent / 'edge_case' / 'zip_quine_r.zip'
NAME = b'r.zip'
UNIT = 5
LENGTH_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258]
LENGTH_EXTRA = [0] * 8 + [1] * 4 + [2] * 4 + [3] * 4 + [4] * 4 + [5] * 4 + [0]
DISTANCE_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
                 8193, 12289, 16385, 24577]
DISTANCE_EXTRA = [0, 0, 0, 0] + [n for n in range(1, 14) for _ in (0, 1)]


def length_code(length):
    index = max(i for i, base in enumerate(LENGTH_BASE) if base <= length)
    if length == 258:
        index = 28
    assert length - LENGTH_BASE[index] < 1 << LENGTH_EXTRA[index]
    return 257 + index, LENGTH_EXTRA[index], length - LENGTH_BASE[index]


def distance_code(distance):
    index = max(i for i, base in enumerate(DISTANCE_BASE) if base <= distance)
    return index, DISTANCE_EXTRA[index], distance - DISTANCE_BASE[index]


def symbol_bits(symbol):
    return 7 if 256 <= symbol <= 279 else 8


def copy_bits(length, distance):
    symbol, extra, _ = length_code(length)
    return symbol_bits(symbol) + extra + 5 + distance_code(distance)[1]


def split_copy(total, budget):
    """Lengths summing to total, each copied from distance total, using exactly budget bits of codes."""
    if budget < 0:
        return None

    def search(remaining, left):
        if remaining == 0:
            return [] if left == 0 else None
        for length in range(min(remaining, 258), 2, -1):
            cost = copy_bits(length, total)
            if cost <= left and remaining - length not in (1, 2):
                rest = search(remaining - length, left - cost)
                if rest is not None:
                    return [length] + rest
        return None
    return search(total, budget)


def rep_plan(total):
    """(lengths, empty blocks) for a 40-bit Rep that copies the last total bytes; empty fixed blocks are 10 bits of padding."""
    for empty in range(4):
        lengths = split_copy(total, 30 - 10 * empty)
        if lengths:
            return lengths, empty
    return None


class Bits:
    def __init__(self):
        self.value, self.count = 0, 0

    def write(self, value, count):
        self.value |= value << self.count
        self.count += count

    def huffman(self, code, count):
        self.write(int(f'{code:0{count}b}'[::-1], 2), count)

    def bytes(self):
        return self.value.to_bytes((self.count + 7) // 8, 'little')


def lit(size):
    return b'\0' + struct.pack('<HH', size, size ^ 0xFFFF)


def rep(total, final=False):
    """Fixed Huffman block copying the last total bytes. Not final: exactly 5 bytes (a stored block follows). Final: as short as it gets."""
    bits = Bits()
    if final:
        lengths, empty = [], 0
        while sum(lengths) < total:
            lengths.append(min(258, total - sum(lengths)) if total - sum(lengths) - 258 not in (1, 2) else 255)
    else:
        lengths, empty = rep_plan(total)
    for _ in range(empty):
        bits.write(0, 1)
        bits.write(1, 2)
        bits.huffman(0, 7)
    bits.write(int(final), 1)
    bits.write(1, 2)
    for length in lengths:
        symbol, extra_count, extra = length_code(length)
        bits.huffman(symbol - 256 if symbol <= 279 else symbol - 280 + 0b11000000, symbol_bits(symbol))
        bits.write(extra, extra_count)
        code, extra_count, extra = distance_code(total)
        bits.huffman(code, 5)
        bits.write(extra, extra_count)
    bits.huffman(0, 7)
    assert final or bits.count == 40
    return bits.bytes()


# Program, in operations (Lit payloads in brackets), with P = local header (p+1 = 13 units of 5 bytes with Lit(p+1)), k = 16:
#   Lit(p+1)[P Lit(p+1)]  Rep(p+1)  Lit(1)[Rep(p+1)]  Lit(1)[Lit(1)]  Lit(4)[Rep(p+1) Lit(1) Lit(1) Lit(4)]  Rep(4)
#   Lit(k)[(Rep(4) Lit(k)) x k/2]  Rep(4)  Lit(k)[Rep(end) S]  Rep(end)      S = central directory + end record
# Only Rep(end) may be longer than 5 bytes: it is the last block. Lit(k) payloads are both 5k bytes, so S is sized to fit.
EXTRA_FIELD = struct.pack('<HH', 0xCAFE, 21) + b'test_files zip quine.'
K = 16


def build(crc):
    prefix_size = 30 + len(NAME) + len(EXTRA_FIELD)
    lit_p, lit_k = lit(prefix_size + UNIT), lit(UNIT * K)
    rep_end = rep(UNIT * K, final=True)
    comment = b'test_files zip quine, r.zip contains r.zip'[:UNIT * K - len(rep_end) - 46 - len(NAME) - 22]
    suffix_size = 46 + len(NAME) + 22 + len(comment)
    assert len(rep_end) + suffix_size == UNIT * K
    rep_p, rep_4 = rep(prefix_size + UNIT), rep(4 * UNIT)
    middle = (lit(UNIT) + rep_p + lit(UNIT) + lit(UNIT)
              + lit(4 * UNIT) + rep_p + lit(UNIT) + lit(UNIT) + lit(4 * UNIT) + rep_4
              + lit_k + (rep_4 + lit_k) * (K // 2) + rep_4 + lit_k + rep_end)
    ops_size = UNIT + prefix_size + UNIT + UNIT + len(middle) + suffix_size + len(rep_end)
    file_size = prefix_size + ops_size + suffix_size
    header = struct.pack('<4sHHHHHIIIHH', b'PK\3\4', 20, 0, 8, 0, 0x21, crc, ops_size, file_size, len(NAME), len(EXTRA_FIELD)) + NAME + EXTRA_FIELD
    central = struct.pack('<4sHHHHHHIIIHHHHHII', b'PK\1\2', 20, 20, 0, 8, 0, 0x21, crc, ops_size, file_size, len(NAME), 0, 0, 0, 0, 0, 0) + NAME
    end = struct.pack('<4sHHHHIIH', b'PK\5\6', 0, 0, 1, 1, len(central), prefix_size + ops_size, len(comment)) + comment
    suffix = central + end
    assert len(header) == prefix_size and len(suffix) == suffix_size
    ops = lit_p + header + lit_p + rep_p + middle + suffix + rep_end
    assert len(ops) == ops_size
    return header + ops + suffix


def fixed_point_crc():
    """CRC-32 is affine over GF(2) for a fixed length, so crc32(build(x)) == x is a 32x32 linear system."""
    base = zlib.crc32(build(0))
    columns = [zlib.crc32(build(1 << bit)) ^ base for bit in range(32)]
    rows = [[sum(((columns[bit] >> row) & 1) << bit for bit in range(32)) ^ (1 << row), (base >> row) & 1] for row in range(32)]
    used = set()
    for bit in range(32):
        pivot = next((i for i in range(32) if i not in used and (rows[i][0] >> bit) & 1), None)
        if pivot is None:
            continue
        used.add(pivot)
        for i in range(32):
            if i != pivot and (rows[i][0] >> bit) & 1:
                rows[i][0] ^= rows[pivot][0]
                rows[i][1] ^= rows[pivot][1]
    if any(mask == 0 and value for mask, value in rows):
        raise SystemExit('no CRC fixed point for these parameters')
    return sum(value << (mask.bit_length() - 1) for mask, value in rows if mask)


if __name__ == '__main__':
    crc = fixed_point_crc()
    data = build(crc)
    assert zlib.crc32(data) == crc
    out.write_bytes(data)
    print(f'{out.name}: {len(data)} bytes, crc {crc:08x}')

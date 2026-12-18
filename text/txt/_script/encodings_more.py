#!/usr/bin/env python3
# Legacy and East Asian encodings with matching text, invalid UTF-8, mojibake, awkward strings and Unicode normalisation.
import unicodedata
from pathlib import Path

out = Path(__file__).resolve().parent.parent
edge = out.parent / 'edge_case'

# (file suffix, codec, BOM, text in a language the codec is made for)
ENCODINGS = [
    ('shift_jis', 'shift_jis', b'', 'こんにちは世界。日本語のテキストです。半角ｶﾀｶﾅ\n'),
    ('euc-jp', 'euc_jp', b'', 'こんにちは世界。日本語のテキストです。\n'),
    ('iso-2022-jp', 'iso2022_jp', b'', 'こんにちは世界。日本語のテキストです。\n'),
    ('gb18030', 'gb18030', b'', '你好，世界。简体中文文本。𠀀\n'),
    ('gbk', 'gbk', b'', '你好，世界。简体中文文本。\n'),
    ('big5', 'big5', b'', '你好，世界。繁體中文文本。\n'),
    ('euc-kr', 'euc_kr', b'', '안녕하세요 세계. 한국어 텍스트입니다.\n'),
    ('windows-1252', 'cp1252', b'', '“Smart quotes” – en dash — em dash … €100 ™ œ Ÿ\n'),
    ('windows-1251', 'cp1251', b'', 'Привет, мир. Русский текст.\n'),
    ('koi8-r', 'koi8_r', b'', 'Привет, мир. Русский текст.\n'),
    ('iso-8859-15', 'iso8859_15', b'', 'Blåbærsyltetøy € Œuvre\n'),
    ('iso-8859-7', 'iso8859_7', b'', 'Γειά σου κόσμε. Ελληνικό κείμενο.\n'),
    ('windows-1256', 'cp1256', b'', 'مرحبا بالعالم. نص عربي.\n'),
    ('windows-1255', 'cp1255', b'', 'שלום עולם. טקסט בעברית.\n'),
    ('tis-620', 'tis_620', b'', 'สวัสดีชาวโลก ข้อความภาษาไทย\n'),
    ('mac_roman', 'mac_roman', b'', 'Blåbærsyltetøy, café, naïve, ¿Qué?\n'),
    ('cp437', 'cp437', b'', '┌──────┐\n│ DOS  │ ░▒▓█ ½ ¼\n└──────┘\n'),
    ('ebcdic_cp500', 'cp500', b'', 'EBCDIC text: Hello, World! 0123456789\n'),
    ('utf-7', 'utf_7', b'', 'UTF-7: Blåbærsyltetøy, 你好, +sign\n'),
    ('utf-32le_bom', 'utf_32_le', b'\xff\xfe\x00\x00', 'UTF-32: Blåbærsyltetøy, 你好, 😀\n'),
    ('utf-32be_bom', 'utf_32_be', b'\x00\x00\xfe\xff', 'UTF-32: Blåbærsyltetøy, 你好, 😀\n'),
    ('utf-16le_no_bom', 'utf_16_le', b'', 'UTF-16 without BOM: Blåbærsyltetøy, 你好\n'),
]

for suffix, codec, bom, sample in ENCODINGS:
    data = bom + sample.encode(codec)
    assert (data[len(bom):]).decode(codec) == sample, suffix
    (out / f'encoding_{suffix}.txt').write_bytes(data)


# CESU-8: supplementary characters as two 3-byte surrogates (Java "modified UTF-8" style), invalid as UTF-8
def cesu8(text):
    result = bytearray()
    for char in text:
        if ord(char) > 0xFFFF:
            value = ord(char) - 0x10000
            for surrogate in (0xD800 + (value >> 10), 0xDC00 + (value & 0x3FF)):
                result += bytes([0xE0 | surrogate >> 12, 0x80 | (surrogate >> 6) & 0x3F, 0x80 | surrogate & 0x3F])
        else:
            result += char.encode()
    return bytes(result)


(edge / 'utf8_cesu8_surrogate_pairs.txt').write_bytes(cesu8('CESU-8 emoji: 😀\n'))

# Invalid UTF-8, one case per line
invalid = [
    (b'lone continuation byte: ', b'\x80'),
    (b'truncated 2-byte sequence: ', b'\xc3'),
    (b'truncated 4-byte sequence: ', b'\xf0\x9f\x98'),
    (b'overlong slash (/ as 2 bytes): ', b'\xc0\xaf'),
    (b'overlong NUL (Java modified UTF-8): ', b'\xc0\x80'),
    (b'UTF-16 surrogate encoded (U+D800): ', b'\xed\xa0\x80'),
    (b'above U+10FFFF: ', b'\xf4\x90\x80\x80'),
    (b'invalid bytes FE FF: ', b'\xfe\xff'),
    (b'Latin-1 byte in UTF-8 text: caf', b'\xe9'),
]
(edge / 'utf8_invalid_sequences.txt').write_bytes(b''.join(label + bad + b'\n' for label, bad in invalid))

# Mojibake: UTF-8 read as Windows-1252 and saved again as UTF-8, once and twice
original = 'Blåbærsyltetøy, café, naïve, “quotes”, €\n'
once = original.encode('utf-8').decode('cp1252', errors='replace')
twice = once.encode('utf-8').decode('cp1252', errors='replace')
(edge / 'mojibake_utf8_as_cp1252.txt').write_text(f'original: {original}once:     {once}twice:    {twice}')

# NFC vs NFD: the same visible words in both normal forms
words = ['Blåbærsyltetøy', 'café', 'naïve', 'Åse', 'Ñandú', 'Ελληνικά', '한국어', 'ﬁ ligature', '\u212b angstrom sign']
lines = []
for word in words:
    word = word.replace('Å (U+212B', 'Å (U+212B')
    for form in ('source', 'NFC', 'NFD', 'NFKC', 'NFKD'):
        value = word if form == 'source' else unicodedata.normalize(form, word)
        lines.append(f'{form}\t{value}\t{" ".join(f"U+{ord(c):04X}" for c in value)}')
(edge / 'unicode_normalization_nfc_nfd_nfkc_nfkd.txt').write_text('\n'.join(lines) + '\n')

# Zalgo text (stacked combining marks) and a long word without break opportunities
marks = [chr(c) for c in range(0x0300, 0x036F)]
zalgo = ''.join(ch + ''.join(marks[(i * 7 + j) % len(marks)] for j in range(20)) for i, ch in enumerate('Test Files zalgo'))
(edge / 'zalgo_combining_marks.txt').write_text(zalgo + '\n')
(edge / 'long_word_10k_no_break.txt').write_text('Pneumonoultramicroscopicsilicovolcanoconiosis' * 222 + '\n')

# Awkward strings, one per line (blank lines and lines with only whitespace are part of the test)
NAUGHTY = [
    '# Reserved words and values', 'undefined', 'null', 'NULL', 'None', 'nil', 'NaN', 'Infinity', '-Infinity', 'true', 'False',
    'then', 'constructor', '__proto__', 'hasOwnProperty', 'toString',
    '# Numbers', '0', '-0', '0.0', '00', '1e309', '-1e309', '9007199254740993', '0x1F', '1_000', '١٢٣', '½', '1,5', '1.000.000,00',
    '# Whitespace', '', ' ', '\t', ' ', ' ', ' ', '​', '　', '﻿', ' leading and trailing ',
    '# Unicode', 'Ω≈ç√∫˜µ≤≥÷', '田中さんにあげて下さい', '사회과학원 어학연구소', 'Ⱥ', 'ȾȾȾ', '😀 👨‍👩‍👧 🏳️‍🌈 🇳🇴',
    'ثم نفس سقطت وبالتحديد', 'בְּרֵאשִׁית', '‮txt.exe', 'à́̂̃̄', 'ﷺ', '𝕋𝕖𝕤𝕥', 'ᴛᴇsᴛ', 'Ｔｅｓｔ',
    'İstanbul ı I i', 'ß SS ẞ', 'Σίσυφος σ ς', 'ǅ', '\U000e0041\U000e0042 tag characters',
    '# Control characters', 'NUL:\x00:end', 'BEL:\x07', 'ESC:\x1b[31mred\x1b[0m', 'DEL:\x7f', 'C1:\x85\x9b',
    '# Injection (harmless)', '<script>alert(1)</script>', '"><img src=x onerror=alert(1)>', "' OR '1'='1", "'; DROP TABLE test;--",
    '{{7*7}}', '${7*7}', '<%= 7*7 %>', '${jndi:ldap://example.invalid/a}', '%s%s%s%n', '../../../../etc/passwd', '..\\..\\windows\\win.ini',
    '$(echo test_files)', '`echo test_files`', '; echo test_files', '| echo test_files', 'test\r\nSet-Cookie: injected=1',
    '=1+1', '@SUM(1)', 'javascript:alert(1)', 'file:///etc/passwd', '\\\\example.invalid\\share',
    '# Lengths', 'a' * 255, 'a' * 256, '😀' * 64,
]
(edge / 'naughty_strings.txt').write_text('\n'.join(NAUGHTY) + '\n', newline='\n')

#!/usr/bin/env python3
from pathlib import Path

out = Path(__file__).resolve().parent.parent
lines = ['line 1', 'line 2', 'line 3']
latin = 'Blåbærsyltetøy, ÆØÅ æøå, Grüße, café, naïve, 25 °C, ½\n'
unicode_samples = [
    'emoji: \U0001F600 \U0001F44D\U0001F3FD',
    'zwj: \U0001F468\u200d\U0001F469\u200d\U0001F467\u200d\U0001F466',
    'flag: \U0001F1F3\U0001F1F4',
    'keycap: 1\ufe0f\u20e3',
    'combining: e\u0301 vs é',
    'zero width space: a\u200bb',
    'rtl arabic: مرحبا hello',
    'rtl hebrew: שלום hello',
    'rtl override: \u202etxt.exe\u202c',
]


def write(name, data):
    (out / name).write_bytes(data)


write('line_endings_lf.txt', ''.join(f'{line}\n' for line in lines).encode())
write('line_endings_crlf.txt', ''.join(f'{line}\r\n' for line in lines).encode())
write('line_endings_cr.txt', ''.join(f'{line}\r' for line in lines).encode())
write('line_endings_mixed.txt', f'{lines[0]}\n{lines[1]}\r\n{lines[2]}\r'.encode())
write('no_final_newline.txt', '\n'.join(lines).encode())

write('encoding_utf-8.txt', latin.encode('utf-8'))
write('encoding_utf-8_bom.txt', latin.encode('utf-8-sig'))
write('encoding_utf-16le_bom.txt', b'\xff\xfe' + latin.encode('utf-16-le'))
write('encoding_utf-16be_bom.txt', b'\xfe\xff' + latin.encode('utf-16-be'))
write('encoding_latin-1.txt', latin.encode('latin-1'))

write('unicode_emoji_zwj_rtl.txt', ''.join(f'{s}\n' for s in unicode_samples).encode())

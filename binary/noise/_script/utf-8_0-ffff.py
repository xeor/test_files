#!/usr/bin/env python3
from pathlib import Path

out = Path(__file__).resolve().parent.parent
chars = ''.join(chr(i) for i in range(0x10000))
valid = ''.join(c for c in chars if not 0xD800 <= ord(c) <= 0xDFFF)
# Python 2 (narrow build) generated this file: it joined the adjacent pair U+DBFF U+DC00 into U+10FC00
with_surrogates = chars[:0xFFFF].replace(chr(0xDBFF) + chr(0xDC00), chr(0x10FC00))

(out / 'utf-8_0-ffff').write_bytes(valid.encode('utf-8'))
(out / 'utf-8_0-fffe_with_surrogates').write_bytes(with_surrogates.encode('utf-8', 'surrogatepass'))

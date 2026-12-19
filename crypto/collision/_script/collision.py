#!/usr/bin/env python3
# prefix <out>: shell prefix for md5_fastcoll. split <a> <b>: name the pair by the bit the script tests, check the hashes.
# fastcoll pads the prefix with zeros to 64 bytes; the two collision blocks differ in the top bit of byte 19.
import hashlib
import sys
from pathlib import Path

out = Path(__file__).resolve().parent.parent
TEMPLATE = '''#!/bin/sh
# test-files MD5 collision pair (md5_collision_good.sh / md5_collision_evil.sh): same MD5, one bit differs at offset {offset}
b=$(dd if="$0" bs=1 skip={offset} count=1 2>/dev/null | od -An -tu1)
if [ "$b" -lt 128 ]; then echo test-files-collision-good; else echo test-files-collision-evil; fi
exit 0
'''


def prefix():
    offset = -(-len(TEMPLATE.format(offset=999)) // 64) * 64 + 19  # no leading zeros: BSD dd would read octal
    assert 100 <= offset <= 999
    return TEMPLATE.format(offset=offset).encode()


def main():
    if sys.argv[1] == 'prefix':
        Path(sys.argv[2]).write_bytes(prefix())
        return
    a, b = (Path(p).read_bytes() for p in sys.argv[2:4])
    assert hashlib.md5(a).digest() == hashlib.md5(b).digest() and a != b
    offset = -(-len(prefix()) // 64) * 64 + 19
    good, evil = (a, b) if a[offset] < 128 else (b, a)
    assert evil[offset] >= 128 and a.startswith(prefix())
    (out / 'md5_collision_good.sh').write_bytes(good)
    (out / 'md5_collision_evil.sh').write_bytes(evil)


if __name__ == '__main__':
    main()

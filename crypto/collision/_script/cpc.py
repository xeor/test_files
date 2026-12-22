#!/usr/bin/env python3
# prefix <dir>: write the two chosen prefixes for hashclash cpc.sh. split <a.coll> <b.coll>: check and write md5_cpc_{a,b}.sh.
# Both scripts exit before the zero padding and the near-collision blocks cpc.sh appends.
import hashlib
import sys
from pathlib import Path

out = Path(__file__).resolve().parent.parent
HEADER = '#!/bin/sh\n# test-files MD5 chosen-prefix collision (hashclash cpc.sh): md5_cpc_a.sh and md5_cpc_b.sh start differently, same MD5\n'
PREFIXES = {
    'a': HEADER + 'echo "test-files-cpc-a: Alice pays Bob 10 NOK"\nexit 0\n',
    'b': HEADER + 'echo "test-files-cpc-b: Alice pays Mallory 10000 NOK, signed by the same MD5"\nexit 0\n',
}


def main():
    if sys.argv[1] == 'prefix':
        for name, text in PREFIXES.items():
            Path(sys.argv[2], f'prefix_{name}').write_bytes(text.encode())
        return
    a, b = (Path(p).read_bytes() for p in sys.argv[2:4])
    assert a != b and hashlib.md5(a).digest() == hashlib.md5(b).digest()
    assert a.startswith(PREFIXES['a'].encode()) and b.startswith(PREFIXES['b'].encode())
    (out / 'md5_cpc_a.sh').write_bytes(a)
    (out / 'md5_cpc_b.sh').write_bytes(b)


if __name__ == '__main__':
    main()

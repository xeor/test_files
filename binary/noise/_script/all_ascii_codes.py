#!/usr/bin/env python3
from pathlib import Path

(Path(__file__).resolve().parent.parent / 'all_ascii_codes').write_bytes(bytes(range(256)))

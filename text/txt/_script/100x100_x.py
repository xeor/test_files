#!/usr/bin/env python3
from pathlib import Path

(Path(__file__).resolve().parent.parent / '100x100_x.txt').write_text('\n'.join(['x' * 100] * 100))

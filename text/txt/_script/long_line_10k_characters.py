#!/usr/bin/env python3
from pathlib import Path

(Path(__file__).resolve().parent.parent / 'long_line_10k_characters.txt').write_text('x' * 10000)

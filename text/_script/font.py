# Shared by the text/_script generators: DejaVu Sans (Bitstream Vera licence, redistributable) from matplotlib, subset.
import io
from pathlib import Path

import matplotlib
from fontTools import subset
from fontTools.ttLib import TTFont

DEJAVU = Path(matplotlib.get_data_path()) / 'fonts' / 'ttf' / 'DejaVuSans.ttf'


def dejavu_subset(text):
    font = TTFont(DEJAVU)
    options = subset.Options()
    options.name_IDs = ['*']
    options.notdef_outline = True
    options.hinting = False
    options.drop_tables += ['FFTM']
    subsetter = subset.Subsetter(options)
    subsetter.populate(text=''.join(sorted(set(text + ' '))))
    subsetter.subset(font)
    out = io.BytesIO()
    font.save(out)
    return out.getvalue()

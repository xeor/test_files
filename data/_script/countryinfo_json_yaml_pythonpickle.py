#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pyyaml"]
# ///
import json
import pickle
from pathlib import Path

import yaml

out = Path(__file__).resolve().parent.parent

# The data is based on the top 5 countries by population
data = {
    'china': {
        'population': 135404000,
        'data_age': '2012-12-31',
        'languages': ['chinese', 'mongolian', 'tibetan', 'uyghur', 'zhuang'],
    },
    'india': {
        'population': 1210569573,
        'data_age': '2011-03-01',
        'languages': ['hindi', 'english'],
    },
    'usa': {
        'population': 316116000,
        'data_age': '2013-06-25',
        'languages': ['english',],
    },
    'indonesia': {
        'population': 237641326,
        'data_age': '2010-05-01',
        'languages': ['indonesian',],
    },
    'brazil': {
        'population': 193946886,
        'data_age': '2012-07-01',
        'languages': ['portuguese',],
    },
}

(out / 'countryinfo.json').write_text(json.dumps(data))
(out / 'countryinfo.yaml').write_text(yaml.dump(data))
(out / 'countryinfo.python_pickle').write_bytes(pickle.dumps(data))

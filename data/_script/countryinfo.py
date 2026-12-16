#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pyyaml"]
# ///
import configparser
import csv
import io
import json
import pickle
import xml.etree.ElementTree as ET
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

with (out / 'countryinfo.csv').open('w', newline='') as fp:
    writer = csv.writer(fp)
    writer.writerow(['country', 'population', 'data_age', 'languages'])
    for country, info in data.items():
        writer.writerow([country, info['population'], info['data_age'], ';'.join(info['languages'])])

root = ET.Element('countries')
for country, info in data.items():
    el = ET.SubElement(root, 'country', name=country, population=str(info['population']), data_age=info['data_age'])
    for language in info['languages']:
        ET.SubElement(el, 'language').text = language
ET.indent(root)
ET.ElementTree(root).write(out / 'countryinfo.xml', encoding='utf-8', xml_declaration=True)

toml = ''
for country, info in data.items():
    languages = ', '.join(f'"{language}"' for language in info['languages'])
    toml += f'[{country}]\npopulation = {info["population"]}\ndata_age = {info["data_age"]}\nlanguages = [{languages}]\n\n'
(out / 'countryinfo.toml').write_text(toml.rstrip() + '\n')

ini = configparser.ConfigParser()
for country, info in data.items():
    ini[country] = {'population': str(info['population']), 'data_age': info['data_age'], 'languages': ','.join(info['languages'])}
buf = io.StringIO()
ini.write(buf)
(out / 'countryinfo.ini').write_text(buf.getvalue())

# Invalid on purpose: trailing comma, single quotes
(out / 'countryinfo_invalid.json').write_text(json.dumps(data, indent=2)[:-2] + ',\n  \'extra\': 1,\n}\n')
# Invalid on purpose: tab indentation, unclosed flow sequence
(out / 'countryinfo_invalid.yaml').write_text(yaml.dump(data).replace('  data_age', '\tdata_age', 1) + 'extra: [1, 2\n')

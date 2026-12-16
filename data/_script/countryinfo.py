#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pyyaml", "msgpack", "pyarrow"]
# ///
import configparser
import csv
import io
import json
import pickle
import sqlite3
import xml.etree.ElementTree as ET
from pathlib import Path

import msgpack
import pyarrow as pa
import pyarrow.parquet as pq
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

rows = [{'country': country, **info} for country, info in data.items()]
(out / 'countryinfo.ndjson').write_text(''.join(json.dumps(row) + '\n' for row in rows))
(out / 'countryinfo.msgpack').write_bytes(msgpack.packb(data))
pq.write_table(pa.Table.from_pylist(rows), out / 'countryinfo.parquet')

sqlite_path = out / 'countryinfo.sqlite'
sqlite_path.unlink(missing_ok=True)
with sqlite3.connect(sqlite_path) as db:
    db.execute('CREATE TABLE country (name TEXT PRIMARY KEY, population INTEGER NOT NULL, data_age TEXT NOT NULL)')
    db.execute('CREATE TABLE language (country TEXT NOT NULL REFERENCES country(name), name TEXT NOT NULL)')
    db.executemany('INSERT INTO country VALUES (?, ?, ?)', [(r['country'], r['population'], r['data_age']) for r in rows])
    db.executemany('INSERT INTO language VALUES (?, ?)', [(r['country'], language) for r in rows for language in r['languages']])
db.close()

edge = out / 'edge_case'
edge.mkdir(exist_ok=True)
depth = 10000
(edge / 'json_nested_10000_levels.json').write_text('[' * depth + ']' * depth + '\n')
(edge / 'json_nested_10000_levels_objects.json').write_text('{"a":' * depth + 'null' + '}' * depth + '\n')
(edge / 'json_duplicate_keys.json').write_text('{"key": "first", "key": "second"}\n')
(edge / 'json_big_numbers.json').write_text(
    '{\n'
    '  "int64_max_plus_1": 9223372036854775808,\n'
    '  "uint64_max_plus_1": 18446744073709551616,\n'
    '  "float64_unsafe_int": 9007199254740993,\n'
    '  "many_digits": 123456789012345678901234567890123456789012345678901234567890,\n'
    '  "float_overflow": 1e400,\n'
    '  "float_underflow": 1e-400,\n'
    '  "negative_zero": -0.0,\n'
    '  "precision": 0.1000000000000000055511151231257827\n'
    '}\n'
)
(edge / 'json_unicode_escapes.json').write_text(
    '{"lone_surrogate": "\\ud800", "pair": "\\ud83d\\ude00", "nul": "a\\u0000b", "bom_key\\ufeff": 1}\n'
)
(edge / 'yaml_norway_problem.yaml').write_text('countries: [NO, SE, DK]\nversion: 1.10\nport: 22:22\noctal: 0755\nanswer: yes\n')

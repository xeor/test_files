#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["pyyaml", "ruamel.yaml", "orjson", "lxml", "pyarrow"]
# ///
# Parser edge cases in data/edge_case/ with what each parser does in expected.json:
# YAML (anchors, merge keys, multi-document, tabs, duplicate keys), TOML, INI, JSON (BOM, comments, trailing commas,
# NaN), XML (namespaces, DTD defaults, XSD valid/invalid, XSLT and hostile XSLT), Parquet (nested, every codec,
# encrypted, broken footers), SQLite (broken headers, schema with triggers and hostile views), CSV in 10 dialects.
import base64
import configparser
import csv
import io
import json
import sqlite3
import tomllib
from pathlib import Path

import orjson
import pyarrow as pa
import pyarrow.parquet as pq
import pyarrow.parquet.encryption as pe
import yaml
from lxml import etree
from ruamel.yaml import YAML
from ruamel.yaml.constructor import DuplicateKeyError
from ruamel.yaml.error import YAMLError as RuamelYAMLError

data_dir = Path(__file__).resolve().parent.parent
edge = data_dir / 'edge_case'
countries = json.loads((data_dir / 'countryinfo.json').read_text())
expected = {}


def outcome(fn):
    try:
        return {'ok': fn()}
    except (ValueError, TypeError, KeyError, yaml.YAMLError, RuamelYAMLError, DuplicateKeyError, tomllib.TOMLDecodeError,
            configparser.Error, orjson.JSONDecodeError, csv.Error) as e:
        message = str(e).replace(f'{data_dir.parent}/', '').splitlines()[0]
        return {'error': f'{type(e).__name__}: {message[:200]}'}


def jsonable(value):
    if isinstance(value, float) and (value != value or value in (float('inf'), float('-inf'))):
        return repr(value)
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


### YAML

YAML_FILES = {
    'yaml_anchors_merge_keys.yaml': (
        'defaults: &defaults\n  data_age: 2013-06-24\n  languages: [english]\n'
        'usa:\n  <<: *defaults\n  population: 316116000\n'
        'uk:\n  <<: *defaults\n  population: 63181775\n  languages: [english, welsh]\n'
        'alias_of_scalar: &n 5\nreuse: *n\n'
    ),
    'yaml_multi_document.yaml': '---\ncountry: china\n...\n---\ncountry: india\n---\n# empty document follows\n---\n',
    'yaml_tab_indentation.yaml': 'china:\n\tpopulation: 135404000\n',
    'yaml_duplicate_keys.yaml': 'country: china\npopulation: 1\npopulation: 2\n',
    'yaml_1.1_vs_1.2_scalars.yaml': 'on: off\nsexagesimal: 1:20\noctal_11: 0o17\noctal_12_style: 017\nnull_tilde: ~\nfloat_dot: .5\n',
}


def yaml_cases():
    for name, text in YAML_FILES.items():
        (edge / name).write_text(text)
        ruamel = YAML(typ='safe', pure=True)
        expected[name] = {
            'pyyaml_safe_load_all (YAML 1.1)': outcome(lambda: jsonable(list(yaml.safe_load_all(text)))),
            'ruamel.yaml safe (YAML 1.2)': outcome(lambda: jsonable(list(ruamel.load_all(text)))),
        }


### TOML and INI

TOML_FILES = {
    'toml_valid_edge_cases.toml': (
        '# every value kind once\n'
        'bare-key = 1\n"quoted key" = 2\n"ünïcödé" = 3\n'
        'hex = 0xDEAD_BEEF\noct = 0o755\nbin = 0b1101\nunderscore = 1_000_000\n'
        'inf = inf\nnan = -nan\nexp = 6.626e-34\n'
        'offset_datetime = 2013-06-24T12:00:00.123+02:00\nlocal_datetime = 2013-06-24T12:00:00\nlocal_date = 2013-06-24\nlocal_time = 12:00:00\n'
        'multiline = """\\\n  first \\\n  second"""\nliteral = \'C:\\Users\\no\\escape\'\n'
        'dotted.a.b = "dotted keys"\ninline = { x = 1, y = { z = 2 } }\n'
        '[[country]]\nname = "china"\n[[country]]\nname = "india"\n'
    ),
    'toml_duplicate_key.toml': 'population = 1\npopulation = 2\n',
    'toml_table_redefined.toml': '[china]\npopulation = 1\n[china]\ndata_age = 2012-12-31\n',
    'toml_dotted_key_extends_inline_table.toml': 'china = { population = 1 }\nchina.data_age = 2012-12-31\n',
    'toml_mixed_array_types.toml': 'values = [1, "two", 3.0, [4], { five = 5 }]\n',
}

INI_TEXT = (
    '\ufeff; comment\n# also a comment\n'
    '[DEFAULT]\nbase = /srv\n'
    '[China]\npopulation = 135404000 ; inline comment?\npath = %(base)s/china\nlanguages = chinese\n    mongolian\n    tibetan\n'
    'KEY = upper\nkey = lower\nflag\n'
    '[china]\nsection_case = differs from [China]\n'
    '[China]\nduplicate_section = true\n'
)


def toml_ini_cases():
    for name, text in TOML_FILES.items():
        (edge / name).write_text(text)
        expected[name] = {'tomllib': outcome(lambda: jsonable(tomllib.loads(text)))}
    (edge / 'ini_edge_cases.ini').write_text(INI_TEXT, encoding='utf-8')

    def read(strict, interpolation, encoding):
        parser = configparser.ConfigParser(strict=strict, allow_no_value=True, interpolation=interpolation,
                                           inline_comment_prefixes=None)
        parser.read(edge / 'ini_edge_cases.ini', encoding=encoding)
        return {s: dict(parser[s]) for s in parser.sections()}

    expected['ini_edge_cases.ini'] = {
        'configparser strict (default)': outcome(lambda: read(True, configparser.BasicInterpolation(), 'utf-8')),
        'configparser strict, utf-8-sig': outcome(lambda: read(True, configparser.BasicInterpolation(), 'utf-8-sig')),
        'configparser strict=False, utf-8-sig': outcome(lambda: read(False, configparser.BasicInterpolation(), 'utf-8-sig')),
        'note': 'BOM, duplicate [China], keys are case-folded (KEY/key collide), continuation lines, %(base)s interpolation, no-value key',
    }


### JSON

JSON_FILES = {
    'json_utf8_bom.json': '\ufeff{"country": "china"}\n',
    'json_comments.json': '{\n  // line comment\n  "country": "china" /* block */\n}\n',
    'json_trailing_commas.json': '{"languages": ["hindi", "english",],}\n',
    'json_nan_infinity.json': '{"nan": NaN, "inf": Infinity, "ninf": -Infinity}\n',
    'json_leading_zero_and_plus.json': '{"a": 0123, "b": +1, "c": .5, "d": 1.}\n',
    'json_single_quotes.json': "{'country': 'china'}\n",
    'json_top_level_scalar.json': '"just a string"\n',
    'json_trailing_garbage.json': '{"country": "china"} {"country": "india"}\n',
    'json_control_char_in_string.json': '{"tab": "a\tb"}\n',
    'json_utf16le_bom.json': None,
}


def json_cases():
    for name, text in JSON_FILES.items():
        path = edge / name
        if text is None:
            path.write_bytes('{"country": "china"}\n'.encode('utf-16'))
        else:
            path.write_text(text)
        raw = path.read_bytes()
        expected[name] = {
            'python json.loads(bytes)': outcome(lambda: jsonable(json.loads(raw))),
            'python json.loads(str utf-8)': outcome(lambda: jsonable(json.loads(raw.decode('utf-8')))),
            'orjson': outcome(lambda: jsonable(orjson.loads(raw))),
        }


### XML

XML_NS = '''<?xml version="1.0" encoding="UTF-8"?>
<c:countries xmlns:c="https://test-files.example/ns/country" xmlns="https://test-files.example/ns/default">
  <c:country name="china"><population>135404000</population></c:country>
  <c:country xmlns:c="https://test-files.example/ns/OTHER" name="india"><population>1210569573</population></c:country>
  <country xmlns="" name="usa"><population>316116000</population></country>
</c:countries>
'''
XML_DTD = '''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE countries [
  <!ELEMENT countries (country+)>
  <!ELEMENT country EMPTY>
  <!ATTLIST countries note CDATA #IMPLIED>
  <!ATTLIST country name CDATA #REQUIRED continent CDATA "asia" id ID #IMPLIED>
  <!ENTITY note "defined in the internal subset">
]>
<countries note="&note;">
  <country name="china" id="cn"/>
  <country name="usa" continent="america" id="us"/>
</countries>
'''
XSD = '''<?xml version="1.0" encoding="UTF-8"?>
<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" elementFormDefault="qualified">
  <xs:element name="countries">
    <xs:complexType>
      <xs:sequence>
        <xs:element name="country" maxOccurs="unbounded">
          <xs:complexType>
            <xs:sequence>
              <xs:element name="population" type="xs:positiveInteger"/>
              <xs:element name="data_age" type="xs:date"/>
              <xs:element name="language" type="xs:string" maxOccurs="unbounded"/>
            </xs:sequence>
            <xs:attribute name="name" type="xs:string" use="required"/>
          </xs:complexType>
        </xs:element>
      </xs:sequence>
    </xs:complexType>
  </xs:element>
</xs:schema>
'''


def countries_xml(population_override=None):
    rows = []
    for name, info in countries.items():
        population = population_override if population_override is not None and name == 'usa' else info['population']
        langs = ''.join(f'<language>{lang}</language>' for lang in info['languages'])
        rows.append(f'  <country name="{name}"><population>{population}</population><data_age>{info["data_age"]}</data_age>{langs}</country>')
    return '<?xml version="1.0" encoding="UTF-8"?>\n<countries>\n' + '\n'.join(rows) + '\n</countries>\n'


XSLT = '''<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="text"/>
  <xsl:template match="/countries">
    <xsl:for-each select="country">
      <xsl:sort select="population" data-type="number" order="descending"/>
      <xsl:value-of select="@name"/><xsl:text>&#9;</xsl:text><xsl:value-of select="population"/><xsl:text>&#10;</xsl:text>
    </xsl:for-each>
  </xsl:template>
</xsl:stylesheet>
'''
HOSTILE_XSLT = {
    'xslt_document_reads_local_file.xsl': ('libxslt, Saxon, Xalan, .NET: reads /etc/passwd unless document() is disabled', '''<?xml version="1.0"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="/"><leak><xsl:copy-of select="document('/etc/passwd')"/></leak></xsl:template>
</xsl:stylesheet>
'''),
    'xslt_xalan_java_runtime_exec_echo.xsl': ('Xalan-J with extensions enabled: runs echo', '''<?xml version="1.0"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
    xmlns:rt="http://xml.apache.org/xalan/java/java.lang.Runtime" exclude-result-prefixes="rt">
  <xsl:template match="/"><xsl:value-of select="rt:exec(rt:getRuntime(), 'echo test_files xslt code execution')"/></xsl:template>
</xsl:stylesheet>
'''),
    'xslt_saxon_java_extension_exec_echo.xsl': ('Saxon PE/EE (reflexive Java calls): runs echo', '''<?xml version="1.0"?>
<xsl:stylesheet version="2.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
    xmlns:rt="java:java.lang.Runtime" exclude-result-prefixes="rt">
  <xsl:template match="/"><xsl:value-of select="rt:exec(rt:getRuntime(), 'echo test_files xslt code execution')"/></xsl:template>
</xsl:stylesheet>
'''),
    'xslt_php_function_system_echo.xsl': ('PHP XSLTProcessor with registerPHPFunctions(): runs echo', '''<?xml version="1.0"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" xmlns:php="http://php.net/xsl">
  <xsl:template match="/"><xsl:value-of select="php:function('system', 'echo test_files xslt code execution')"/></xsl:template>
</xsl:stylesheet>
'''),
    'xslt_msxsl_script_echo.xsl': ('.NET XslCompiledTransform with EnableScript: runs echo', '''<?xml version="1.0"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
    xmlns:msxsl="urn:schemas-microsoft-com:xslt" xmlns:user="urn:test-files" exclude-result-prefixes="msxsl user">
  <msxsl:script language="C#" implements-prefix="user"><![CDATA[
    public string run() { return System.Diagnostics.Process.Start("echo", "test_files xslt code execution").Id.ToString(); }
  ]]></msxsl:script>
  <xsl:template match="/"><xsl:value-of select="user:run()"/></xsl:template>
</xsl:stylesheet>
'''),
    'xslt_exsl_document_writes_file.xsl': ('libxslt (EXSLT) and XSLT 2 result-document: writes test_files_xslt_written.txt next to the output', '''<?xml version="1.0"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
    xmlns:exsl="http://exslt.org/common" extension-element-prefixes="exsl">
  <xsl:template match="/">
    <exsl:document href="test_files_xslt_written.txt" method="text">test_files xslt file write</exsl:document>
  </xsl:template>
</xsl:stylesheet>
'''),
}


def xml_cases():
    (edge / 'xml_namespaces_redeclared_prefix.xml').write_text(XML_NS)
    doc = etree.fromstring(XML_NS.encode())
    expected['xml_namespaces_redeclared_prefix.xml'] = {
        'lxml element names': [el.tag for el in doc.iter() if el.tag.endswith('country')],
        'note': 'the same prefix c: means two namespaces; the third country is in no namespace',
    }
    (edge / 'xml_dtd_default_attributes.xml').write_text(XML_DTD)
    with_dtd = etree.fromstring(XML_DTD.encode(), etree.XMLParser(attribute_defaults=True, dtd_validation=True, load_dtd=True))
    without = etree.fromstring(XML_DTD.encode(), etree.XMLParser(resolve_entities=False))
    expected['xml_dtd_default_attributes.xml'] = {
        'lxml with DTD defaults': [dict(c.attrib) for c in with_dtd],
        'lxml without DTD processing': [dict(c.attrib) for c in without],
        'note': 'continent="asia" exists only for parsers that apply the DTD',
    }
    (edge / 'countryinfo.xsd').write_text(XSD)
    schema = etree.XMLSchema(etree.fromstring(XSD.encode()))
    for name, text in (('xml_xsd_valid.xml', countries_xml()), ('xml_xsd_invalid_negative_population.xml', countries_xml(-1))):
        (edge / name).write_text(text)
        valid = schema.validate(etree.fromstring(text.encode()))
        expected[name] = {'xsd countryinfo.xsd': 'valid' if valid else str(schema.error_log.last_error)}
    assert expected['xml_xsd_valid.xml']['xsd countryinfo.xsd'] == 'valid'
    (edge / 'countryinfo_to_tsv.xsl').write_text(XSLT)
    result = str(etree.XSLT(etree.fromstring(XSLT.encode()))(etree.fromstring(countries_xml().encode())))
    expected['countryinfo_to_tsv.xsl'] = {'input': 'xml_xsd_valid.xml', 'lxml output': result}
    for name, (note, text) in HOSTILE_XSLT.items():
        (edge / name).write_text(text)
        etree.fromstring(text.encode())
        expected[name] = {'effect': note, 'input': 'any XML, e.g. xml_xsd_valid.xml'}


### Parquet

class FakeKms(pe.KmsClient):
    """Wraps keys with a fixed XOR: enough for pyarrow's KMS interface, worthless as a KMS."""

    def __init__(self, keys):
        pe.KmsClient.__init__(self)
        self.keys = keys

    def wrap_key(self, key_bytes, master_key_identifier):
        mask = self.keys[master_key_identifier]
        return base64.b64encode(bytes(a ^ b for a, b in zip(key_bytes, mask))).decode()

    def unwrap_key(self, wrapped_key, master_key_identifier):
        mask = self.keys[master_key_identifier]
        return bytes(a ^ b for a, b in zip(base64.b64decode(wrapped_key), mask))


def parquet_cases():
    table = pa.table({
        'country': list(countries),
        'population': pa.array([i['population'] for i in countries.values()], pa.int64()),
        'languages': pa.array([i['languages'] for i in countries.values()], pa.list_(pa.string())),
        'info': pa.array([{'data_age': i['data_age'], 'n_languages': len(i['languages'])} for i in countries.values()]),
        'tags': pa.array([[('source', 'countryinfo'), ('rank', str(r))] for r in range(1, 6)], pa.map_(pa.string(), pa.string())),
    })
    pq.write_table(table, edge / 'parquet_nested_list_struct_map.parquet')
    assert pq.read_table(edge / 'parquet_nested_list_struct_map.parquet').equals(table)
    codecs = {}
    for codec in ('NONE', 'SNAPPY', 'GZIP', 'BROTLI', 'ZSTD', 'LZ4'):
        path = edge / f'parquet_codec_{codec.lower()}.parquet'
        pq.write_table(table, path, compression=codec)
        codecs[path.name] = pq.ParquetFile(path).metadata.row_group(0).column(0).compression
    expected['parquet_codec_*.parquet'] = {'pyarrow column compression': codecs}

    keys = {'footer_key': b'0123456789012345', 'column_key': b'1234567890123450'}
    factory = pe.CryptoFactory(lambda _config: FakeKms(keys))
    kms_config = pe.KmsConnectionConfig()
    encryption = pe.EncryptionConfiguration(footer_key='footer_key', column_keys={'column_key': ['population']},
                                            encryption_algorithm='AES_GCM_V1', double_wrapping=False, plaintext_footer=False)
    path = edge / 'parquet_encrypted_footer_and_column.parquet'
    with pq.ParquetWriter(path, table.schema, encryption_properties=factory.file_encryption_properties(kms_config, encryption)) as w:
        w.write_table(table)
    decryption = factory.file_decryption_properties(kms_config, pe.DecryptionConfiguration())
    assert pq.read_table(path, decryption_properties=decryption).equals(table)
    assert path.read_bytes()[-4:] == b'PARE'
    expected[path.name] = {
        'magic': 'PARE (encrypted footer)', 'algorithm': 'AES_GCM_V1', 'encrypted columns': ['population'],
        'key material': 'stored in the file metadata, wrapped by XOR with footer_key=0123456789012345 / column_key=1234567890123450 (FakeKms in the script)',
    }

    good = (edge / 'parquet_codec_snappy.parquet').read_bytes()
    footer_len = int.from_bytes(good[-8:-4], 'little')
    broken = {
        'parquet_broken_bad_trailing_magic.parquet': good[:-4] + b'PAR0',
        'parquet_broken_footer_length_too_large.parquet': good[:-8] + (len(good) * 2).to_bytes(4, 'little') + b'PAR1',
        'parquet_broken_truncated_footer.parquet': good[:-8 - footer_len // 2] + good[-8:],
        'parquet_broken_no_footer.parquet': good[:len(good) // 2],
    }
    for name, payload in broken.items():
        (edge / name).write_bytes(payload)
        expected[name] = {'pyarrow': outcome(lambda: pq.read_table(edge / name).num_rows)}
        if 'ok' in expected[name]['pyarrow']:
            raise SystemExit(f'{name} still reads')


### SQLite

def sqlite_cases():
    base = edge / 'sqlite_valid_base.tmp'
    base.unlink(missing_ok=True)
    con = sqlite3.connect(base)
    con.execute('CREATE TABLE countryinfo (country TEXT PRIMARY KEY, population INTEGER)')
    con.executemany('INSERT INTO countryinfo VALUES (?, ?)', [(n, i['population']) for n, i in countries.items()])
    con.commit()
    con.close()
    good = base.read_bytes()
    base.unlink()
    variants = {
        'sqlite_broken_magic.sqlite': b'SQLite format 4\x00' + good[16:],
        'sqlite_broken_page_size_1000.sqlite': good[:16] + (1000).to_bytes(2, 'big') + good[18:],
        'sqlite_broken_truncated.sqlite': good[:len(good) // 2 + 100],
        'sqlite_broken_header_db_size_huge.sqlite': good[:28] + (0x7FFFFFFF).to_bytes(4, 'big') + good[32:],
    }
    for name, payload in variants.items():
        (edge / name).write_bytes(payload)

        def count(name=name):
            con = sqlite3.connect(f'file:{edge / name}?mode=ro', uri=True)
            try:
                return con.execute('SELECT count(*) FROM countryinfo').fetchone()[0]
            finally:
                con.close()

        try:
            result = {'ok': count()}
        except sqlite3.DatabaseError as e:
            result = {'error': f'{type(e).__name__}: {e}'}
        expected[name] = {f'python sqlite3 {sqlite3.sqlite_version}': result}

    path = edge / 'sqlite_schema_triggers_and_hostile_views.sqlite'
    path.unlink(missing_ok=True)
    con = sqlite3.connect(path)
    con.executescript('''
        CREATE TABLE countryinfo (country TEXT PRIMARY KEY, population INTEGER);
        CREATE TABLE audit (at TEXT, what TEXT);
        CREATE TRIGGER countryinfo_audit AFTER UPDATE ON countryinfo
          BEGIN INSERT INTO audit VALUES ('2013-06-24', 'population of ' || NEW.country || ' changed'); END;
        CREATE TRIGGER countryinfo_no_delete BEFORE DELETE ON countryinfo
          BEGIN SELECT RAISE(ABORT, 'test_files: deletes are blocked by a trigger'); END;
        CREATE VIEW v_load_extension AS SELECT load_extension('/tmp/test_files_not_a_library') AS x;
        CREATE VIEW v_slow AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000000000) SELECT count(*) AS c FROM n;
        CREATE VIEW v_fts3_tokenizer AS SELECT fts3_tokenizer('simple') AS pointer;
        CREATE VIEW "\u0455qlite_master" AS SELECT 'not the real sqlite_master (Cyrillic s)' AS name;
    ''')
    con.executemany('INSERT INTO countryinfo VALUES (?, ?)', [(n, i['population']) for n, i in countries.items()])
    con.commit()
    con.close()
    expected[path.name] = {
        'triggers': {'countryinfo_audit': 'UPDATE writes a row to audit', 'countryinfo_no_delete': 'DELETE aborts'},
        'views': {
            'v_load_extension': 'needs load_extension enabled and trusted_schema=ON; otherwise "unsafe use of load_extension()"',
            'v_slow': 'counts to 10^9: a reader that runs SELECT * on every view hangs',
            'v_fts3_tokenizer': 'fts3_tokenizer() leaks a pointer on old SQLite; blocked as unsafe in schema with trusted_schema=OFF',
            '\u0455qlite_master': 'a view named sqlite_master with a Cyrillic \u0455 (U+0455); SQLite reserves only ASCII sqlite_*',
        },
    }


### CSV in 10 dialects

CSV_ROWS = [['country', 'population', 'note'], ['china', '135404000', 'says "ni hao"'], ['india', '1210569573', 'hindi, english'],
            ['norway', '5000000', 'æøå; line\nbreak']]
CSV_DIALECTS = {
    'csv_dialect_01_rfc4180_crlf.csv': {'delimiter': ',', 'quotechar': '"', 'doublequote': True, 'lineterminator': '\r\n', 'quoting': csv.QUOTE_MINIMAL, 'encoding': 'utf-8'},
    'csv_dialect_02_excel_semicolon_sep_line.csv': {'delimiter': ';', 'quotechar': '"', 'doublequote': True, 'lineterminator': '\r\n', 'quoting': csv.QUOTE_MINIMAL, 'encoding': 'cp1252', 'prefix': 'sep=;\r\n'},
    'csv_dialect_03_excel_unicode_text_utf16le_tab.txt': {'delimiter': '\t', 'quotechar': '"', 'doublequote': True, 'lineterminator': '\r\n', 'quoting': csv.QUOTE_MINIMAL, 'encoding': 'utf-16'},
    'csv_dialect_04_pipe.csv': {'delimiter': '|', 'quotechar': '"', 'doublequote': True, 'lineterminator': '\n', 'quoting': csv.QUOTE_MINIMAL, 'encoding': 'utf-8'},
    'csv_dialect_05_single_quote.csv': {'delimiter': ',', 'quotechar': "'", 'doublequote': True, 'lineterminator': '\n', 'quoting': csv.QUOTE_MINIMAL, 'encoding': 'utf-8'},
    'csv_dialect_06_backslash_escape.csv': {'delimiter': ',', 'quotechar': '"', 'doublequote': False, 'escapechar': '\\', 'lineterminator': '\n', 'quoting': csv.QUOTE_MINIMAL, 'encoding': 'utf-8'},
    'csv_dialect_07_quote_all_lf.csv': {'delimiter': ',', 'quotechar': '"', 'doublequote': True, 'lineterminator': '\n', 'quoting': csv.QUOTE_ALL, 'encoding': 'utf-8'},
    'csv_dialect_08_space_after_delimiter.csv': {'delimiter': ',', 'quotechar': '"', 'doublequote': True, 'lineterminator': '\n', 'quoting': csv.QUOTE_ALL, 'encoding': 'utf-8', 'space': True},
    'csv_dialect_09_classic_mac_cr.csv': {'delimiter': ',', 'quotechar': '"', 'doublequote': True, 'lineterminator': '\r', 'quoting': csv.QUOTE_MINIMAL, 'encoding': 'mac_roman'},
    'csv_dialect_10_latin1_semicolon_decimal_comma.csv': {'delimiter': ';', 'quotechar': '"', 'doublequote': True, 'lineterminator': '\n', 'quoting': csv.QUOTE_MINIMAL, 'encoding': 'latin-1', 'decimal_comma': True},
}


def csv_cases():
    for name, d in CSV_DIALECTS.items():
        rows = [list(r) for r in CSV_ROWS]
        if d.get('decimal_comma'):
            rows[0].append('share')
            for r, share in zip(rows[1:], ('17,6', '15,8', '0,1')):
                r.append(share)
        fmt = {k: d[k] for k in ('delimiter', 'quotechar', 'doublequote', 'lineterminator', 'quoting')}
        if 'escapechar' in d:
            fmt['escapechar'] = d['escapechar']
        buf = io.StringIO()
        csv.writer(buf, **fmt).writerows(rows)
        text = buf.getvalue()
        if d.get('space'):
            text = text.replace('","', '", "')
        text = d.get('prefix', '') + text
        (edge / name).write_bytes(text.encode(d['encoding']))
        decoded = (edge / name).read_bytes().decode(d['encoding'])
        body = decoded[len(d.get('prefix', '')):]
        parsed = list(csv.reader(io.StringIO(body, newline=''), skipinitialspace=d.get('space', False), **{k: v for k, v in fmt.items() if k != 'lineterminator'}))
        assert parsed == rows, (name, parsed)
        try:
            sniffed = csv.Sniffer().sniff(body[:2048])
            guess = {'delimiter': sniffed.delimiter, 'quotechar': sniffed.quotechar, 'doublequote': sniffed.doublequote}
        except csv.Error as e:
            guess = {'error': str(e)}
        default = outcome(lambda: list(csv.reader(io.StringIO((edge / name).read_bytes().decode('utf-8', errors='replace'), newline='')))[:2])
        expected[name] = {
            'encoding': d['encoding'], 'dialect': {k: v for k, v in fmt.items() if k != 'quoting'} | {'quoting': ['MINIMAL', 'ALL'][fmt['quoting']]},
            'rows': rows, 'csv.Sniffer guess': guess, 'naive utf-8 + default csv.reader, first 2 rows': default,
        }
        for extra in ('prefix', 'space', 'decimal_comma'):
            if d.get(extra):
                expected[name][extra] = d[extra]


def main():
    yaml_cases()
    toml_ini_cases()
    json_cases()
    xml_cases()
    parquet_cases()
    sqlite_cases()
    csv_cases()
    (edge / 'expected.json').write_text(json.dumps(expected, indent=2, ensure_ascii=False, sort_keys=True) + '\n')
    print(f'{len(expected)} entries in data/edge_case/expected.json')


if __name__ == '__main__':
    main()

#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["polib"]
# ///
# The same English -> Norwegian Bokmål strings, with a plural and a placeholder, in common localisation formats.
import json
from pathlib import Path
from xml.sax.saxutils import escape

import polib

out = Path(__file__).resolve().parent.parent / 'i18n'
out.mkdir(exist_ok=True)
STRINGS = [('hello', 'Hello, world', 'Hei, verden'), ('greeting', 'Hello, {name}', 'Hei, {name}'), ('save', 'Save', 'Lagre')]
PLURAL = ('files', '{count} file', '{count} files', '{count} fil', '{count} filer')
DATE = '2013-06-24 00:00+0000'

po = polib.POFile()
po.metadata = {'Project-Id-Version': 'test_files 1.0', 'POT-Creation-Date': DATE, 'PO-Revision-Date': DATE,
               'Language': 'nb', 'MIME-Version': '1.0', 'Content-Type': 'text/plain; charset=UTF-8',
               'Content-Transfer-Encoding': '8bit', 'Plural-Forms': 'nplurals=2; plural=(n != 1);'}
for key, english, norwegian in STRINGS:
    po.append(polib.POEntry(msgctxt=None, msgid=english.replace('{name}', '%(name)s'), msgstr=norwegian.replace('{name}', '%(name)s'),
                            occurrences=[('app.py', '1')], flags=['python-format'] if '{' in english else []))
po.append(polib.POEntry(msgid='%(count)d file', msgid_plural='%(count)d files', msgstr_plural={0: '%(count)d fil', 1: '%(count)d filer'},
                        flags=['python-format']))
po.append(polib.POEntry(msgid='Obsolete string', msgstr='Utdatert tekst', obsolete=True))
po.append(polib.POEntry(msgid='Needs review', msgstr='Må sjekkes', flags=['fuzzy']))
po.save(str(out / 'messages_nb.po'))
po.save_as_mofile(str(out / 'messages_nb.mo'))

trans_units = ''.join(f'<trans-unit id="{k}"><source>{escape(e)}</source><target state="translated">{escape(n)}</target></trans-unit>\n'
                      for k, e, n in STRINGS)
(out / 'messages_nb.xliff').write_text(
    '<?xml version="1.0" encoding="UTF-8"?>\n<xliff version="1.2" xmlns="urn:oasis:names:tc:xliff:document:1.2">\n'
    '<file original="app" source-language="en" target-language="nb" datatype="plaintext"><body>\n'
    + trans_units + '</body></file>\n</xliff>\n')
units = ''.join(f'<unit id="{k}"><segment state="final"><source>{escape(e)}</source><target>{escape(n)}</target></segment></unit>\n'
                for k, e, n in STRINGS)
(out / 'messages_nb.xlf').write_text(
    '<?xml version="1.0" encoding="UTF-8"?>\n<xliff version="2.0" xmlns="urn:oasis:names:tc:xliff:document:2.0" srcLang="en" trgLang="nb">\n'
    '<file id="app">\n' + units + '</file>\n</xliff>\n')


def android(value):
    return escape(value).replace("'", "\\'").replace('{name}', '%1$s').replace('{count}', '%d')


(out / 'android_strings_nb.xml').write_text(
    '<?xml version="1.0" encoding="utf-8"?>\n<resources>\n'
    + ''.join(f'    <string name="{k}">{android(n)}</string>\n' for k, _, n in STRINGS)
    + f'    <plurals name="{PLURAL[0]}">\n        <item quantity="one">{android(PLURAL[3])}</item>\n'
    f'        <item quantity="other">{android(PLURAL[4])}</item>\n    </plurals>\n</resources>\n')

(out / 'Localizable_nb.strings').write_text(''.join(f'/* {e} */\n"{k}" = "{n.replace("{name}", "%@")}";\n\n' for k, e, n in STRINGS))

xcstrings = {'sourceLanguage': 'en', 'version': '1.0', 'strings': {
    k: {'localizations': {'nb': {'stringUnit': {'state': 'translated', 'value': n.replace('{name}', '%@')}}}} for k, _, n in STRINGS}}
xcstrings['strings'][PLURAL[0]] = {'localizations': {'nb': {'variations': {'plural': {
    'one': {'stringUnit': {'state': 'translated', 'value': PLURAL[3].replace('{count}', '%lld')}},
    'other': {'stringUnit': {'state': 'translated', 'value': PLURAL[4].replace('{count}', '%lld')}}}}}}}
(out / 'Localizable.xcstrings').write_text(json.dumps(xcstrings, indent=2, ensure_ascii=False) + '\n')

arb = {'@@locale': 'nb', **{k: n for k, _, n in STRINGS},
       '@greeting': {'placeholders': {'name': {'type': 'String'}}},
       PLURAL[0]: '{count, plural, =1{' + PLURAL[3] + '} other{' + PLURAL[4] + '}}'}
(out / 'app_nb.arb').write_text(json.dumps(arb, indent=2, ensure_ascii=False) + '\n')

(out / 'messages_nb.ts').write_text(
    '<?xml version="1.0" encoding="utf-8"?>\n<!DOCTYPE TS>\n<TS version="2.1" language="nb_NO">\n<context>\n<name>MainWindow</name>\n'
    + ''.join(f'<message><source>{escape(e.replace("{name}", "%1"))}</source><translation>{escape(n.replace("{name}", "%1"))}</translation></message>\n'
              for _, e, n in STRINGS)
    + '</context>\n</TS>\n')

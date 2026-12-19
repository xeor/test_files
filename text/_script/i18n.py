#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["polib", "fluent.syntax", "babel"]
# ///
# The same English -> Norwegian Bokmål strings, with a plural and a placeholder, in common localisation formats.
# Arabic (RTL, six CLDR plural categories) as a second target in gettext, ICU MessageFormat, Fluent and i18next.
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from xml.sax.saxutils import escape

import polib
from babel import Locale
from fluent.syntax import FluentParser, ast as fluent_ast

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

# Arabic: CLDR plural categories zero/one/two/few/many/other
ARABIC = {'hello': 'مرحبا بالعالم', 'greeting': 'مرحبا، {name}', 'save': 'حفظ'}
ARABIC_PLURAL = {'zero': 'لا توجد ملفات', 'one': 'ملف واحد', 'two': 'ملفان', 'few': '{count} ملفات', 'many': '{count} ملفًا', 'other': '{count} ملف'}
AR_SAMPLES = {0: 'zero', 1: 'one', 2: 'two', 3: 'few', 11: 'many', 100: 'other', 102: 'other'}
assert {n: Locale('ar').plural_form(n) for n in AR_SAMPLES} == AR_SAMPLES
assert set(Locale('ar').plural_form.tags | {'other'}) == set(ARABIC_PLURAL)
NORWEGIAN = {k: n for k, _, n in STRINGS}
NB_PLURAL = {'one': PLURAL[3], 'other': PLURAL[4]}


def icu_plural(forms):
    return '{count, plural, ' + ' '.join(f'{c} {{{f.replace("{count}", "#")}}}' for c, f in forms.items()) + '}'


for lang, strings, plural in (('nb', NORWEGIAN, NB_PLURAL), ('ar', ARABIC, ARABIC_PLURAL)):
    # ICU MessageFormat, FormatJS/react-intl flat JSON
    icu = {**strings, PLURAL[0]: icu_plural(plural)}
    (out / f'messages_{lang}.icu.json').write_text(json.dumps(icu, indent=2, ensure_ascii=False) + '\n')

    # Fluent
    ftl = ''.join(f'{k} = {v.replace("{name}", "{ $name }")}\n' for k, v in strings.items())
    variants = ''.join(f'    {"*" if c == "other" else " "}[{c}] {f.replace("{count}", "{ $count }")}\n' for c, f in plural.items())
    ftl += f'{PLURAL[0]} =\n    {{ $count ->\n{variants}    }}\n'
    (out / f'messages_{lang}.ftl').write_text(ftl)
    resource = FluentParser().parse(ftl)
    assert not any(isinstance(entry, fluent_ast.Junk) for entry in resource.body), lang
    assert len(resource.body) == len(strings) + 1

    # i18next v21+ JSON: {{name}} interpolation, _<category> plural suffixes
    i18next = {k: v.replace('{name}', '{{name}}') for k, v in strings.items()}
    i18next.update({f'{PLURAL[0]}_{c}': f.replace('{count}', '{{count}}') for c, f in plural.items()})
    (out / f'translation_{lang}.i18next.json').write_text(json.dumps(i18next, indent=2, ensure_ascii=False) + '\n')

# gettext Arabic: nplurals=6 with the CLDR formula
po_ar = polib.POFile()
po_ar.metadata = {**po.metadata, 'Language': 'ar',
                  'Plural-Forms': 'nplurals=6; plural=(n==0 ? 0 : n==1 ? 1 : n==2 ? 2 : n%100>=3 && n%100<=10 ? 3 : n%100>=11 ? 4 : 5);'}
for key, english, _ in STRINGS:
    po_ar.append(polib.POEntry(msgid=english.replace('{name}', '%(name)s'), msgstr=ARABIC[key].replace('{name}', '%(name)s'),
                               flags=['python-format'] if '{' in english else []))
po_ar.append(polib.POEntry(msgid='%(count)d file', msgid_plural='%(count)d files', flags=['python-format'],
                           msgstr_plural={i: f.replace('{count}', '%(count)d') for i, f in enumerate(ARABIC_PLURAL.values())}))
po_ar.save(str(out / 'messages_ar.po'))
po_ar.save_as_mofile(str(out / 'messages_ar.mo'))
assert len(polib.pofile(str(out / 'messages_ar.po')).translated_entries()) == 4

# .NET resx
resx_data = ''.join(f'  <data name="{k}" xml:space="preserve">\n    <value>{escape(v.replace("{name}", "{0}"))}</value>\n    <comment>{escape(e)}</comment>\n  </data>\n'
                    for k, e, v in ((k, e, NORWEGIAN[k]) for k, e, _ in STRINGS))
(out / 'Resources.nb.resx').write_text(
    '<?xml version="1.0" encoding="utf-8"?>\n<root>\n'
    '  <resheader name="resmimetype">\n    <value>text/microsoft-resx</value>\n  </resheader>\n'
    '  <resheader name="version">\n    <value>2.0</value>\n  </resheader>\n'
    '  <resheader name="reader">\n    <value>System.Resources.ResXResourceReader, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089</value>\n  </resheader>\n'
    '  <resheader name="writer">\n    <value>System.Resources.ResXResourceWriter, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089</value>\n  </resheader>\n'
    + resx_data + '</root>\n')
assert {d.get('name'): d.findtext('value') for d in ET.parse(out / 'Resources.nb.resx').getroot().iter('data')}['greeting'] == 'Hei, {0}'


# Java properties: ISO-8859-1 with \uXXXX escapes (ResourceBundle before Java 9), MessageFormat {0} and a ChoiceFormat plural
def java_escape(value):
    return ''.join(c if ord(c) < 128 else f'\\u{ord(c):04x}' for c in value)


properties = {**{k: v.replace('{name}', '{0}') for k, v in NORWEGIAN.items()}, 'blueberry': 'Blåbærsyltetøy',
              PLURAL[0]: '{0,choice,1#{0} fil|1<{0} filer}'}
(out / 'messages_nb.properties').write_bytes(
    ('# Norwegian. Non-ASCII as \\uXXXX escapes; Java 8 ResourceBundle reads ISO-8859-1\n'
     + ''.join(f'{k}={java_escape(v)}\n' for k, v in properties.items())).encode('ascii'))
java_values = dict(line.split('=', 1) for line in (out / 'messages_nb.properties').read_text('ascii').splitlines() if not line.startswith('#'))
assert java_values['blueberry'].encode().decode('unicode_escape') == 'Blåbærsyltetøy'

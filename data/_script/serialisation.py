#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["thriftpy2", "flatbuffers", "pycapnp", "asn1tools", "amazon.ion", "py-ubjson", "scipy", "numpy",
#   "hdf5storage", "mat73", "netCDF4", "astropy", "zarr", "pylance", "pyarrow"]
# ///
# data/countryinfo.json in serialisation formats with schemas (Thrift, FlatBuffers, Cap'n Proto, ASN.1), Ion, UBJSON,
# bencode + .torrent, MATLAB v5/v7.3, NetCDF, FITS, Zarr, Lance; SQLite with an uncheckpointed WAL and with a hot journal.
# Each file is read back here; flatc, capnp and openssl check the schema formats again in the container.
import hashlib
import json
import shutil
import sqlite3
import tempfile
from datetime import date
from pathlib import Path

import numpy as np

out = Path(__file__).resolve().parent.parent
data = json.loads((out / 'countryinfo.json').read_text())
rows = [{'country': name, **info} for name, info in data.items()]
EPOCH = 1372032000  # 2013-06-24


def show(path, note=''):
    size = sum(p.stat().st_size for p in path.rglob('*') if p.is_file()) if path.is_dir() else path.stat().st_size
    print(f'{path.name}: {size} bytes{" " + note if note else ""}')


### Thrift (binary and compact protocol)

THRIFT = '''namespace py countryinfo

struct Country {
  1: required string name
  2: required i64 population
  3: required string data_age
  4: required list<string> languages
}

struct CountryList {
  1: required list<Country> countries
}
'''


def thrift():
    import thriftpy2
    from thriftpy2.protocol import TBinaryProtocolFactory, TCompactProtocolFactory
    from thriftpy2.utils import deserialize, serialize

    (out / 'countryinfo.thrift').write_text(THRIFT)
    module = thriftpy2.load(str(out / 'countryinfo.thrift'), module_name='countryinfo_thrift')
    countries = module.CountryList([module.Country(r['country'], r['population'], r['data_age'], r['languages']) for r in rows])
    for name, factory in (('countryinfo_thrift_binary.bin', TBinaryProtocolFactory()), ('countryinfo_thrift_compact.bin', TCompactProtocolFactory())):
        (out / name).write_bytes(serialize(countries, factory))
        back = deserialize(module.CountryList(), (out / name).read_bytes(), factory)
        assert [c.name for c in back.countries] == list(data), name
        show(out / name)


### FlatBuffers

FBS = '''namespace TestFiles;

table Country {
  name: string;
  population: long;
  data_age: string;
  languages: [string];
}

table CountryList {
  countries: [Country];
}

root_type CountryList;
file_identifier "CNTY";
file_extension "fbbin";
'''


def flatbuffers_file():
    import flatbuffers
    from flatbuffers.table import Table
    from flatbuffers import number_types as N

    (out / 'countryinfo.fbs').write_text(FBS)
    b = flatbuffers.Builder(1024)

    def string_vector(values):
        offsets = [b.CreateString(v) for v in values]
        b.StartVector(4, len(offsets), 4)
        for o in reversed(offsets):
            b.PrependUOffsetTRelative(o)
        return b.EndVector()

    tables = []
    for r in rows:
        name, age, languages = b.CreateString(r['country']), b.CreateString(r['data_age']), string_vector(r['languages'])
        b.StartObject(4)
        b.PrependUOffsetTRelativeSlot(0, name, 0)
        b.PrependInt64Slot(1, r['population'], 0)
        b.PrependUOffsetTRelativeSlot(2, age, 0)
        b.PrependUOffsetTRelativeSlot(3, languages, 0)
        tables.append(b.EndObject())
    b.StartVector(4, len(tables), 4)
    for t in reversed(tables):
        b.PrependUOffsetTRelative(t)
    countries = b.EndVector()
    b.StartObject(1)
    b.PrependUOffsetTRelativeSlot(0, countries, 0)
    b.Finish(b.EndObject(), file_identifier=b'CNTY')
    buf = bytes(b.Output())
    (out / 'countryinfo.fbbin').write_bytes(buf)

    root = Table(buf, flatbuffers.encode.Get(N.UOffsetTFlags.packer_type, buf, 0))
    assert buf[4:8] == b'CNTY'
    vec = root.Vector(root.Offset(4))
    names = []
    for i in range(root.VectorLen(root.Offset(4))):
        t = Table(buf, root.Indirect(vec + i * 4))
        names.append(t.String(t.Offset(4) + t.Pos).decode())
    assert names == list(data)
    show(out / 'countryinfo.fbbin')


### Cap'n Proto

CAPNP = '''@0xd4a1c2b3e5f60718;

struct Country {
  name @0 :Text;
  population @1 :Int64;
  dataAge @2 :Text;
  languages @3 :List(Text);
}

struct CountryList {
  countries @0 :List(Country);
}
'''


def capnproto():
    import capnp

    (out / 'countryinfo.capnp').write_text(CAPNP)
    schema = capnp.load(str(out / 'countryinfo.capnp'))
    msg = schema.CountryList.new_message()
    countries = msg.init('countries', len(rows))
    for c, r in zip(countries, rows):
        c.name, c.population, c.dataAge = r['country'], r['population'], r['data_age']
        langs = c.init('languages', len(r['languages']))
        for i, lang in enumerate(r['languages']):
            langs[i] = lang
    (out / 'countryinfo_capnp.bin').write_bytes(msg.to_bytes())
    msg.clear_write_flag()
    (out / 'countryinfo_capnp_packed.bin').write_bytes(msg.to_bytes_packed())
    with schema.CountryList.from_bytes((out / 'countryinfo_capnp.bin').read_bytes()) as back:
        assert [c.name for c in back.countries] == list(data)
    assert [c.name for c in schema.CountryList.from_bytes_packed((out / 'countryinfo_capnp_packed.bin').read_bytes()).countries] == list(data)
    show(out / 'countryinfo_capnp.bin')
    show(out / 'countryinfo_capnp_packed.bin')


### ASN.1

ASN = '''CountryInfo DEFINITIONS AUTOMATIC TAGS ::= BEGIN

Country ::= SEQUENCE {
  name       UTF8String,
  population INTEGER,
  dataAge    IA5String (SIZE (10)),
  languages  SEQUENCE OF UTF8String
}

CountryList ::= SEQUENCE OF Country

END
'''


def asn1():
    import asn1tools

    (out / 'countryinfo.asn').write_text(ASN)
    value = [{'name': r['country'], 'population': r['population'], 'dataAge': r['data_age'], 'languages': r['languages']} for r in rows]
    for codec, name in (('der', 'countryinfo.der'), ('uper', 'countryinfo.uper'), ('xer', 'countryinfo_asn1.xer'), ('jer', 'countryinfo_asn1.jer')):
        spec = asn1tools.compile_files(str(out / 'countryinfo.asn'), codec)
        encoded = spec.encode('CountryList', value)
        if codec in ('xer', 'jer'):
            encoded += b'\n'
        (out / name).write_bytes(encoded)
        assert spec.decode('CountryList', encoded.rstrip(b'\n') if codec in ('xer', 'jer') else encoded) == value, codec
        show(out / name)


### Amazon Ion, UBJSON

def ion_ubjson():
    import ubjson
    from amazon.ion import simpleion
    from amazon.ion.core import Timestamp, TimestampPrecision

    def ion_value():
        return {
            name: {
                'population': info['population'],
                'data_age': Timestamp(*map(int, info['data_age'].split('-')), precision=TimestampPrecision.DAY),
                'languages': info['languages'],
            }
            for name, info in data.items()
        }

    (out / 'countryinfo.ion').write_text(simpleion.dumps(ion_value(), binary=False, indent='  ') + '\n')
    (out / 'countryinfo_binary.10n').write_bytes(simpleion.dumps(ion_value(), binary=True))
    for name in ('countryinfo.ion', 'countryinfo_binary.10n'):
        back = simpleion.loads((out / name).read_bytes())
        assert list(back) == list(data) and back['usa']['data_age'].year == 2013, name
        show(out / name)
    (out / 'countryinfo.ubj').write_bytes(ubjson.dumpb(data))
    assert ubjson.loadb((out / 'countryinfo.ubj').read_bytes()) == data
    show(out / 'countryinfo.ubj')


### bencode and .torrent (v1 and hybrid v1+v2)

def bencode(value):
    if isinstance(value, bool):
        raise TypeError('bencode has no booleans')
    if isinstance(value, int):
        return b'i%de' % value
    if isinstance(value, str):
        value = value.encode()
    if isinstance(value, bytes):
        return b'%d:%s' % (len(value), value)
    if isinstance(value, list):
        return b'l' + b''.join(bencode(v) for v in value) + b'e'
    if isinstance(value, dict):
        items = sorted((k.encode() if isinstance(k, str) else k, v) for k, v in value.items())
        return b'd' + b''.join(bencode(k) + bencode(v) for k, v in items) + b'e'
    raise TypeError(type(value))


def bdecode(buf, i=0):
    c = buf[i:i + 1]
    if c == b'i':
        end = buf.index(b'e', i)
        return int(buf[i + 1:end]), end + 1
    if c == b'l':
        i, items = i + 1, []
        while buf[i:i + 1] != b'e':
            v, i = bdecode(buf, i)
            items.append(v)
        return items, i + 1
    if c == b'd':
        i, items = i + 1, {}
        while buf[i:i + 1] != b'e':
            k, i = bdecode(buf, i)
            items[k], i = bdecode(buf, i)
        return items, i + 1
    colon = buf.index(b':', i)
    n = int(buf[i:colon])
    return buf[colon + 1:colon + 1 + n], colon + 1 + n


def torrents():
    (out / 'countryinfo.bencode').write_bytes(bencode(data))
    assert bdecode((out / 'countryinfo.bencode').read_bytes())[0][b'usa'][b'population'] == data['usa']['population']
    show(out / 'countryinfo.bencode')

    payload = (out / 'countryinfo.json').read_bytes()
    piece_length = 16384
    assert len(payload) <= piece_length
    common = {'announce': 'https://tracker.test-files.example/announce', 'comment': 'test-files', 'created by': 'test-files', 'creation date': EPOCH}
    v1_info = {'name': 'countryinfo.json', 'length': len(payload), 'piece length': piece_length, 'pieces': hashlib.sha1(payload).digest()}
    hybrid_info = {**v1_info, 'meta version': 2, 'file tree': {'countryinfo.json': {'': {'length': len(payload), 'pieces root': hashlib.sha256(payload).digest()}}}}
    hashes = {}
    for name, info in (('countryinfo.json_v1.torrent', v1_info), ('countryinfo.json_hybrid.torrent', hybrid_info)):
        (out / name).write_bytes(bencode({**common, 'info': info}))
        decoded, end = bdecode((out / name).read_bytes())
        assert end == (out / name).stat().st_size and bencode(decoded) == (out / name).read_bytes()
        hashes[name] = {'btih': hashlib.sha1(bencode(info)).hexdigest()}
        if 'meta version' in info:
            hashes[name]['btmh'] = '1220' + hashlib.sha256(bencode(info)).hexdigest()
        show(out / name, json.dumps(hashes[name]))
    return hashes


### MATLAB

def matlab():
    import hdf5storage
    import mat73
    import scipy.io

    value = {
        'country': np.array(list(data), dtype=object),
        'population': np.array([i['population'] for i in data.values()], dtype=np.int64),
        'data_age': np.array([i['data_age'] for i in data.values()], dtype=object),
        'languages': np.array([np.array(i['languages'], dtype=object) for i in data.values()] + [None], dtype=object)[:-1],
    }
    scipy.io.savemat(out / 'countryinfo_v5.mat', {'countryinfo': value}, do_compression=True, oned_as='column')
    back = scipy.io.loadmat(out / 'countryinfo_v5.mat')['countryinfo']
    assert [int(x) for x in back['population'][0, 0].ravel()] == [i['population'] for i in data.values()]
    show(out / 'countryinfo_v5.mat')

    v73 = {'country': list(data), 'population': value['population'], 'data_age': [i['data_age'] for i in data.values()]}
    target = out / 'countryinfo_v7.3.mat'
    target.unlink(missing_ok=True)
    hdf5storage.savemat(str(target), {'countryinfo': v73}, format='7.3', oned_as='column', store_python_metadata=False)
    assert target.read_bytes()[:10] == b'MATLAB 7.3'
    back = mat73.loadmat(str(target))['countryinfo']
    assert [int(x) for x in np.ravel(back['population'])] == [i['population'] for i in data.values()]
    show(target)


### NetCDF

def netcdf():
    import netCDF4

    for name, fmt in (('countryinfo.nc', 'NETCDF4'), ('countryinfo_classic.nc', 'NETCDF3_CLASSIC')):
        target = out / name
        target.unlink(missing_ok=True)
        with netCDF4.Dataset(target, 'w', format=fmt) as nc:
            nc.title = 'countryinfo'
            nc.Conventions = 'CF-1.11'
            nc.createDimension('country', len(rows))
            days = [(date.fromisoformat(r['data_age']) - date(1970, 1, 1)).days for r in rows]
            if fmt == 'NETCDF4':
                nc.set_auto_chartostring(False)
                names = nc.createVariable('country', str, ('country',))
                for i, r in enumerate(rows):
                    names[i] = r['country']
                pop = nc.createVariable('population', 'i8', ('country',), zlib=True)
                langs = nc.createVariable('languages', str, ('country',))
                for i, r in enumerate(rows):
                    langs[i] = ';'.join(r['languages'])
            else:
                width = max(len(r['country']) for r in rows)
                nc.createDimension('name_strlen', width)
                names = nc.createVariable('country', 'S1', ('country', 'name_strlen'))
                names[:] = netCDF4.stringtochar(np.array([r['country'] for r in rows], dtype=f'S{width}'))
                pop = nc.createVariable('population', 'i4', ('country',))
            pop.long_name = 'population'
            pop[:] = [r['population'] for r in rows]
            age = nc.createVariable('data_age', 'i4', ('country',))
            age.units = 'days since 1970-01-01'
            age.calendar = 'standard'
            age[:] = days
        with netCDF4.Dataset(target) as nc:
            assert [int(x) for x in nc['population'][:]] == [r['population'] for r in rows]
            assert nc.data_model == fmt
        show(target, fmt)


### FITS

def fits():
    from astropy.io import fits as pyfits
    from astropy.table import Table

    table = Table(
        [list(data), [r['population'] for r in rows], [r['data_age'] for r in rows], [';'.join(r['languages']) for r in rows]],
        names=('country', 'population', 'data_age', 'languages'),
    )
    table.meta['EXTNAME'] = 'COUNTRYINFO'
    table.meta['ORIGIN'] = 'test-files'
    table.write(out / 'countryinfo.fits', format='fits', overwrite=True)
    ascii_hdu = pyfits.TableHDU.from_columns([
        pyfits.Column(name='country', format='A10', array=np.array(list(data))),
        pyfits.Column(name='population', format='I12', array=np.array([r['population'] for r in rows])),
    ], name='ASCII')
    with pyfits.open(out / 'countryinfo.fits', mode='append') as hdul:
        hdul.append(ascii_hdu)
    with pyfits.open(out / 'countryinfo.fits') as hdul:
        assert [h.name for h in hdul] == ['PRIMARY', 'COUNTRYINFO', 'ASCII']
        assert list(hdul[1].data['population']) == [r['population'] for r in rows]
    show(out / 'countryinfo.fits', 'binary table + ASCII table')


### Zarr, Lance

def zarr_lance():
    import lance
    import pyarrow as pa
    import zarr

    target = out / 'countryinfo.zarr'
    shutil.rmtree(target, ignore_errors=True)
    group = zarr.open_group(target, mode='w', zarr_format=3)
    group.attrs['source'] = 'data/countryinfo.json'
    group.create_array('country', data=np.array(list(data), dtype=str))
    group.create_array('population', data=np.array([r['population'] for r in rows], dtype=np.int64))
    group.create_array('data_age', data=np.array([r['data_age'] for r in rows], dtype='datetime64[D]').astype(np.int32), attributes={'units': 'days since 1970-01-01'})
    back = zarr.open_group(target, mode='r')
    assert list(back['population'][:]) == [r['population'] for r in rows]
    show(target)

    target = out / 'countryinfo.lance'
    shutil.rmtree(target, ignore_errors=True)
    table = pa.table({
        'country': list(data),
        'population': pa.array([r['population'] for r in rows], pa.int64()),
        'data_age': pa.array([date.fromisoformat(r['data_age']) for r in rows], pa.date32()),
        'languages': pa.array([r['languages'] for r in rows], pa.list_(pa.string())),
    })
    lance.write_dataset(table, target)
    assert lance.dataset(target).to_table().equals(table)
    show(target)


### SQLite with WAL and hot rollback journal

def sqlite_create(con):
    con.execute('CREATE TABLE countryinfo (country TEXT PRIMARY KEY, population INTEGER, data_age TEXT, languages TEXT)')
    con.executemany('INSERT INTO countryinfo VALUES (?, ?, ?, ?)', [(r['country'], r['population'], r['data_age'], ';'.join(r['languages'])) for r in rows])


def sqlite_count(path, sql):
    con = sqlite3.connect(path)
    try:
        return con.execute(sql).fetchone()[0]
    finally:
        con.close()


def sqlite_files():
    expected = {}
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        db = tmp / 'wal.sqlite'
        con = sqlite3.connect(db, isolation_level=None)
        con.execute('PRAGMA journal_mode=WAL')
        con.execute('PRAGMA wal_autocheckpoint=0')
        sqlite_create(con)
        con.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        con.execute("INSERT INTO countryinfo VALUES ('norway', 5000000, '2013-01-01', 'norwegian')")
        con.execute("UPDATE countryinfo SET population = 0 WHERE country = 'usa'")
        for suffix in ('', '-wal'):
            shutil.copyfile(f'{db}{suffix}', out / f'countryinfo_uncheckpointed_wal.sqlite{suffix}')
        con.close()

        check = tmp / 'check'
        check.mkdir()
        shutil.copyfile(out / 'countryinfo_uncheckpointed_wal.sqlite', check / 'a.sqlite')
        without_wal = sqlite_count(check / 'a.sqlite', 'SELECT count(*) FROM countryinfo')
        shutil.copyfile(out / 'countryinfo_uncheckpointed_wal.sqlite-wal', check / 'a.sqlite-wal')
        with_wal = sqlite_count(check / 'a.sqlite', 'SELECT count(*) FROM countryinfo')
        assert (without_wal, with_wal) == (5, 6), (without_wal, with_wal)
        expected['countryinfo_uncheckpointed_wal.sqlite'] = {
            'rows_without_wal': without_wal, 'rows_with_wal': with_wal,
            'with_wal': "norway added, usa population 0 (committed in the WAL, not checkpointed)",
        }

        db = tmp / 'journal.sqlite'
        con = sqlite3.connect(db, isolation_level=None)
        con.execute('PRAGMA journal_mode=DELETE')
        con.execute('PRAGMA page_size=1024')
        sqlite_create(con)
        con.execute('CREATE TABLE padding (id INTEGER PRIMARY KEY, filler BLOB)')
        con.executemany('INSERT INTO padding (filler) VALUES (zeroblob(900))', [()] * 40)
        con.execute('PRAGMA cache_size=10')
        con.execute('BEGIN')
        con.execute('UPDATE countryinfo SET population = 0')
        con.execute('UPDATE padding SET filler = randomblob(900)')
        journal = Path(f'{db}-journal')
        assert journal.stat().st_size > 0
        shutil.copyfile(db, out / 'countryinfo_hot_journal.sqlite')
        shutil.copyfile(journal, out / 'countryinfo_hot_journal.sqlite-journal')
        con.execute('ROLLBACK')
        con.close()

        check = tmp / 'check2'
        check.mkdir()
        shutil.copyfile(out / 'countryinfo_hot_journal.sqlite', check / 'b.sqlite')
        sql = 'SELECT sum(population) FROM countryinfo'
        con =sqlite3.connect(f'file:{check / "b.sqlite"}?immutable=1', uri=True)
        torn = con.execute(sql).fetchone()[0]
        con.close()
        shutil.copyfile(out / 'countryinfo_hot_journal.sqlite-journal', check / 'b.sqlite-journal')
        rolled_back = sqlite_count(check / 'b.sqlite', sql)
        assert not (check / 'b.sqlite-journal').exists() or (check / 'b.sqlite-journal').stat().st_size == 0
        original = sum(r['population'] for r in rows)
        assert rolled_back == original and torn != original, (torn, rolled_back)
        expected['countryinfo_hot_journal.sqlite'] = {
            'sum_population_ignoring_journal': torn, 'sum_population_after_rollback': rolled_back,
            'note': 'opened read-write next to its -journal, SQLite rolls the uncommitted transaction back and deletes the journal',
        }
    for name in ('countryinfo_uncheckpointed_wal.sqlite', 'countryinfo_uncheckpointed_wal.sqlite-wal', 'countryinfo_hot_journal.sqlite', 'countryinfo_hot_journal.sqlite-journal'):
        show(out / name)
    return expected


def main():
    thrift()
    flatbuffers_file()
    capnproto()
    asn1()
    ion_ubjson()
    hashes = torrents()
    matlab()
    netcdf()
    fits()
    zarr_lance()
    sqlite_expected = sqlite_files()
    (out / 'serialisation_expected.json').write_text(json.dumps({'torrent_info_hashes': hashes, **sqlite_expected}, indent=2) + '\n')


if __name__ == '__main__':
    main()

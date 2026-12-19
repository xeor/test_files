#!/usr/bin/env python3
# data/countryinfo.json in key-value store directories (LevelDB, RocksDB, LMDB; key = country, value = compact JSON)
# and an Iceberg table. Run inside the data container: Iceberg paths are file:///test_files/data/countryinfo_iceberg/...
import json
import shutil
import sys
import tempfile
from datetime import date
from pathlib import Path

import lmdb
import plyvel
import pyarrow as pa
from pyiceberg.catalog.sql import SqlCatalog
from rocksdict import Options, Rdict

out = Path(__file__).resolve().parent.parent
data = json.loads((out / 'countryinfo.json').read_text())
items = {k.encode(): json.dumps(v, separators=(',', ':')).encode() for k, v in data.items()}
ICEBERG_WAREHOUSE = Path('/test_files/data/countryinfo_iceberg')


def fresh(path):
    shutil.rmtree(path, ignore_errors=True)
    return path


def leveldb():
    path = fresh(out / 'countryinfo.leveldb')
    db = plyvel.DB(str(path), create_if_missing=True)
    for k, v in items.items():
        db.put(k, v)
    db.compact_range()
    db.close()
    db = plyvel.DB(str(path))
    assert dict(db.iterator()) == items
    db.close()
    print(f'{path.name}: {sorted(p.name for p in path.iterdir())}')


def rocksdb():
    path = fresh(out / 'countryinfo.rocksdb')
    db = Rdict(str(path), options=Options(raw_mode=True))
    for k, v in items.items():
        db[k] = v
    db.flush()
    db.close()
    db = Rdict(str(path), options=Options(raw_mode=True))
    assert dict(db.items()) == items
    db.close()
    print(f'{path.name}: {sorted(p.name for p in path.iterdir())}')


def lmdb_store():
    path = fresh(out / 'countryinfo.lmdb')
    env = lmdb.open(str(path), map_size=1 << 20, lock=False)
    with env.begin(write=True) as txn:
        for k, v in items.items():
            txn.put(k, v)
    env.close()
    env = lmdb.open(str(path), readonly=True, lock=False)
    with env.begin() as txn:
        assert dict(txn.cursor()) == items
    env.close()
    print(f'{path.name}: {sorted(p.name for p in path.iterdir())}')


def iceberg():
    fresh(ICEBERG_WAREHOUSE).mkdir()
    table = pa.table({
        'country': list(data),
        'population': pa.array([i['population'] for i in data.values()], pa.int64()),
        'data_age': pa.array([date.fromisoformat(i['data_age']) for i in data.values()], pa.date32()),
        'languages': pa.array([i['languages'] for i in data.values()], pa.list_(pa.string())),
    })
    with tempfile.TemporaryDirectory() as tmp:
        catalog = SqlCatalog('test_files', uri=f'sqlite:///{tmp}/catalog.db', warehouse=f'file://{ICEBERG_WAREHOUSE}')
        catalog.create_namespace('default')
        iceberg_table = catalog.create_table('default.countryinfo', schema=table.schema)
        iceberg_table.append(table)
        back = catalog.load_table('default.countryinfo').scan().to_arrow()
        assert back.num_rows == len(data) and sorted(back['country'].to_pylist()) == sorted(data)
        print(f'{ICEBERG_WAREHOUSE.name}: {iceberg_table.metadata_location}')


def main():
    if not ICEBERG_WAREHOUSE.parent.is_dir():
        sys.exit(f'{ICEBERG_WAREHOUSE.parent} missing: run through _script/container.sh data')
    leveldb()
    rocksdb()
    lmdb_store()
    iceberg()


if __name__ == '__main__':
    main()

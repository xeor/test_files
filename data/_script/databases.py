#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["duckdb", "deltalake", "pandas", "pyarrow"]
# ///
# data/countryinfo.json as database files and dumps: DuckDB, PostgreSQL and MySQL dumps, Redis RDB, dBase III, fixed width, Delta Lake.
import json
import shutil
import struct
from datetime import date
from pathlib import Path

import duckdb
import pandas as pd
from deltalake import write_deltalake

data_dir = Path(__file__).resolve().parent.parent
countries = json.loads((data_dir / 'countryinfo.json').read_text())
rows = [(name, info['population'], info['data_age'], ', '.join(info['languages'])) for name, info in countries.items()]
frame = pd.DataFrame(rows, columns=['country', 'population', 'data_age', 'languages'])
frame['data_age'] = pd.to_datetime(frame['data_age']).dt.date


def sql_string(value):
    return "'" + value.replace("'", "''") + "'"


# DuckDB
target = data_dir / 'countryinfo.duckdb'
target.unlink(missing_ok=True)
with duckdb.connect() as db:
    db.execute(f"ATTACH '{target}' AS file (BLOCK_SIZE 16384)")
    db.execute('USE file')
    db.execute('CREATE TABLE countryinfo (country VARCHAR PRIMARY KEY, population BIGINT, data_age DATE, languages VARCHAR[])')
    db.executemany('INSERT INTO countryinfo VALUES (?, ?, ?, ?)',
                   [(name, info['population'], info['data_age'], info['languages']) for name, info in countries.items()])
    db.execute('CHECKPOINT')

# pg_dump plain format
copy = ''.join(f'{c}\t{p}\t{d}\t{{{",".join(countries[c]["languages"])}}}\n' for c, p, d, _ in rows)
(data_dir / 'countryinfo_pg_dump.sql').write_text(f'''--
-- PostgreSQL database dump
--

SET statement_timeout = 0;
SET lock_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET client_min_messages = warning;

CREATE TABLE public.countryinfo (
    country text NOT NULL,
    population bigint NOT NULL,
    data_age date,
    languages text[]
);

ALTER TABLE public.countryinfo OWNER TO test_files;

COPY public.countryinfo (country, population, data_age, languages) FROM stdin;
{copy}\\.

ALTER TABLE ONLY public.countryinfo
    ADD CONSTRAINT countryinfo_pkey PRIMARY KEY (country);

--
-- PostgreSQL database dump complete
--
''')

# mysqldump
values = ',\n'.join(f'({sql_string(c)},{p},{sql_string(d)},{sql_string(l)})' for c, p, d, l in rows)
(data_dir / 'countryinfo_mysqldump.sql').write_text(f'''-- MySQL dump
--
-- Host: localhost    Database: test_files

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET NAMES utf8mb4 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;

DROP TABLE IF EXISTS `countryinfo`;
CREATE TABLE `countryinfo` (
  `country` varchar(64) NOT NULL,
  `population` bigint NOT NULL,
  `data_age` date DEFAULT NULL,
  `languages` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`country`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

LOCK TABLES `countryinfo` WRITE;
INSERT INTO `countryinfo` VALUES
{values};
UNLOCK TABLES;

/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;

-- Dump completed
''')


# Redis RDB version 9: string keys country:<name> with JSON values, one key with an expiry
def crc64_jones(data, crc=0):
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x95AC9329AC4BC9B5 if crc & 1 else 0)
    return crc


assert crc64_jones(b'123456789') == 0xE9C6D914C4B8D9CA


def rdb_length(n):
    if n < 1 << 6:
        return bytes([n])
    if n < 1 << 14:
        return bytes([0x40 | n >> 8, n & 0xFF])
    return b'\x80' + struct.pack('>I', n)


def rdb_string(value):
    value = value.encode() if isinstance(value, str) else value
    return rdb_length(len(value)) + value


rdb = b'REDIS0009'
for key, value in [('redis-ver', '5.0.0'), ('redis-bits', '64'), ('ctime', '1372075200')]:
    rdb += b'\xfa' + rdb_string(key) + rdb_string(value)
rdb += b'\xfe' + rdb_length(0) + b'\xfb' + rdb_length(len(countries) + 1) + rdb_length(1)
for name, info in countries.items():
    rdb += b'\x00' + rdb_string(f'country:{name}') + rdb_string(json.dumps(info, separators=(',', ':')))
rdb += b'\xfc' + struct.pack('<Q', 4102444800000) + b'\x00' + rdb_string('session:expires_2100') + rdb_string('expires 2100-01-01')
rdb += b'\xff'
(data_dir / 'countryinfo_redis.rdb').write_bytes(rdb + struct.pack('<Q', crc64_jones(rdb)))

# dBase III
fields = [('COUNTRY', 'C', 16, 0), ('POPULATION', 'N', 12, 0), ('DATA_AGE', 'D', 8, 0), ('LANGUAGES', 'C', 64, 0)]
record_length = 1 + sum(f[2] for f in fields)
header_length = 32 + 32 * len(fields) + 1
dbf = struct.pack('<BBBBIHH20x', 0x03, 113, 6, 24, len(rows), header_length, record_length)
for name, kind, length, decimals in fields:
    dbf += struct.pack('<11sc4xBB14x', name.encode(), kind.encode(), length, decimals)
dbf += b'\r'
for country, population, data_age, languages in rows:
    dbf += b' ' + country.encode().ljust(16) + str(population).encode().rjust(12)
    dbf += date.fromisoformat(data_age).strftime('%Y%m%d').encode() + languages.encode().ljust(64)
(data_dir / 'countryinfo.dbf').write_bytes(dbf + b'\x1a')

# Fixed width
widths = (12, 12, 12, 0)
lines = [''.join(str(v).ljust(w) if w else str(v) for v, w in zip(('country', 'population', 'data_age', 'languages'), widths))]
lines += [''.join(str(v).ljust(w) if w else str(v) for v, w in zip(row, widths)) for row in rows]
(data_dir / 'countryinfo_fixed_width.txt').write_text('\n'.join(lines) + '\n')

# Delta Lake table (directory: Parquet data file and _delta_log)
delta = data_dir / 'countryinfo_delta'
shutil.rmtree(delta, ignore_errors=True)
write_deltalake(str(delta), frame)

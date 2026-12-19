#!/bin/sh
# Run: _script/container.sh data   (after uv run data/_script/serialisation.py on the host)
# Smile and Access via JavaFormats.java, LevelDB/RocksDB/LMDB/Iceberg via stores.py, SQLCipher 4 and 3 (p4ssw0rd);
# flatc, capnp and openssl decode the FlatBuffers, Cap'n Proto and DER files written on the host.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pw=p4ssw0rd

### Smile, Access
java -cp '/opt/jars/*' _script/JavaFormats.java .
for f in countryinfo_access2000.mdb countryinfo.accdb; do
  printf '%s: %s, ' "$f" "$(mdb-ver "$f")"
  mdb-export "$f" countryinfo > "$tmp/export.csv"
  [ "$(wc -l < "$tmp/export.csv")" -eq 6 ]
  grep -c brazil "$tmp/export.csv"
done

### LevelDB, RocksDB, LMDB, Iceberg
ln -sfn /work /test_files
python3 _script/stores.py

### SQLCipher
for version in 4 3; do
  f=countryinfo_sqlcipher${version}_p4ssw0rd.db
  compat=
  [ "$version" = 3 ] && compat='PRAGMA cipher_compatibility = 3;'
  rm -f "$f"
  {
    echo "PRAGMA key = '$pw'; $compat"
    echo 'CREATE TABLE countryinfo (country TEXT PRIMARY KEY, population INTEGER, data_age TEXT, languages TEXT);'
    awk -F, -v q="'" 'NR > 1 { print "INSERT INTO countryinfo VALUES (" q $1 q ", " $2 ", " q $3 q ", " q $4 q ");" }' countryinfo.csv
  } | sqlcipher -bail "$f" > /dev/null
  [ "$(printf "PRAGMA key = '%s'; %s\nSELECT count(*) FROM countryinfo;\n" "$pw" "$compat" | sqlcipher -bail "$f" | tail -1)" = 5 ]
  if printf "PRAGMA key = 'wrong'; %s\nSELECT count(*) FROM countryinfo;\n" "$compat" | sqlcipher -bail "$f" >/dev/null 2>&1; then
    echo "$f opens with a wrong key" >&2; exit 1
  fi
  [ "$(head -c 15 "$f")" != 'SQLite format 3' ]
  echo "$f: SQLCipher $version"
done

### decode the host-written schema formats with the reference tools
flatc --json --strict-json --raw-binary -o "$tmp" countryinfo.fbs -- countryinfo.fbbin
grep -q '"name": "brazil"' "$tmp/countryinfo.json"
capnp decode countryinfo.capnp CountryList < countryinfo_capnp.bin | grep -q 'name = "brazil"'
capnp decode --packed countryinfo.capnp CountryList < countryinfo_capnp_packed.bin | grep -q 'name = "brazil"'
openssl asn1parse -inform DER -in countryinfo.der > /dev/null
echo 'flatc, capnp, openssl asn1parse: ok'

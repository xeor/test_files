#!/bin/sh
# Run (hours; MAXCPUS caps the threads): _script/container.sh crypto/collision sh _script/cpc_build.sh
# md5_cpc_{a,b}.sh: MD5 chosen-prefix collision (hashclash cpc.sh); different prefixes, same MD5, different SHA-256.
# Works in ../cpc_workdir (kept if interrupted, removed on success).
set -eu
cd "$(dirname "$0")/.."
mkdir -p cpc_workdir
python3 _script/cpc.py prefix cpc_workdir
(cd cpc_workdir && /opt/hashclash-full/scripts/cpc.sh prefix_a prefix_b)
python3 _script/cpc.py split cpc_workdir/prefix_a.coll cpc_workdir/prefix_b.coll
rm -rf cpc_workdir
chmod 644 md5_cpc_*.sh
for f in md5_cpc_a.sh md5_cpc_b.sh; do printf '%s: %s\n' "$f" "$(sh "$f")"; done
md5sum md5_cpc_*.sh; sha256sum md5_cpc_*.sh

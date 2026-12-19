#!/bin/sh
# Run: _script/container.sh crypto/collision
# md5_collision_{good,evil}.sh: identical-prefix MD5 collision (hashclash md5_fastcoll); same MD5, different SHA-256,
#   and the script prints good or evil depending on one bit inside the collision block.
# sha1_shattered_{1,2}.pdf: the SHAttered pair (same SHA-1, different SHA-256).
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 _script/collision.py prefix "$tmp/prefix"
md5_fastcoll -p "$tmp/prefix" -o "$tmp/a" "$tmp/b" >/dev/null
python3 _script/collision.py split "$tmp/a" "$tmp/b"
for f in md5_collision_good.sh md5_collision_evil.sh; do printf '%s: %s\n' "$f" "$(sh "$f")"; done
cp /opt/shattered/shattered-1.pdf sha1_shattered_1.pdf
cp /opt/shattered/shattered-2.pdf sha1_shattered_2.pdf
test "$(sha1sum sha1_shattered_1.pdf | cut -d' ' -f1)" = "$(sha1sum sha1_shattered_2.pdf | cut -d' ' -f1)"
md5sum md5_collision_*.sh; sha1sum sha1_shattered_*.pdf
chmod 644 md5_collision_*.sh sha1_shattered_*.pdf

#!/bin/sh
# Runs a generator whose tools are not worth installing on the host.
# usage: _script/container.sh <dir> [command ...]
# Builds <dir>/_script/Containerfile, mounts the repo at /work and runs in /work/<dir> without network.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
dir=$(cd "$root/${1:?usage: $0 <dir> [command ...]}" && pwd)
shift
rel=${dir#"$root"/}
tag=localhost/test-files-$(printf %s "$rel" | tr / -)
podman build -t "$tag" -f "$dir/_script/Containerfile" "$dir/_script"
podman run --rm --network none -v "$root:/work" -w "/work/$rel" "$tag" "$@"

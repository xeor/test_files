#!/bin/sh
# Runs a generator whose tools are not worth installing on the host.
# usage: _script/container.sh <dir> [command ...]
# Builds <dir>/_script/Containerfile, mounts the repo at /work and runs in /work/<dir> without network.
# CONTAINER_RUN_ARGS adds podman run options, e.g. '--cap-add NET_ADMIN'.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
dir=$(cd "$root/${1:?usage: $0 <dir> [command ...]}" && pwd)
shift
rel=${dir#"$root"/}
tag=localhost/test-files-$(printf %s "$rel" | tr / -)
podman build -t "$tag" -f "$dir/_script/Containerfile" "$dir/_script"
# shellcheck disable=SC2086
podman run --rm --network none ${CONTAINER_RUN_ARGS:-} -v "$root:/work" -w "/work/$rel" "$tag" "$@"

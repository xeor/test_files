#!/bin/sh
# Packaged chart (.tgz), as pushed to a chart repository or OCI registry
set -eu
cd "$(dirname "$0")/.."
helm package helm/countryinfo -d helm

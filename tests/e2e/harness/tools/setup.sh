#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Setup of the harness "tools", run once in the online window, in the harness directory. Everything the `host` and
# `churn` runs install comes from here, because a run has no internet:
#
#   venv/        Python environment with pip and uv
#   wheels/      wheels without dependencies
#   npm/         npm tarballs without dependencies, named <name>-<version>.tgz
#   uv-cache/    uv's cache, filled with the same wheels. A run must copy it, because uv writes to its cache
#
# The versions are fixed so that every pass installs the same.
set -eu
umask 022
warm=$(mktemp -d)
WHEELS='six==1.16.0 idna==3.7 packaging==24.1'
TARBALLS='is-number@7.0.0 left-pad@1.3.0 ms@2.1.3 inherits@2.0.4 isarray@2.0.5 lodash@4.17.21'

python3 -m venv venv
venv/bin/pip install --quiet --disable-pip-version-check --no-deps uv==0.14.0
venv/bin/pip download --quiet --disable-pip-version-check --no-deps --only-binary :all: --dest wheels $WHEELS

mkdir -p npm
npm pack --silent --pack-destination npm $TARBALLS

UV_CACHE_DIR=$PWD/uv-cache venv/bin/uv pip install --quiet --python venv/bin/python --no-deps --target "$warm" $WHEELS

# A download that silently did nothing would only show up much later, as a strange failure of a run.
for file in venv/bin/uv wheels/six-1.16.0-py2.py3-none-any.whl npm/lodash-4.17.21.tgz uv-cache/CACHEDIR.TAG; do
  [ -s "$file" ] || { echo "setup.sh: $file is missing" >&2; exit 1; }
done

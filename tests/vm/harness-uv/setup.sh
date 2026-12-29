#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# An agent installed with `uv tool install`, which puts everything below $HOME and links it by absolute paths.
#
# uv uses Ubuntu's Python here. By default it may download one of its own, but from GitHub, and the owner allowed
# downloads from PyPI and npm only.
set -eu
python3 -m venv uv
uv/bin/pip install --quiet --disable-pip-version-check uv==0.14.0
UV_PYTHON_DOWNLOADS=never uv/bin/uv tool install --quiet --python /usr/bin/python3 pycowsay==0.0.0.2

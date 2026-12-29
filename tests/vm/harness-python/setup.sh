#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# A plain Python agent, installed as the README says: a virtual environment with a console script. Its first line names
# the interpreter by its absolute path, so it runs only if the tree was built where it is used.
set -eu
python3 -m venv venv
venv/bin/pip install --quiet --disable-pip-version-check markdown-it-py==3.0.0 mdurl==0.1.2

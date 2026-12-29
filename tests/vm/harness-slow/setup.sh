#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# A setup that installer.py can interrupt: it goes on only when the file below exists on the VM.
set -eu
echo >started
n=0
until [ -e /run/eval-i9/go ]; do
  n=$((n + 1))
  [ "$n" -lt 1500 ] || { echo "nobody told this script to go on" >&2; exit 1; }
  sleep 0.2
done
echo >finished

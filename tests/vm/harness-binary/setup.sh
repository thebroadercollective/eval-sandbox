#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# A single downloaded program: esbuild, a static Go binary. installer.py also uses it to see how Go resolves names.
set -eu
SHA512=f7297dd6b1f0fdca70302372b540f1c23d978c5a7130bd32f4700e1fda4d5500e942b0711f2d350f1faf68cbb437508a6bf473043da1078bbffe77dcf927770b
curl -fsSL --proto =https --retry 2 -o /tmp/agent.tgz https://registry.npmjs.org/@esbuild/linux-x64/-/linux-x64-0.25.0.tgz
echo "$SHA512  /tmp/agent.tgz" | sha512sum --check --quiet
tar -xzf /tmp/agent.tgz -C /tmp package/bin/esbuild
cp /tmp/package/bin/esbuild agent
chmod +x agent

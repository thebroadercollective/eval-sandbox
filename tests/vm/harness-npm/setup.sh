#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# A Node agent with a Node of its own in node/, laid out like the official archive that the README names. Both parts come
# from sources that the owner allowed: the program from Ubuntu's package `nodejs`, npm from the npm registry.
set -eu
SHA512=c7f0088c520a46596b85c6f8f1da943400199748a0f7ea8cb8df75469668dc26f6fb3ba26df87e2884a5ebe91557292d0f3db7d0929cdb4f14910c3032ac81fb
curl -fsSL --proto =https --retry 2 -o /tmp/npm.tgz https://registry.npmjs.org/npm/-/npm-10.8.2.tgz
echo "$SHA512  /tmp/npm.tgz" | sha512sum --check --quiet

mkdir -p node/bin node/lib/node_modules/npm
cp /usr/bin/node node/bin/node
tar -xzf /tmp/npm.tgz --strip-components=1 -C node/lib/node_modules/npm
chmod +x node/lib/node_modules/npm/bin/npm-cli.js
ln -s ../lib/node_modules/npm/bin/npm-cli.js node/bin/npm

PATH="$PWD/node/bin:$PATH" npm install --global --prefix "$PWD" --ignore-scripts --no-audit --no-fund which@4.0.0

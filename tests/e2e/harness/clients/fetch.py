# SPDX-License-Identifier: Apache-2.0
"""An ordinary HTTPS client in Python: nothing here says which certificates to trust."""

import sys
import urllib.request

with urllib.request.urlopen(sys.argv[1], timeout=20) as reply:
    sys.stdout.buffer.write(reply.read())

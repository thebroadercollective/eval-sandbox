# SPDX-License-Identifier: Apache-2.0
"""Which protocol a connection speaks, from its first bytes.

mitmproxy's own detection falls back to raw TCP on short or partial input, which skips every HTTP check. Relayed raw, a
TLS session would be end to end between the agent and a site, and the log would hold only ciphertext. So everything that
some TLS or web server accepts goes to the TLS or HTTP layer, however odd it looks; those refuse what they cannot parse.
"""

import re
from typing import Literal

_HTTP_ALPN = (b"http/1.1", b"http/1.0")
_MAX_REQUEST_LINE = 8192
_METHOD = rb"[ \t]*[A-Za-z_][!#$%&'*+.^_`|~0-9A-Za-z-]*"
# Not only HTTP/1.0 and 1.1: servers also answer "GET /" alone, tabs, a space in front, and other version numbers.
# HTTP/2 without TLS stays raw TCP, recorded byte for byte, because mitmproxy cannot parse it.
_REQUEST_LINE = re.compile(rb"(?!PRI \* HTTP/2)(?:[ \t]*GET[ \t]+/|" + _METHOD + rb"[ \t].*HTTP/\d)", re.DOTALL)
_UNFINISHED_REQUEST_LINE = re.compile(rb"[ \t]*(?:" + _METHOD + rb"(?:[ \t].*)?)?", re.DOTALL)


def classify(client: bytes, server: bytes, alpn: bytes | None) -> Literal["tls", "http", "tcp", "wait"]:
    """First match wins. "wait" asks for more bytes."""
    if tls := _tls(client):
        return tls
    if alpn in _HTTP_ALPN:
        return "http"
    if server:
        return "tcp"
    # Servers skip blank lines before a request.
    line, end, _ = client.lstrip(b"\r\n").partition(b"\n")
    if end:
        return "http" if _REQUEST_LINE.match(line) else "tcp"
    if _UNFINISHED_REQUEST_LINE.fullmatch(line):
        # Also before any byte has arrived: mitmproxy may ask then, and "tcp" would skip every check on the connection.
        return "wait" if len(client) <= _MAX_REQUEST_LINE else "http"
    return "tcp"


def _tls(client: bytes) -> Literal["tls", "wait"] | None:
    if not client:
        return None
    # A TLS record. Servers accept more than the usual 16 03 01. OpenSSL ignores the third byte, and an empty record of
    # type 14 in front of the hello. Go ignores a warning alert (15) in front of it, and any version below 10 00.
    if 0x14 <= client[0] <= 0x17 and client[1:2] < b"\x10":
        return "tls" if len(client) >= 3 else "wait"
    # A hello in SSLv2 format (two length bytes with the top bit set, 01, 03), which OpenSSL still accepts.
    if client[0] & 0x80 and b"\x01\x03".startswith(client[2:4]):
        return "tls" if len(client) >= 4 else "wait"
    return None

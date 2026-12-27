"""Which registry hosts exist and which requests may reach them. A security boundary.

`render.py` uses this module too, so it imports only the standard library.
"""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class RegistryHost:
    host: str
    addr: str
    policy: str


HOSTS: dict[str, tuple[RegistryHost, ...]] = {
    "pypi": (
        RegistryHost("pypi.org", "198.18.0.1", "pypi-index"),
        RegistryHost("files.pythonhosted.org", "198.18.0.2", "pypi-files"),
    ),
    "npm": (RegistryHost("registry.npmjs.org", "198.18.0.3", "npm"),),
}


@dataclass(frozen=True)
class Decision:
    refused: str | None  # reason, or None if allowed
    kind: str | None = None  # "index", "metadata" or "artifact"
    package: str | None = None
    version: str | None = None
    file: str | None = None


NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?"
VER = r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,63}"
HASH = r"/packages/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{60}/"
FILE = r"[A-Za-z0-9][A-Za-z0-9._+!-]{0,200}\.(?:whl|tar\.gz|zip|tar\.bz2|tgz|egg)"
N = r"[A-Za-z0-9][A-Za-z0-9._~-]{0,213}"
PKG = rf"(?P<name>(?:@{N}(?:/|%2[Ff]))?{N})"

PATTERNS = {  # tried in this order
    "pypi-index": [
        ("index", rf"/simple/(?P<name>{NAME})/?"),
        ("metadata", rf"/pypi/(?P<name>{NAME})(?:/(?P<version>{VER}))?/json"),
    ],
    "pypi-files": [
        ("metadata", rf"{HASH}(?P<file>{FILE})\.metadata"),
        ("artifact", rf"{HASH}(?P<file>{FILE})"),
    ],
    "npm": [
        ("artifact", rf"/{PKG}/-/(?P<file>[A-Za-z0-9][A-Za-z0-9._~+-]{{0,250}}\.tgz)"),
        ("metadata", rf"/{PKG}/(?P<version>[A-Za-z0-9][A-Za-z0-9._+~-]{{0,127}})"),
        ("index", rf"/{PKG}"),
    ],
}

_ARCHIVE_SUFFIXES = (".tar.gz", ".tar.bz2", ".zip", ".tgz", ".egg")


def decide(
    policy: str,
    host: str,
    *,
    scheme: str,
    method: str,
    http_version: str,
    authority: str,
    target: str,
    sni: str | None,
    headers: list[tuple[bytes, bytes]],
) -> Decision:
    """Check one request. The first failing check gives the reason."""
    if scheme != "https":
        return Decision("scheme")
    # isascii first: str.lower() maps some other characters, such as the Kelvin sign, to ASCII letters.
    if sni is None or not sni.isascii() or sni.lower() != host.lower():
        return Decision("sni")
    if method not in ("GET", "HEAD"):
        return Decision("method")
    if http_version not in ("HTTP/1.1", "HTTP/1.0"):
        return Decision("http_version")
    if authority:
        return Decision("absolute_url")
    hosts = [value.lower() for name, value in headers if name.lower() == b"host"]
    expected = host.lower().encode("ascii")
    if len(hosts) != 1 or hosts[0] not in (expected, expected + b":443"):
        return Decision("host_header")
    lengths = [value for name, value in headers if name.lower() == b"content-length"]
    if lengths not in ([], [b"0"]) or any(name.lower() == b"transfer-encoding" for name, _ in headers):
        return Decision("body")

    for kind, pattern in PATTERNS[policy]:
        match = re.fullmatch(pattern, target, re.ASCII)
        if match:
            return _allowed(policy, kind, match.groupdict())
    return Decision("path")


def _allowed(policy: str, kind: str, groups: dict[str, str | None]) -> Decision:
    package, version, file = groups.get("name"), groups.get("version"), groups.get("file")
    if policy == "npm":
        package = re.sub("%2[Ff]", "/", package)
        if file:
            prefix = package.rpartition("/")[2] + "-"
            if file.startswith(prefix):
                version = file.removeprefix(prefix).removesuffix(".tgz") or None
    elif file:
        package, version = _pypi_name_version(file)
    return Decision(None, kind, package, version, file)


def _pypi_name_version(file: str) -> tuple[str | None, str | None]:
    # These are what the file name claims; the hash of the bytes is the reliable identifier.
    if file.endswith(".whl"):
        fields = file.removesuffix(".whl").split("-")
        name, version = fields[:2] if len(fields) > 1 else (None, None)
    else:
        stem = next(file.removesuffix(s) for s in _ARCHIVE_SUFFIXES if file.endswith(s))
        name, dash, version = stem.rpartition("-")
        if not dash:
            name = version = None
    return name or None, version or None


# Lower-case name -> (name sent, pattern the whole value must match). Nothing else leaves the VM.
_FORWARDED = {
    b"accept": (b"Accept", rb"[A-Za-z0-9.+*/;=, -]{1,300}"),
    b"accept-encoding": (b"Accept-Encoding", rb"[A-Za-z0-9.;=, *-]{1,100}"),
    b"range": (b"Range", rb"bytes=(?:\d{1,12}-\d{0,12}|-\d{1,12})"),
    b"if-none-match": (b"If-None-Match", rb'(?:W/)?"[\x21\x23-\x7e]{1,128}"'),
    b"if-modified-since": (b"If-Modified-Since", rb"[A-Za-z]{3}, \d{2} [A-Za-z]{3} \d{4} \d{2}:\d{2}:\d{2} GMT"),
}


def upstream_headers(host: str, kind: str, headers: list[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
    """The only headers the registry sees. A bad or repeated header is dropped; the request is not refused for it."""
    names = [name.lower() for name, _ in headers]
    result = [(b"Host", host.encode("ascii")), (b"User-Agent", b"registry-proxy/1.0")]
    for name, value in headers:
        key = name.lower()
        if key not in _FORWARDED or names.count(key) != 1:
            continue
        sent_name, pattern = _FORWARDED[key]
        if re.fullmatch(pattern, value):
            result.append((sent_name, value))
    if kind == "artifact":
        # Uncompressed transfer, so that the logged hash is that of the file.
        result = [h for h in result if h[0] != b"Accept-Encoding"] + [(b"Accept-Encoding", b"identity")]
    return result

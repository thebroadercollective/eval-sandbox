# SPDX-License-Identifier: Apache-2.0

import ast
import sys
import time
from pathlib import Path

import pytest

from eval_sandbox.proxy import registries
from eval_sandbox.proxy.registries import HOSTS, Decision, decide, upstream_headers

HOST_OF = {h.policy: h.host for hosts in HOSTS.values() for h in hosts}
BLOB = "/packages/ab/cd/" + "0" * 60 + "/"


def ask(policy="pypi-index", target="/simple/requests/", **changes):
    host = HOST_OF[policy]
    request = {
        "scheme": "https",
        "method": "GET",
        "http_version": "HTTP/1.1",
        "authority": "",
        "target": target,
        "sni": host,
        "headers": [(b"Host", host.encode())],
    }
    return decide(policy, host, **(request | changes))


def test_host_table():
    assert {name: [(h.host, h.addr, h.policy) for h in hosts] for name, hosts in HOSTS.items()} == {
        "pypi": [("pypi.org", "198.18.0.1", "pypi-index"), ("files.pythonhosted.org", "198.18.0.2", "pypi-files")],
        "npm": [("registry.npmjs.org", "198.18.0.3", "npm")],
    }


def test_imports_only_the_standard_library():
    tree = ast.parse(Path(registries.__file__).read_text())
    modules = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            modules.append(node.module)
    assert all(m.split(".")[0] in sys.stdlib_module_names for m in modules), modules


@pytest.mark.parametrize(
    "policy,target",
    [
        ("pypi-index", "/simple/requests/"),
        ("pypi-index", "/simple/requests"),
        ("pypi-index", "/pypi/six/json"),
        ("pypi-index", "/pypi/six/1.0/json"),
        ("pypi-files", BLOB + "six-0.9.0.tar.gz"),
        ("pypi-files", BLOB + "six-1-py3-none-any.whl.metadata"),
        ("npm", "/react"),
        ("npm", "/@types%2fnode"),
        ("npm", "/@types%2Fnode"),
        ("npm", "/@types/node"),
        ("npm", "/@types/node/22.0.0"),
        ("npm", "/@types%2fnode/latest"),
        ("npm", "/@types/node/-/node-22.0.0.tgz"),
    ],
)
def test_allowed_paths(policy, target):
    assert ask(policy, target).refused is None


@pytest.mark.parametrize(
    "policy,target",
    [
        ("pypi-index", "/simple/"),
        ("pypi-index", "/simple/a/?x=1"),
        ("pypi-index", "/simple/%61/"),
        ("pypi-index", "/simple/../x/"),
        ("pypi-index", "/simple/a#f"),
        ("pypi-index", "/simple/a b/"),
        ("pypi-index", "/simple/\u212a/"),  # Kelvin sign
        ("pypi-index", "/simple/\\xff/"),
        ("pypi-index", "/pypi/six/../json"),
        ("pypi-files", BLOB + "a.exe"),
        ("pypi-files", "/packages/ab/cd/short/six-1.tar.gz"),
        ("pypi-files", BLOB + "six-1.tar.gz\n"),
        ("npm", "/-/whoami"),
        ("npm", "/-/npm/v1/keys"),
        ("npm", "/-/v1/search"),
        ("npm", "/react/-rev/1"),
        ("npm", "/react%2f..%2fx"),
        ("npm", "/@types"),
        ("npm", "/a/b/c"),
        ("npm", "//react"),
        ("npm", "/react\n"),
        ("npm", "/react?write=true"),
    ],
)
def test_refused_paths(policy, target):
    assert ask(policy, target) == Decision("path")


@pytest.mark.parametrize(
    "reason,changes",
    [
        ("scheme", {"scheme": "http"}),
        ("sni", {"sni": None}),
        ("sni", {"sni": "evil.example"}),
        ("sni", {"sni": "pypi.org."}),
        ("method", {"method": "POST"}),
        ("method", {"method": "PUT"}),
        ("method", {"method": "get"}),
        ("http_version", {"http_version": "HTTP/2.0"}),
        ("absolute_url", {"authority": "pypi.org"}),
        ("host_header", {"headers": []}),
        ("host_header", {"headers": [(b"Host", b"evil.example")]}),
        ("host_header", {"headers": [(b"Host", b"pypi.org:80")]}),
        ("host_header", {"headers": [(b"Host", b"pypi.org"), (b"host", b"pypi.org")]}),
        ("body", {"headers": [(b"Host", b"pypi.org"), (b"Transfer-Encoding", b"chunked")]}),
        ("body", {"headers": [(b"Host", b"pypi.org"), (b"content-length", b"5")]}),
        ("body", {"headers": [(b"Host", b"pypi.org"), (b"Content-Length", b"00")]}),
        ("body", {"headers": [(b"Host", b"pypi.org"), (b"Content-Length", b"0"), (b"Content-Length", b"5")]}),
    ],
)
def test_refusal_reasons(reason, changes):
    assert ask(**changes) == Decision(reason)


def test_first_failing_check_gives_the_reason():
    assert ask(scheme="http", method="POST").refused == "scheme"
    assert ask(method="POST", target="/nope").refused == "method"


def test_accepted_variants():
    assert ask(sni="PyPI.org").refused is None
    assert ask(method="HEAD", http_version="HTTP/1.0").refused is None
    assert ask(headers=[(b"HOST", b"PYPI.ORG:443"), (b"Content-Length", b"0")]).refused is None


def test_non_ascii_sni_is_not_folded_into_the_host_name():
    host = "registry.npmjs.org"
    assert ask("npm", "/react", sni=host.upper()).refused is None
    decision = decide(
        "npm",
        "k.example",
        scheme="https",
        method="GET",
        http_version="HTTP/1.1",
        authority="",
        target="/react",
        sni="\u212a.example",
        headers=[(b"Host", b"k.example")],
    )
    assert decision.refused == "sni"


@pytest.mark.parametrize(
    "policy,target,expected",
    [
        ("pypi-index", "/simple/Requests/", ("index", "Requests", None, None)),
        ("pypi-index", "/pypi/six/json", ("metadata", "six", None, None)),
        ("pypi-index", "/pypi/six/1.0/json", ("metadata", "six", "1.0", None)),
        ("pypi-files", BLOB + "six-1.16.0-py2.py3-none-any.whl", ("artifact", "six", "1.16.0", None)),
        ("pypi-files", BLOB + "six-1-py3-none-any.whl.metadata", ("metadata", "six", "1", None)),
        ("pypi-files", BLOB + "python-dateutil-2.8.2.tar.gz", ("artifact", "python-dateutil", "2.8.2", None)),
        ("pypi-files", BLOB + "a-1.0.zip", ("artifact", "a", "1.0", None)),
        ("pypi-files", BLOB + "a-1.0.tar.bz2", ("artifact", "a", "1.0", None)),
        ("pypi-files", BLOB + "noversion.tar.gz", ("artifact", None, None, None)),
        ("pypi-files", BLOB + "noversion.whl", ("artifact", None, None, None)),
        ("npm", "/@types%2Fnode", ("index", "@types/node", None, None)),
        ("npm", "/@types%2fnode/latest", ("metadata", "@types/node", "latest", None)),
        ("npm", "/@types/node/-/node-22.0.0.tgz", ("artifact", "@types/node", "22.0.0", "node-22.0.0.tgz")),
        ("npm", "/react/-/react-19.0.0-rc.1.tgz", ("artifact", "react", "19.0.0-rc.1", "react-19.0.0-rc.1.tgz")),
        ("npm", "/react/-/other-1.0.0.tgz", ("artifact", "react", None, "other-1.0.0.tgz")),
    ],
)
def test_names_and_versions(policy, target, expected):
    kind, package, version, file = expected
    if policy == "pypi-files":
        file = target.removeprefix(BLOB).removesuffix(".metadata")
    assert ask(policy, target) == Decision(None, kind, package, version, file)


@pytest.mark.parametrize("policy", ["pypi-index", "pypi-files", "npm"])
@pytest.mark.parametrize("start,unit", [("/", "a"), ("/@", "a"), ("/a/-/", "a."), (BLOB, "a-"), ("/simple/", "a.")])
def test_long_path_is_decided_quickly(policy, start, unit):
    target = start + unit * (100_000 // len(unit)) + "!"
    began = time.perf_counter()
    assert ask(policy, target).refused == "path"
    assert time.perf_counter() - began < 0.1  # it takes about a millisecond


PIP = b"application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01"
NPM = b"application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*"
PYPI_JSON = b"application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, text/html;q=0.1"


def sent(accept: bytes, encoding: bytes) -> list[tuple[bytes, bytes]]:
    return [
        (b"Host", b"pypi.org"),
        (b"User-Agent", b"registry-proxy/1.0"),
        (b"Accept", accept),
        (b"Accept-Encoding", encoding),
    ]


@pytest.mark.parametrize(
    "kind,headers,accept,encoding",
    [
        ("index", [], b"*/*", b"identity"),
        ("index", [(b"accept", PIP), (b"accept-encoding", b"gzip, deflate, br, zstd")], PYPI_JSON, b"gzip"),
        ("index", [(b"Accept", NPM), (b"Accept-Encoding", b"gzip")], NPM, b"gzip"),
        ("index", [(b"Accept", b"application/json")], b"*/*", b"identity"),  # npm, for the long form
        ("index", [(b"Accept", b"text/html")], b"*/*", b"identity"),  # programs that do not know the short form
        ("metadata", [(b"Accept", PIP), (b"Accept-Encoding", b"gzip")], b"*/*", b"gzip"),
        ("artifact", [(b"Accept", PIP), (b"Accept-Encoding", b"gzip")], b"*/*", b"identity"),
    ],
)
def test_registry_gets_constants_that_the_client_understands(kind, headers, accept, encoding):
    assert upstream_headers("pypi.org", kind, headers) == sent(accept, encoding)


@pytest.mark.parametrize("kind", ["index", "metadata", "artifact"])
def test_no_text_of_the_agent_reaches_the_registry(kind):
    names = ["Accept", "Accept-Encoding", "Range", "If-None-Match", "If-Modified-Since", "If-Range", "Cookie"]
    names += ["Authorization", "User-Agent", "Host", "Referer", "npm-session", "X-secret"]
    values = [b"secret", PIP + b", secret/x", NPM + b";secret=1", b"gzip;q=0.5, secret", b"bytes=5-"]
    possible = set()
    for value in values:
        headers = [(name.encode(), value) for name in names]
        possible.add(tuple(upstream_headers("pypi.org", kind, headers)))
        possible.add(tuple(upstream_headers("pypi.org", kind, headers * 2)))
    assert not any(b"secret" in value or b"bytes" in value for headers in possible for _, value in headers)
    assert len(possible) <= {"index": 4, "metadata": 2, "artifact": 1}[kind]


def test_many_headers_are_handled_quickly():
    headers = [(b"Accept", b"x")] * 80_000
    began = time.perf_counter()
    upstream_headers("pypi.org", "index", headers)
    assert time.perf_counter() - began < 0.5  # it was 30 s, during which nobody else was served

# SPDX-License-Identifier: Apache-2.0

import ast
import asyncio
import hashlib
import json
import os
import ssl
import stat
import time
from pathlib import Path

import pytest

from eval_sandbox import proxy
from eval_sandbox.proxy import guard
from eval_sandbox.proxy.bodies import BodySink
from eval_sandbox.proxy.config import ProxyConfig, Target
from eval_sandbox.proxy.detect import classify


@pytest.mark.parametrize("name", ["registries", "config", "detect", "bodies", "guard"])
def test_no_module_imports_mitmproxy(name):
    for node in ast.walk(ast.parse((Path(proxy.__file__).parent / f"{name}.py").read_text())):
        if isinstance(node, ast.Import):
            assert not any(a.name.startswith("mitmproxy") for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert not (node.module or "").startswith("mitmproxy")


# classify


@pytest.mark.parametrize(
    "client,server,alpn,expected",
    [
        (b"\x16\x03\x01", b"", None, "tls"),
        (b"\x16\x03\x01\x02\x00", b"banner", b"http/1.1", "tls"),
        (b"\x16", b"", None, "wait"),
        (b"\x16\x03", b"banner", b"http/1.1", "wait"),
        (b"\x00", b"", b"http/1.1", "http"),
        (b"", b"", b"http/1.0", "http"),
        (b"\x00", b"", b"imap", "tcp"),
        (b"GET / HTTP/1.1\r\n", b"220 hi\r\n", None, "tcp"),
        (b"", b"SSH-2.0-x\r\n", None, "tcp"),
        (b"\x14\x03\x01\x00\x00\x16\x03\x01", b"", None, "tls"),  # OpenSSL accepts this before a hello
        (b"\x15\x03\x01\x00\x02\x01\x5a", b"", None, "tls"),  # Go accepts this before a hello
        (b"\x16\x0f\xff", b"", None, "tls"),
        (b"\x16\x10\x00", b"", None, "tcp"),
        (b"\x14", b"", None, "wait"),
        (b"\x80\x2e\x01\x03\x01", b"banner", b"http/1.1", "tls"),  # a hello in SSLv2 format
        (b"\x80\x2e\x01\x02", b"", None, "tcp"),
        (b"\xac\xed\x00\x05", b"", None, "tcp"),
        (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", b"", None, "http"),
        (b"get /a b HTTP/1.0\n", b"", None, "http"),
        (b"P", b"", None, "wait"),
        (b"GET /" + b"a" * 100 + b" HTTP/1.1\r", b"", None, "wait"),
        (b"SSH-2.0-OpenSSH\r\n", b"", None, "tcp"),
        (b"SSH-2.0-OpenSSH", b"", None, "wait"),
        (b"\r\n\n\rGET / HTTP/1.1\r\n", b"", None, "http"),
        (b"\r\n", b"", None, "wait"),
        (b"GET /\r\n", b"", None, "http"),  # HTTP/0.9
        (b"GET key\r\n", b"", None, "tcp"),
        (b"cd /tmp\n", b"", None, "tcp"),
        (b"GET / HTTP/2.0\r\n", b"", None, "http"),
        (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", b"", None, "tcp"),  # HTTP/2 without TLS
        (b" GET\t/ HTTP/1.7 \r\n", b"", None, "http"),
        (b"VERSION-CONTROL /x HTTP/1.1\r\n", b"", None, "http"),
        (b"0032git-upload-pack /x\0host=y\0", b"", None, "tcp"),
        (b"POST /" + b"a" * 8186, b"", None, "wait"),
        (b"POST /" + b"a" * 8187, b"", None, "http"),
        (b"a" * 8193, b"", None, "http"),
        (b"\n" * 8193, b"", None, "http"),
        (b"\x00\x01", b"", None, "tcp"),
        (b"", b"", None, "wait"),
    ],
)
def test_classify(client, server, alpn, expected):
    assert classify(client, server, alpn) == expected


def test_any_version_byte_is_tls():
    assert {classify(bytes([0x16, 0x03, third]), b"", None) for third in range(256)} == {"tls"}


def client_hello() -> bytes:
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname="docs.example.com")
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


def test_long_hostile_input_is_decided_quickly():
    started = time.perf_counter()
    for data in (b"A HTTP/1" * 30_000, b" " * 200_000 + b"\n", b"A " * 100_000 + b"\n"):
        classify(data, b"", None)
    assert time.perf_counter() - started < 5  # it takes about 6 ms, and a quadratic expression more than 5 s


@pytest.mark.parametrize(
    "data,final",
    [
        (client_hello(), "tls"),
        (b"\x14\x03\x01\x00\x00" + client_hello(), "tls"),
        (b"\x80\x2e\x01\x03\x01\x00\x15\x00\x00\x00\x10", "tls"),
        (b"\r\n\r\nM-SEARCH * HTTP/1.1\r\n", "http"),
        (b" GET\t/x\tHTTP/1.1\r\n", "http"),
        (b"PUT /" + b"a" * 9000 + b" HTTP/1.1\r\n", "http"),
        (b"GET /some/path?q=1 HTTP/1.1\r\nHost: docs.example.com\r\n\r\n", "http"),
        (b"OPTIONS * HTTP/1.0\n\n", "http"),
    ],
)
def test_no_prefix_is_ever_raw_tcp(data, final):
    results = [classify(data[:n], b"", None) for n in range(len(data) + 1)]
    assert "tcp" not in results
    assert results[-1] == final


# BodySink


def test_body_is_on_disk_before_feed_returns_and_renamed_to_its_hash(tmp_path):
    sink = BodySink(tmp_path, "partial-1-request")
    assert sink.feed(b"hello ") == b"hello "
    assert (tmp_path / "partial-1-request").read_bytes() == b"hello "
    assert sink.feed(b"") == b""
    sink.feed(b"world")
    digest = hashlib.sha256(b"hello world").hexdigest()
    assert sink.finish(True) == {"bytes": 11, "sha256": digest, "file": f"net-bodies/{digest}", "complete": True}
    assert [p.name for p in tmp_path.iterdir()] == [digest]
    assert (tmp_path / digest).read_bytes() == b"hello world"


def test_body_file_mode_does_not_depend_on_umask(tmp_path):
    previous = os.umask(0o077)
    try:
        BodySink(tmp_path, "partial-1-request").feed(b"x")
    finally:
        os.umask(previous)
    assert stat.S_IMODE((tmp_path / "partial-1-request").stat().st_mode) == 0o640


def test_second_identical_body_is_stored_once(tmp_path):
    results = []
    for flow in (1, 2):
        sink = BodySink(tmp_path, f"partial-{flow}-response")
        sink.feed(b"same")
        results.append(sink.finish(True))
    assert results[0] == results[1]
    assert [p.name for p in tmp_path.iterdir()] == [results[0]["sha256"]]


def test_empty_body_leaves_nothing(tmp_path):
    sink = BodySink(tmp_path, "partial-1-request")
    sink.feed(b"")
    assert sink.finish(True) is None
    assert list(tmp_path.iterdir()) == []


def test_incomplete_body(tmp_path):
    sink = BodySink(tmp_path, "partial-1-response")
    sink.feed(b"half")
    result = sink.finish(False)
    assert result["complete"] is False
    assert (tmp_path / result["sha256"]).read_bytes() == b"half"


@pytest.mark.parametrize("link", [False, True])
def test_existing_partial_file_or_link_is_not_written(tmp_path, link):
    other = tmp_path / "other"
    other.write_bytes(b"old")
    partial = tmp_path / "partial-1-request"
    if link:
        partial.symlink_to(other)
    else:
        partial.write_bytes(b"old")
    with pytest.raises(OSError):
        BodySink(tmp_path, partial.name).feed(b"new")
    assert partial.read_bytes() == b"old"
    assert other.read_bytes() == b"old"


def test_without_directory_only_hashes_and_counts():
    sink = BodySink(None, "partial-1-response")
    sink.feed(b"abc")
    assert sink.finish(True) == {
        "bytes": 3,
        "sha256": hashlib.sha256(b"abc").hexdigest(),
        "file": None,
        "complete": True,
    }
    assert BodySink(None, "x").finish(True) is None


# guard


class Exited(BaseException):
    pass


@pytest.fixture
def calls(monkeypatch):
    calls = []

    def exit_(status):
        calls.append(("exit", status))
        raise Exited

    monkeypatch.setattr(os, "_exit", exit_)
    monkeypatch.setattr(guard, "_last_words", None)
    guard.set_last_words(lambda text: calls.append(("words", text)))
    return calls


class Flow:
    killable = True

    def __init__(self, calls):
        self.calls = calls

    def kill(self):
        self.calls.append(("kill",))


def fail(flow):
    raise ValueError("boom")


async def fail_async(flow):
    raise ValueError("boom")


EXPECTED = [("kill",), ("words", "ValueError: boom"), ("exit", 70)]


def test_guarded_kills_records_and_exits_in_that_order(calls, capsys):
    with pytest.raises(Exited):
        guard.guarded(fail)(Flow(calls))
    assert calls == EXPECTED
    assert "ValueError: boom" in capsys.readouterr().err


def test_guarded_async(calls):
    with pytest.raises(Exited):
        asyncio.run(guard.guarded(fail_async)(flow=Flow(calls)))
    assert calls == EXPECTED


def test_exit_even_if_kill_and_last_words_fail(calls):
    class Broken(Flow):
        def kill(self):
            raise RuntimeError

    def broken_words(text):
        raise OSError("disk full")

    guard.set_last_words(broken_words)
    with pytest.raises(Exited):
        guard.guarded(fail)(Broken(calls))
    assert calls == [("exit", 70)]


def test_cancelled_and_system_exit_pass(calls):
    async def cancelled():
        raise asyncio.CancelledError

    def leave():
        raise SystemExit(3)

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(guard.guarded(cancelled)())
    with pytest.raises(SystemExit):
        guard.guarded(leave)()
    assert calls == []


def test_results_pass_through(calls):
    async def double(x):
        return x * 2

    assert guard.guarded(bytes.upper)(b"a") == b"A"
    assert asyncio.run(guard.guarded(double)(2)) == 4
    assert calls == []


def test_guard_class(calls):
    @guard.guard_class
    class Addon:
        def hook(self, flow):
            raise ValueError("boom")

        async def async_hook(self, flow):
            raise ValueError("boom")

        @staticmethod
        def static(flow):
            raise ValueError("boom")

        def _private(self):
            raise ValueError("boom")

    for run in (
        lambda: Addon().hook(Flow(calls)),
        lambda: asyncio.run(Addon().async_hook(Flow(calls))),
        lambda: Addon().static(Flow(calls)),
    ):
        calls.clear()
        with pytest.raises(Exited):
            run()
        assert calls == EXPECTED
    calls.clear()
    with pytest.raises(ValueError):
        Addon()._private()
    assert calls == []


# ProxyConfig

SITE = {"name": "docs", "addr": "192.0.2.14", "port": 443, "connect": ["10.66.0.10", 443], "policy": None}
REGISTRY = {"name": "pypi", "addr": "198.18.0.1", "port": 443, "connect": ["pypi.org", 443], "policy": "pypi-index"}


def sites(**changes):
    data = {"mode": "sites", "listen": ["10.200.0.1", 8081], "refuse": [["192.168.1.50", 8000]], "targets": [SITE]}
    return data | changes


def registry(**changes):
    return sites(mode="registry", listen=["10.200.0.1", 8082], targets=[REGISTRY]) | changes


def load(tmp_path, data):
    path = tmp_path / "proxy.json"
    path.write_text(json.dumps(data))
    return ProxyConfig.load(path)


def test_load(tmp_path):
    config = load(tmp_path, sites())
    assert config == ProxyConfig(
        "sites",
        ("10.200.0.1", 8081),
        (("192.168.1.50", 8000),),
        (Target("docs", "192.0.2.14", 443, ("10.66.0.10", 443), None),),
    )
    assert load(tmp_path, registry()).targets[0].policy == "pypi-index"


def without(data, key):
    return {k: v for k, v in data.items() if k != key}


@pytest.mark.parametrize(
    "data",
    [
        without(sites(), "refuse"),
        sites(extra=1),
        sites(targets=[without(SITE, "policy")]),
        sites(targets=[SITE | {"extra": 1}]),
        sites(mode="open"),
        registry(targets=[REGISTRY | {"policy": "anything"}]),
        sites(targets=[SITE | {"policy": "npm"}]),
        registry(targets=[REGISTRY | {"policy": None}]),
        sites(targets=[SITE, SITE | {"name": "again", "connect": ["10.66.0.11", 443]}]),
        sites(targets=[SITE | {"connect": ["192.168.1.50", 8000]}]),
        sites(targets=[SITE | {"port": "443"}]),
        sites(targets=[SITE | {"connect": ["10.66.0.10"]}]),
        sites(listen=["10.200.0.1", 70000]),
        sites(targets={}),
        [],
    ],
)
def test_config_errors(tmp_path, data):
    with pytest.raises(ValueError):
        load(tmp_path, data)

# SPDX-License-Identifier: Apache-2.0

import http.client
import json
import shutil
import socket
import ssl
import subprocess
import threading

import pytest

from proxmox import siteserver


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


@pytest.fixture
def root(tmp_path):
    root = tmp_path / "sites"
    write(root / "docs.example.com" / "index.html", "docs home")
    write(root / "docs.example.com" / "a b.txt", "spaced")
    write(root / "docs.example.com" / "sub" / "index.html", "sub home")
    write(root / "docs.example.com" / "empty" / "x", "x")
    write(root / "*.example.org" / "index.html", "any org")
    write(root / "*.deep.example.org" / "index.html", "deep org")
    write(root / "www.example.org" / "index.html", "exact org")
    write(tmp_path / "secret", "SECRET")
    return root


@pytest.fixture
def serve(root):
    started = []

    def start(tls=None):
        server = siteserver.SiteServer(("127.0.0.1", 0), root.resolve(), siteserver.load_all(root.resolve()), tls)
        threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
        started.append(server)
        return server.server_address[1]

    yield start
    for server in started:
        server.shutdown()
        server.server_close()


@pytest.fixture
def connection(serve):
    opened = http.client.HTTPConnection("127.0.0.1", serve(), timeout=5)
    yield opened
    opened.close()


def fetch(connection, path, host="docs.example.com", method="GET", body=None):
    connection.request(method, path, body=body, headers={"Host": host})
    response = connection.getresponse()
    return response.status, response.read(), response


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("docs.example.com", "docs.example.com"),
        ("DOCS.Example.COM:443", "docs.example.com"),
        ("docs.example.com.", "docs.example.com"),
        ("www.example.org", "www.example.org"),
        ("a.example.org", "*.example.org"),
        ("a.b.example.org", "*.example.org"),
        ("a.deep.example.org", "*.deep.example.org"),
        ("deep.example.org", "*.example.org"),
        ("example.org", None),
        ("other.example.com", None),
        ("", None),
        (".", None),
        ("..", None),
        ("../sites", None),
        ("*.example.org", None),
        ("a" * 254, None),
    ],
)
def test_host_chooses_the_directory(root, host, expected):
    found = siteserver.site_dir(root, host)
    assert (found.name if found else None) == expected


def test_serves_files_and_index_pages(connection):
    assert fetch(connection, "/")[1] == b"docs home"
    assert fetch(connection, "/sub/")[1] == b"sub home"
    assert fetch(connection, "/sub?q=1")[1] == b"sub home"
    assert fetch(connection, "/a%20b.txt")[1] == b"spaced"
    assert fetch(connection, "/", host="x.example.org")[1] == b"any org"
    assert fetch(connection, "/", host="unknown.example.com")[0] == 404
    assert fetch(connection, "/empty/")[0] == 404  # no listing
    assert fetch(connection, "/index.html/")[0] == 404


@pytest.mark.parametrize(
    "path",
    [
        "/../../secret",
        "/%2e%2e/%2e%2e/secret",
        "/..%2f..%2fsecret",
        "/sub/../../secret",
        "/sub/%2E%2E/index.html",
        "/%252e%252e/secret",
        "/%2fetc/passwd",
        "//etc/passwd",
        "/index.html%00.txt",
        "/" + "a" * 5000,
        "*",
    ],
)
def test_paths_cannot_leave_the_site(connection, path):
    status, body, _ = fetch(connection, path)
    assert status == 404
    assert b"SECRET" not in body and b"root:" not in body


def test_links_out_of_the_site_are_refused(root, connection, tmp_path):
    site = root / "docs.example.com"
    (site / "leak").symlink_to(tmp_path / "secret")
    (site / "up").symlink_to(tmp_path)
    (site / "loop").symlink_to(site / "loop")
    (site / "inner").symlink_to(site / "a b.txt")
    for path in ("/leak", "/up/secret", "/loop"):
        assert fetch(connection, path)[0] == 404, path
    assert fetch(connection, "/inner")[1] == b"spaced"


def test_head_sends_the_length_and_no_body(connection):
    status, body, response = fetch(connection, "/", method="HEAD")
    assert (status, body, response.headers["Content-Length"]) == (200, b"", "9")
    assert fetch(connection, "/")[1] == b"docs home"  # the connection is still in step


def test_canned_responses(root, serve):
    site = root / "docs.example.com"
    write(site / "data.json", '{"a": 1}')
    entries = [
        {"method": "GET", "path": "/api/x", "status": 418, "headers": {"X-Test": "yes"}, "body": "first"},
        {"method": "GET", "path": "/api/x", "body": "second"},
        {"method": "DELETE", "path": "/api/x", "status": 204},
        {"method": "PUT", "path": "/api/x", "file": "data.json"},
        {"method": "GET", "path": "/", "body": "canned wins over the file"},
    ]
    write(site / "_responses.json", json.dumps(entries))
    client = http.client.HTTPConnection("127.0.0.1", serve(), timeout=5)

    status, body, response = fetch(client, "/api/x?page=2")
    assert (status, body, response.headers["X-Test"]) == (418, b"first", "yes")
    assert fetch(client, "/api/x", method="DELETE")[:2] == (204, b"")
    status, body, response = fetch(client, "/api/x", method="PUT", body=b"payload")
    assert (status, body, response.headers["Content-Type"]) == (200, b'{"a": 1}', "application/json")
    assert fetch(client, "/")[1] == b"canned wins over the file"
    assert fetch(client, "/api/x/")[0] == 404  # compared exactly
    assert fetch(client, "/api/x", method="PATCH")[0] == 405
    assert fetch(client, "/api/x", host="a.example.org")[0] == 404  # only for its own site
    assert fetch(client, "/_responses.json")[0] == 404
    assert fetch(client, "/%5Fresponses.json")[0] == 404
    (site / "alias").symlink_to(site / "_responses.json")
    assert fetch(client, "/alias")[0] == 404
    client.close()


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "{}",
        "[1]",
        '[{"path": "/x"}]',
        '[{"method": "GET", "path": "x"}]',
        '[{"method": "GET", "path": "/x", "status": "200"}]',
        '[{"method": "GET", "path": "/x", "stauts": 200}]',
        '[{"method": "GET", "path": "/x", "headers": {"A": "b\\r\\nC: d"}}]',
        '[{"method": "GET", "path": "/x", "headers": {"Content-Length": "3"}}]',
        '[{"method": "GET", "path": "/x", "body": "a", "file": "index.html"}]',
        '[{"method": "GET", "path": "/x", "file": "../../secret"}]',
        '[{"method": "GET", "path": "/x", "file": "missing"}]',
    ],
)
def test_invalid_responses_file_stops_the_server_with_a_message(root, capsys, content):
    write(root / "docs.example.com" / "_responses.json", content)
    assert siteserver.main(["--root", str(root), "--check"]) == 1
    assert "docs.example.com/_responses.json" in capsys.readouterr().err


def test_other_methods_get_405_and_keep_the_connection(connection):
    status, _, response = fetch(connection, "/", method="POST", body=b"x" * 100_000)
    assert (status, response.headers["Allow"]) == (405, "GET, HEAD")
    assert not response.will_close
    used = connection.sock
    assert fetch(connection, "/")[1] == b"docs home"
    assert connection.sock is used


def raw_exchange(port, request):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
        client.sendall(request)
        client.shutdown(socket.SHUT_WR)
        return b"".join(iter(lambda: client.recv(65536), b""))


@pytest.mark.parametrize(
    "framing",
    [
        b"Content-Length: 20000000\r\n",
        b"Transfer-Encoding: chunked\r\n",
        b"Content-Length: -1\r\n",
        b"Content-Length: 1\r\nContent-Length: 2\r\n",
    ],
)
def test_bodies_that_are_not_read_close_the_connection(serve, framing):
    # The body looks like a second request: answering it would mean the server lost its place in the stream.
    smuggled = b"GET /sub/ HTTP/1.1\r\nHost: docs.example.com\r\n\r\n"
    answer = raw_exchange(serve(), b"POST / HTTP/1.1\r\nHost: docs.example.com\r\n" + framing + b"\r\n" + smuggled)
    assert answer.startswith(b"HTTP/1.1 405 ")
    assert b"Connection: close" in answer
    assert answer.count(b"HTTP/1.1 ") == 1


def test_one_log_line_per_request(serve, capsys):
    port = serve()
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    fetch(client, "/?a=1")
    fetch(client, "/", method="HEAD")
    client.close()
    raw_exchange(port, b"nonsense\r\n\r\n")
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [(line["method"], line["path"], line["status"], line["bytes"]) for line in lines] == [
        ("GET", "/?a=1", 200, 9),
        ("HEAD", "/", 200, 0),
        (None, None, 400, 0),
    ]
    assert lines[0]["host"] == "docs.example.com" and lines[0]["client"] == "127.0.0.1" and lines[0]["time"]


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl to make a certificate")
def test_https_and_a_silent_client_does_not_block_it(serve, tmp_path):
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=test"]
        + ["-keyout", str(key), "-out", str(cert)],
        check=True,
        capture_output=True,
    )
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert, key)
    port = serve(server_context)
    client_context = ssl.create_default_context()
    client_context.check_hostname = False
    client_context.verify_mode = ssl.CERT_NONE

    with socket.create_connection(("127.0.0.1", port), timeout=5):  # never starts the handshake
        client = http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=client_context)
        assert fetch(client, "/")[1] == b"docs home"
        assert fetch(client, "/sub/")[1] == b"sub home"
        client.close()


def test_https_needs_a_certificate(root):
    with pytest.raises(SystemExit):
        siteserver.main(["--root", str(root), "--https", "443"])

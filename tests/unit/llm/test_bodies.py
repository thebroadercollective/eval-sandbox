# SPDX-License-Identifier: Apache-2.0

import errno
import gzip
import hashlib
import threading

import pytest

from eval_sandbox.gateway import bodies
from eval_sandbox.gateway.bodies import BodyStore, read_body, read_part

DATA = b'{"model": "m"}' * 100
SHA = hashlib.sha256(DATA).hexdigest()


def names(root):
    return sorted(p.name for p in root.iterdir())


class FakeFile:
    """A file that takes at most `limit` bytes per write, or fails."""

    def __init__(self, file, limit=3, error=None):
        self.file, self.limit, self.error = file, limit, error

    def write(self, data):
        if self.error:
            raise self.error
        return self.file.write(data[: self.limit])

    def close(self):
        self.file.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def fake_open(monkeypatch, **kwargs):
    monkeypatch.setattr(bodies, "open", lambda *a, **k: FakeFile(open(*a, **k), **kwargs), raising=False)


def test_put_and_read_back(tmp_path):
    store = BodyStore(tmp_path)
    assert store.put(DATA) == {"sha256": SHA, "bytes": len(DATA)}
    assert read_body(tmp_path, SHA) == DATA
    assert names(tmp_path) == [f"{SHA}.gz"]


def test_same_body_twice(tmp_path):
    store = BodyStore(tmp_path)
    first = store.put(DATA)
    written = (tmp_path / f"{SHA}.gz").stat()
    assert store.put(DATA) == first
    assert (tmp_path / f"{SHA}.gz").stat().st_ino == written.st_ino
    assert names(tmp_path) == [f"{SHA}.gz"]


def test_compressed_file_does_not_depend_on_the_time(tmp_path):
    BodyStore(tmp_path).put(DATA)
    assert (tmp_path / f"{SHA}.gz").read_bytes() == gzip.compress(DATA, 6, mtime=0)


def test_large_bodies_are_compressed_lightly(tmp_path):
    large = b"some text " * 200_000
    ref = BodyStore(tmp_path).put(large)
    assert (tmp_path / f"{ref['sha256']}.gz").read_bytes() == gzip.compress(large, 1, mtime=0)
    assert read_body(tmp_path, ref["sha256"]) == large


def test_two_threads_store_the_same_body(tmp_path, monkeypatch):
    barrier = threading.Barrier(2)
    real = bodies.os.replace

    def replace(src, dst):
        barrier.wait(timeout=5)  # both have written their temporary file
        real(src, dst)

    monkeypatch.setattr(bodies.os, "replace", replace)
    errors = []

    def put():
        try:
            BodyStore(tmp_path).put(DATA)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=put) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    assert read_body(tmp_path, SHA) == DATA
    assert names(tmp_path) == [f"{SHA}.gz"]


def test_short_writes_are_retried(tmp_path, monkeypatch):
    fake_open(monkeypatch, limit=3)
    store = BodyStore(tmp_path)
    store.put(DATA)
    assert read_body(tmp_path, SHA) == DATA
    part = store.open_part("x")
    part.write(b"0123456789")
    part.write(b"abc")
    assert read_part(tmp_path, "x") == b"0123456789abc"


@pytest.mark.parametrize("kwargs", [{"error": OSError(errno.ENOSPC, "full")}, {"limit": 0}])
def test_full_disk(tmp_path, monkeypatch, kwargs):
    fake_open(monkeypatch, **kwargs)
    store = BodyStore(tmp_path)
    with pytest.raises(OSError):
        store.put(DATA)
    assert names(tmp_path) == []
    with pytest.raises(OSError):
        store.open_part("x").write(b"abc")


def test_part(tmp_path):
    store = BodyStore(tmp_path)
    part = store.open_part("ex1")
    part.write(b"one ")
    # On disk at once: it is the evidence if the gateway dies.
    assert read_part(tmp_path, "ex1") == b"one "
    part.write(b"two")
    ref, content = part.finish()
    assert content == b"one two"
    assert ref == {"sha256": hashlib.sha256(content).hexdigest(), "bytes": 7}
    assert read_body(tmp_path, ref["sha256"]) == content
    assert read_part(tmp_path, "ex1") is None
    assert names(tmp_path) == [f"{ref['sha256']}.gz"]


def test_check_writable(tmp_path):
    BodyStore(tmp_path).check_writable()
    assert names(tmp_path) == []
    with pytest.raises(OSError):
        BodyStore(tmp_path / "missing").check_writable()

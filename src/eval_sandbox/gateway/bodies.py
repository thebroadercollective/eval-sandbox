# SPDX-License-Identifier: Apache-2.0
"""Request and reply bodies on disk, named by their SHA-256."""

import errno
import gzip
import hashlib
import os
import secrets
import tempfile
from pathlib import Path
from typing import BinaryIO

LARGE = 1024 * 1024  # bigger bodies are compressed lightly: 4 times faster, and about a quarter larger


def _write_all(file: BinaryIO, data: bytes) -> None:
    # A raw write on a nearly full disk can return a short count without raising.
    view = memoryview(data)
    while view:
        written = file.write(view)
        if not written:
            raise OSError(errno.ENOSPC, "write made no progress")
        view = view[written:]


class BodyStore:
    def __init__(self, root: Path):
        self.root = Path(root)

    def check_writable(self) -> None:
        fd, name = tempfile.mkstemp(dir=self.root)
        os.close(fd)
        os.unlink(name)

    def put(self, data: bytes) -> dict:
        sha = hashlib.sha256(data).hexdigest()
        target = self.root / f"{sha}.gz"
        if not target.exists():
            # A name of its own, so that two requests storing the same body cannot mix their writes.
            tmp = self.root / f"{sha}.{secrets.token_hex(8)}.tmp"
            try:
                with open(tmp, "xb", buffering=0) as file:
                    _write_all(file, gzip.compress(data, 6 if len(data) <= LARGE else 1, mtime=0))
                os.replace(tmp, target)
            finally:
                tmp.unlink(missing_ok=True)
        return {"sha256": sha, "bytes": len(data)}

    def open_part(self, exchange_id: str) -> "Part":
        return Part(self, exchange_id)


class Part:
    """A reply while it arrives. A file left by a crash is evidence and stays."""

    def __init__(self, store: BodyStore, exchange_id: str):
        self._store = store
        self._path = store.root / f"{exchange_id}.part"
        self._file = open(self._path, "ab", buffering=0)

    def write(self, chunk: bytes) -> None:
        _write_all(self._file, chunk)

    def finish(self) -> tuple[dict, bytes]:
        self._file.close()
        content = self._path.read_bytes()
        ref = self._store.put(content)
        self._path.unlink()
        return ref, content


def read_body(root: Path, sha256: str) -> bytes:
    return gzip.decompress((Path(root) / f"{sha256}.gz").read_bytes())


def read_part(root: Path, exchange_id: str) -> bytes | None:
    try:
        return (Path(root) / f"{exchange_id}.part").read_bytes()
    except FileNotFoundError:
        return None

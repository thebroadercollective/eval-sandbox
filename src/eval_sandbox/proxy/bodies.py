"""Records the bytes of one direction of one exchange while they pass."""

import hashlib
import os
from pathlib import Path


class BodySink:
    def __init__(self, directory: Path | None, partial: str):
        """With no directory the bytes are only hashed and counted."""
        self._directory = directory
        self._partial = partial
        self._hash = hashlib.sha256()
        self._size = 0

    def feed(self, chunk: bytes) -> bytes:
        """Return the chunk unchanged, after it has been written, so that it is on record before it is forwarded.

        The file is open only meanwhile: a few HTTP/2 connections can have more bodies in progress than a process may
        have files.
        """
        if not chunk:
            return b""
        if self._directory is not None:
            new = os.O_CREAT | os.O_EXCL if not self._size else 0
            fd = os.open(self._directory / self._partial, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | new, 0o640)
            try:
                if new:
                    os.fchmod(fd, 0o640)  # whatever the umask is
                rest = memoryview(chunk)
                while rest:
                    rest = rest[os.write(fd, rest) :]
            finally:
                os.close(fd)
        self._hash.update(chunk)
        self._size += len(chunk)
        return chunk

    def finish(self, complete: bool) -> dict | None:
        """The body object of the events, or None if no byte was seen."""
        if not self._size:
            return None
        digest = self._hash.hexdigest()
        file = None
        if self._directory is not None:
            source, target = self._directory / self._partial, self._directory / digest
            if target.exists():
                source.unlink()
            else:
                source.rename(target)
            file = f"net-bodies/{digest}"
        return {"bytes": self._size, "sha256": digest, "file": file, "complete": complete}

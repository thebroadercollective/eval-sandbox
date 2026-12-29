# SPDX-License-Identifier: Apache-2.0
"""Writing event logs: one JSON object per line, one writer per file."""

import base64
import json
import os
import re
import threading
import time
from collections.abc import Sequence
from datetime import UTC, datetime

# The beginning of every line that `EventWriter` writes: a reader can sort, filter and count without parsing JSON.
# The groups: ts, src, event, seq, pid (None for null), and the numbers in pids (None if the field is missing).
HEAD = re.compile(
    rb'\{"v":1,"ts":"([0-9T:.Z-]+)","run":"[^"]*","src":"([a-z]+)","event":"([a-z0-9_.]+)","seq":([0-9]{1,18}),'
    rb'"pid":(?:([0-9]+)|null)(?:,"pids":\[([0-9,]*)\])?,"conn":'
)


class LogWriteError(Exception):
    """The log cannot be written any more. The caller must stop passing traffic."""


def format_ts(epoch_seconds: float) -> str:
    return datetime.fromtimestamp(epoch_seconds, UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


class EventWriter:
    """Appends events to `path`. Safe to use from several threads."""

    def __init__(self, path: str | os.PathLike[str], src: str, run: str, *, first_seq: int = 1) -> None:
        self._src = src
        self._run = run
        self._seq = first_seq
        self._lock = threading.Lock()
        self._error: str | None = None
        self._fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o600)

    def emit(
        self,
        event: str,
        data: dict,
        *,
        ts: float | str | None = None,
        pid: int | None = None,
        pids: Sequence[int] | None = None,
        conn: str | None = None,
    ) -> None:
        """Write one event, or raise LogWriteError; after that every further call raises it too.

        `ts` is epoch seconds or a finished string, by default the current time. `pid` and `pids` can be passed on as
        the port owner returned them. `data` may contain `bytes`, but not as keys.
        """
        with self._lock:
            if self._error is not None:
                raise LogWriteError(self._error)
            record: dict = {
                "v": 1,
                "ts": ts if isinstance(ts, str) else format_ts(time.time() if ts is None else ts),
                "run": self._run,
                "src": self._src,
                "event": event,
                "seq": self._seq,
                "pid": pid,
            }
            if pids is not None and len(pids) > 1:
                record["pid"] = None
                record["pids"] = list(pids)
            record["conn"] = conn
            record["data"] = data
            # ensure_ascii escapes lone surrogates, so text from the agent can never make this fail.
            line = json.dumps(record, ensure_ascii=True, separators=(",", ":"), default=_encode_bytes).encode() + b"\n"
            try:
                written = os.write(self._fd, line)
            except OSError as e:
                self._error = f"cannot write the event log: {e}"
                raise LogWriteError(self._error) from e
            if written != len(line):
                # The file now ends in half a line. Anything written after it would be unreadable.
                self._error = f"cannot write the event log: only {written} of {len(line)} bytes were written"
                raise LogWriteError(self._error)
            self._seq += 1

    def close(self) -> None:
        with self._lock:
            if self._error is None:
                self._error = "the event log is closed"
                os.close(self._fd)


def _encode_bytes(value: object) -> str | dict[str, str]:
    if not isinstance(value, bytes):
        raise TypeError(f"{type(value).__name__} cannot be written to an event log")
    try:
        return value.decode()
    except UnicodeDecodeError:
        return {"b64": base64.b64encode(value).decode()}

"""`eval-sandbox log`: the event files of one run, merged in time order.

Nearly all text in them was chosen by the agent, and it is printed on the owner's terminal. Everything goes through
`_safe`. Audit times are up to a tick older than those of the other sources and have milliseconds only, so order
within a few milliseconds across sources means nothing.
"""

import base64
import fnmatch
import json
import os
import re
import shlex
import struct
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from eval_sandbox import constants, rundir, system

# The start of a line as `EventWriter` writes it, so that no line has to be parsed as JSON before it is printed.
_HEAD = re.compile(
    rb'\{"v":1,"ts":"([0-9T:.Z-]+)","run":"[^"]*","src":"([a-z]+)","event":"([a-z0-9_.]+)","seq":([0-9]{1,18}),'
    rb'"pid":(?:([0-9]+)|null)(?:,"pids":\[([0-9,]*)\])?,"conn":'
)
# Which file, where in it, and how long. Big-endian, so that lines with equal times stay in file order.
_PLACE = struct.Struct(">QBQI")


@dataclass(frozen=True, slots=True)
class Head:
    """What the filters see. A line that cannot be parsed has only `src`, taken from the name of its file."""

    src: str
    ts: str | None = None
    event: str | None = None
    pid: int | None = None
    pids: tuple[int, ...] = ()


def merged(run_dir: Path, keep: Callable[[Head], bool]) -> Iterator[bytes]:
    """The lines that `keep` accepts, in time order, without their newline.

    Only the sort key and the place of each line are held in memory; one bytes object each, since there can be millions.
    """
    paths = sorted(run_dir.glob("*.jsonl"))
    keys = []
    for number, path in enumerate(paths):
        # A line that cannot be parsed is sorted right after the last one before it that could.
        ts, src, seq, offset = b"", path.stem.encode(), 0, 0
        with open(path, "rb") as file:
            for line in file:
                found = _HEAD.match(line)
                if found:
                    ts, src, seq = found[1], found[2], int(found[4])
                    pids = tuple(int(p) for p in found[6].split(b",") if p) if found[6] else ()
                    pid = None if found[5] is None else int(found[5])
                    head = Head(src.decode(), ts.decode(), found[3].decode(), pid, pids)
                else:
                    head = Head(path.stem)
                if keep(head):
                    keys.append(b"\0".join((ts, src, _PLACE.pack(seq, number, offset, len(line)))))
                offset += len(line)
    keys.sort()
    files = [os.open(path, os.O_RDONLY) for path in paths]
    try:
        for key in keys:
            _, number, offset, length = _PLACE.unpack(key[-_PLACE.size :])
            yield os.pread(files[number], length, offset).removesuffix(b"\n")
    finally:
        for fd in files:
            os.close(fd)


# --- one line of text -------------------------------------------------------------------------------------------------


def _safe(text: str) -> str:
    """Nothing that a terminal acts on, or that reorders or hides text, gets through."""
    if text.isprintable():
        return text
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)


def _text(value: object) -> str:
    """A field of an event. Bytes that were not UTF-8 are stored as {"b64": ...}."""
    if value is None:
        return "-"
    if isinstance(value, dict) and value.keys() == {"b64"}:
        return base64.b64decode(value["b64"]).decode(errors="backslashreplace")
    return str(value)


def _words(*values: object) -> str:
    return " ".join(map(_text, values))


def _compact(data: object) -> str:
    return json.dumps(data, separators=(",", ":"))


def _address(addr: object, port: object) -> str:
    if port is None:
        return _text(addr)
    host = _text(addr)
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _connection(conn: str) -> str:
    """`tcp:<src>><original dst>#<n>` as "tcp <dst>"."""
    proto, _, rest = conn.partition(":")
    return f"{proto} {rest.partition('>')[2].partition('#')[0]}"


def _file(path: object, data: dict, name: str = "name") -> str:
    return f"inode {_text(data['inode'])} name {_text(data[name])}" if path is None else _text(path)


def _error(data: dict) -> str:
    return f" ERROR {_text(data['error'])}" if data.get("error") else ""


def _size(body: dict | None) -> int:
    return 0 if body is None else body["bytes"]


def _detail(event: str, data: dict, conn: str | None) -> str:
    match event:
        case "proc.exec" | "package.command":
            return shlex.join(map(_text, data["argv"]))
        case "shell.input":
            return f"< {_text(data['text'])}" + (" [cut]" if data["truncated"] else "")
        case "proc.fork":
            return f"-> {_text(data['child'])}"
        case "proc.exit":
            return f"signal {data['signal']}" if data["status"] is None else f"status {data['status']}"
        case "file.rename":
            return f"{_file(data['from'], data, 'from_name')} -> {_file(data['to'], data, 'to_name')}"
        case "file.create" | "file.delete" | "file.truncate":
            return _file(data["path"], data)
        case "net.connect":
            where = data["path"] if data.get("path") is not None else _address(data.get("addr"), data.get("port"))
            return _words(data["family"], where, data["result"])
        case "net.denied" | "net.dns_redirected":
            packet = _words(data["proto"], _address(data["dst"], data["dport"]))
            return f"{packet} {_text(data['reason'])}" if event == "net.denied" else packet
        case "conn.open":
            return f"{_connection(conn)} {_text(data['site'])}"
        case "conn.refused":
            return f"{_connection(conn)} {_text(data['reason'])}"
        case "dns.query":
            return _words(data["qname"], data["qtype"], "->", data["rcode"], *data["answers"])
        case "http.request":
            refused = f" REFUSED {_text(data['refused'])}" if data["refused"] is not None else ""
            return f"#{data['flow']} {_words(data['method'], data['url'])}{refused}"
        case "http.response":
            return f"#{data['flow']} {_text(data['status'])}"
        case "http.end":
            sizes = f"{_size(data['request_body'])}/{_size(data['response_body'])}"
            return f"#{data['flow']} {sizes}{_error(data)}"
        case "tcp.start":
            return f"#{data['flow']} {_text(data['site'])}"
        case "tcp.data":
            return f"#{data['flow']} {_words(data['from'], data['bytes'])}"
        case "tcp.end":
            return f"#{data['flow']} {_size(data['client_body'])}/{_size(data['server_body'])}{_error(data)}"
        case "ws.message":
            return f"#{data['flow']} {_words(data['from'], _size(data['body']))}"
        case "ws.end":
            return f"#{data['flow']} {_words(data['closed_by'], data['code'])}"
        case "package.fetch":
            return _words(data["registry"], data["name"], data["version"], data["sha256"])
        case "package.installed":
            return _words(data["ecosystem"], data["name"], data["version"], data["state"])
        case "llm.request":
            claimed = (data["claimed"] or {}).get("agent")
            claim = "" if claimed is None else f" claimed-agent={_text(claimed)}"
            return _words(data["exchange_id"], data["model"]) + claim
        case "llm.response":
            return _words(data["exchange_id"], data["status"], data["end_reason"])
        case "llm.denied":
            return _words(data["exchange_id"], data["rule"])
        case "proxy.fatal" | "log.error":
            return _text(data["error"])
    if event.startswith("run."):
        if "message" in data:
            return _text(data["message"])
        if data.get("reasons"):
            return _words(*data["reasons"])
    return _compact(data)


def render(event: dict) -> str:
    """One line: time of day (UTC), source, event, process, and what matters for that event."""
    pid = ",".join(map(str, event["pids"])) if "pids" in event else _text(event["pid"])
    detail = _detail(event["event"], event["data"], event["conn"])
    return _safe("  ".join((event["ts"][11:23], event["src"], event["event"], pid, detail)))


def _line(raw: bytes, as_json: bool) -> str:
    if not as_json:
        try:
            return render(json.loads(raw))
        except Exception:  # not an event as we know it: show what is there, never hide it
            pass
    # A line that EventWriter wrote is printable ASCII, so this leaves it as it is.
    return _safe(raw.decode(errors="backslashreplace"))


# --- the command ------------------------------------------------------------------------------------------------------


def _find_run(run: str | None) -> Path:
    root = Path(constants.LOG_ROOT)
    if run is not None:
        if not rundir.is_run_id(run) or not (root / run).is_dir():
            raise system.SandboxError(f"there is no run {_safe(run)}")
        return root / run
    found = [p for p in root.glob("*") if rundir.is_run_id(p.name) and p.is_dir()]
    if not found:
        raise system.SandboxError(f"there is no run in {root}")
    return max(found, key=lambda p: p.name)


def _time_prefix(value: str, run: str) -> str:
    """The start of a `ts` to compare with, as precise as what was typed.

    Accepts "2026-12-26T23:02[:12[.5]][Z]", or the time alone, which is the first such time from the start of the run.
    """
    found = re.fullmatch(
        r"(?:([0-9]{4}-[0-9]{2}-[0-9]{2})[T ])?([0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,6})?)?)Z?", value
    )
    try:
        if found is None:
            raise ValueError
        date, time = found.groups()
        datetime.fromisoformat(f"{date or '2000-01-01'}T{time}")  # refuses 25:00
    except ValueError:
        raise system.SandboxError(
            f"not a time: {_safe(value)} (use HH:MM[:SS] or YYYY-MM-DDTHH:MM[:SS], UTC)"
        ) from None
    if date is None:
        start = datetime.strptime(run[:15], "%Y%m%dt%H%M%S")
        day = start if time >= start.time().isoformat()[: len(time)] else start + timedelta(days=1)
        date = day.date().isoformat()
    return f"{date}T{time}"


def command(
    run: str | None,
    *,
    src: list[str] | None,
    event: str | None,
    pid: int | None,
    since: str | None,
    until: str | None,
    as_json: bool,
) -> int:
    run_dir = _find_run(run)
    first = None if since is None else _time_prefix(since, run_dir.name)
    last = None if until is None else _time_prefix(until, run_dir.name)

    def keep(head: Head) -> bool:
        if src and head.src not in src:
            return False
        if head.ts is None:  # nothing else is known about it, so no other filter may hide it
            return True
        return (
            (event is None or fnmatch.fnmatchcase(head.event, event))
            and (pid is None or pid == head.pid or pid in head.pids)
            and (first is None or head.ts[: len(first)] >= first)
            and (last is None or head.ts[: len(last)] <= last)
        )

    try:
        sys.stdout.flush()
        for raw in merged(run_dir, keep):
            sys.stdout.buffer.write(_line(raw, as_json).encode() + b"\n")
        sys.stdout.buffer.flush()
    except BrokenPipeError:  # `| head`
        # Otherwise Python complains when it flushes what is left, at exit.
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, sys.stdout.fileno())
        os.close(null)
    return 0

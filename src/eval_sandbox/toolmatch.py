# SPDX-License-Identifier: Apache-2.0
"""Which processes ran the tool calls in model replies. Works offline, on a run's `host.jsonl`.

A match rests on the text of the command, the time, and the ancestry of the process. Nothing is guessed: if several
processes or lines fit a call, all are listed, and a program that cannot be assigned to one line of a shell's input is
marked as unsure.
"""

import base64
import json
import math
import re
import shlex
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime
from functools import lru_cache
from itertools import accumulate
from pathlib import Path

from eval_sandbox.events import format_ts
from eval_sandbox.hostlog.dirindex import ROOTS
from eval_sandbox.portowner import CLIENT_SECONDS

# Seconds. Audit times come from a coarse clock and are cut, so they are older than those of other sources, never newer.
AUDIT_LAG = 0.006
# Times of input lines are cut to whole milliseconds.
_CUT = 0.00099

SHELLS = frozenset(("sh", "bash", "dash", "zsh", "ksh", "ash"))
# The same for files. The kernel follows links: a process started as /bin/sh has the `exe` /usr/bin/dash.
_SHELL_FILE = re.compile(r"(?:ba|da|z|k|mk|lk|a)?sh(?:93u?|-?\d[\d.]*)?(?:-static)?|busybox(?:-static)?")
# A file in one of these can be anything, whatever its name is, because the agent can write there.
_WRITABLE = tuple(root.agent + "/" for root in ROOTS)

# How well a text fits, best first. The lower two are both reported as "contained". COMMAND means that the text is where
# a command can start, ARGUMENT that it is somewhere else, as a path or a search pattern is.
_EQUAL, _ARGV, _COMMAND, _ARGUMENT, _CLAIMED = 4, 3, 2, 1, 0
_LABELS = {_EQUAL: "equal", _ARGV: "argv", _COMMAND: "contained", _ARGUMENT: "contained", _CLAIMED: "claimed"}

_WORD = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./-")
_QUOTING = re.compile(r"""['"\\$`]""")
# A control character after a command may have erased it (Ctrl-U). The mark at the end of pasted text does not.
_ERASING = re.compile(r"(?!\x1b\[201~)[\x00-\x08\x0b-\x1f\x7f]")
# What can stand directly before a command.
_LEAD = (
    r"(?:^|[\n;&|(){}!`\x00-\x08\x0b-\x1f\x7f]|\x1b\[200~"
    r"|(?<![\w./-])(?:if|then|elif|else|while|until|do|time|exec|eval|command|nohup|sudo|env|timeout\s+\S+|-l?c)\s)"
    r"\s{0,99}+(?:\w{1,99}+=\S{0,300}+\s{1,99}+){0,30}"  # with limits, or a line such as `;a=;a=;a=` would take hours
)
_BEFORE_COMMAND = re.compile(_LEAD + r"""["'\\]?\Z""")
_COMMAND_NAME = re.compile(_LEAD + r"""(?=["'\\]?([^\s"'\\;&|()<>{}!`]+))""")


# About as many microseconds, except for costs that stand for memory. A large honest run needs up to a fifth: 16,000
# requests of 400 subagents, or 8,000 commands that were typed into a few shells.
MAX_STEPS = 200_000_000


class TooLarge(Exception):
    """An agent has made a run in which comparing everything with everything would take hours."""


class Budget:
    """Limits the work on a run. Code whose work can grow with the square of the log, or faster, spends steps first."""

    left = MAX_STEPS
    cut = False  # whether something was left out

    def start(self) -> None:
        self.left = MAX_STEPS

    def spend(self, steps: int) -> None:
        if steps > self.left:
            self.cut = True
            raise TooLarge
        self.left -= steps


work = Budget()  # one for all, because a process rebuilds one run


@dataclass(frozen=True, slots=True)
class Exec:
    ts: float
    exe: str  # the file that really runs; empty if the log does not have it
    argv: tuple[str, ...]  # chosen by whoever started it, and so is the name of the program in it


@dataclass(frozen=True, slots=True)
class Line:
    """A line that a process read from its standard input."""

    ts: float
    text: str
    whole: bool  # False: a part is missing, or a terminal application may have edited the line
    at_exit: bool = False  # ended by the end of the process: `ts` can be that time, long after the line was read
    reader_known: bool = True  # False: the log does not say which program of the process read it


@dataclass(eq=False, slots=True)
class Proc:
    """One process from its start to its end. Two processes with the same id are two objects."""

    pid: int
    parent: "Proc | None" = field(repr=False)
    start: float
    end: float | None = None  # None: no exit record. Most signals leave none
    execs: list[Exec] = field(default_factory=list)
    lines: list[Line] = field(default_factory=list)
    children: list["Proc"] = field(default_factory=list, repr=False)

    def ancestors(self) -> Iterator["Proc"]:
        proc = self.parent
        while proc is not None:
            work.spend(1)
            yield proc
            proc = proc.parent


class Processes:
    def __init__(self, all: list[Proc], bad_lines: int = 0) -> None:
        self.all = all
        self.bad_lines = bad_lines  # events that could not be read, such as a last line that was cut off
        self._by_pid: dict[int, list[Proc]] = defaultdict(list)
        for proc in sorted(all, key=lambda p: p.start):
            self._by_pid[proc.pid].append(proc)

    def at(self, pid: int, ts: float) -> Proc | None:
        """The process that had this id at a time measured outside of audit."""
        for proc in reversed(self._by_pid.get(pid, ())):
            if proc.start <= ts:
                return proc if proc.end is None or ts < proc.end + AUDIT_LAG else None
        return None

    def started(self, pid: int, begin: float, end: float) -> Proc | None:
        """The first process that got this id in this time."""
        return next((p for p in self._by_pid.get(pid, ()) if begin < p.start <= end), None)


@dataclass(frozen=True)
class Call:
    key: tuple[str, int]  # exchange, block
    id: str | None
    input: object
    pid: int | None  # who sent the request, as the port owner returned it
    pids: tuple[int, ...]  # all that held the connection. The search for them began at `request_ts`
    request_ts: float
    window: tuple[float, float]  # first byte of the reply, request that carries the result (infinite if there is none)


# --- host.jsonl to processes ---

_ORDER = {"proc.fork": 0, "proc.exec": 1, "shell.input": 2, "proc.exit": 3}


def load_processes(path: Path) -> Processes:
    """Raises TooLarge if there are more than about two million events, which would take 3 GB of memory."""
    work.start()
    events = []
    bad = 0
    with open(path, "rb") as f:
        for raw in f:
            if b"proc." not in raw and b"shell.input" not in raw:
                continue
            work.spend(100)  # for its memory
            try:
                record = json.loads(raw)
                if record["event"] in _ORDER:
                    ts = datetime.fromisoformat(record["ts"]).timestamp()
                    events.append((ts, _ORDER[record["event"]], record["seq"], record["pid"], record["data"]))
            except (ValueError, KeyError, TypeError):
                bad += 1
    # The log is in the order in which calls ended. Within one tick of the audit clock, the kind tells what came first.
    events.sort(key=lambda e: e[:3])
    build = _Builder()
    for ts, kind, _, pid, data in events:
        (build.fork, build.exec, build.input, build.exit)[kind](ts, pid, data)
    return Processes(build.finish(), bad)


class _Builder:
    def __init__(self) -> None:
        self.all: list[Proc] = []
        self.last: dict[int, Proc] = {}  # the latest process with an id
        self.pieces: dict[Proc, list[Line]] = {}  # of a line that is not finished

    def new(self, pid: int, parent: Proc | None, ts: float) -> Proc:
        old = self.last.get(pid)
        if old is not None and old.end is None:
            old.end = ts
        proc = self.last[pid] = Proc(pid, parent, ts)
        self.all.append(proc)
        if parent is not None:
            parent.children.append(proc)
        return proc

    def alive(self, pid: int, ts: float, slack: float = 0) -> Proc | None:
        proc = self.last.get(pid)
        return proc if proc is not None and (proc.end is None or ts <= proc.end + slack) else None

    def adopt(self, parent: Proc | None, child: Proc) -> None:
        if parent is not None and parent is not child and child not in parent.ancestors():
            child.parent = parent
            parent.children.append(child)

    def fork(self, ts: float, pid: int, data: dict) -> None:
        caller = self.alive(pid, ts) or self.new(pid, None, ts)
        child = self.last.get(data["child"])
        if child is not None and child.start == ts and child.parent is None and not child.execs:
            self.adopt(caller, child)  # its own first fork has the same time and was logged before this one
        else:
            self.new(data["child"], caller, ts)

    def exec(self, ts: float, pid: int, data: dict) -> None:
        proc = self.alive(pid, ts)
        if proc is None:
            proc = self.new(pid, self.alive(data["ppid"], ts), ts)
        elif proc.parent is None and not proc.execs:
            self.adopt(self.alive(data["ppid"], ts), proc)
        proc.execs.append(Exec(ts, _text(data["exe"]), tuple(_text(a) for a in data["argv"])))

    def input(self, ts: float, pid: int, data: dict) -> None:
        # With slack, because the exit can have an older time than the last line.
        proc = self.alive(pid, ts, AUDIT_LAG) or self.new(pid, None, ts)
        whole = not (data["truncated"] or data.get("unresolved") or isinstance(data["text"], dict))
        end = data.get("end")
        pieces = self.pieces.setdefault(proc, [])
        pieces.append(Line(ts, _text(data["text"]), whole, end == "exit", data.get("exe", "") is not None))
        if end != "cut":
            self.line(proc, keep_empty=end == "limit")

    def line(self, proc: Proc, keep_empty: bool = False) -> None:
        pieces = self.pieces.pop(proc)
        text = "".join(p.text for p in pieces)
        # After "limit" nothing more is known. The empty line keeps later programs from being assigned to one before it.
        if text.strip() or keep_empty:
            whole, known = all(p.whole for p in pieces), all(p.reader_known for p in pieces)
            proc.lines.append(Line(pieces[-1].ts, text, whole, pieces[-1].at_exit, known))

    def exit(self, ts: float, pid: int, data: dict) -> None:
        if (proc := self.alive(pid, ts)) is not None:
            proc.end = ts

    def finish(self) -> list[Proc]:
        for proc, pieces in list(self.pieces.items()):
            pieces.append(Line(pieces[-1].ts, "", False))  # the rest never came
            self.line(proc)
        for proc in self.all:
            proc.children.sort(key=lambda p: p.start)
        return self.all


def _text(value: object) -> str:
    if isinstance(value, dict):  # not UTF-8. It can still show that a line was there and what else is in it
        return base64.b64decode(value["b64"]).decode(errors="replace")
    return value if isinstance(value, str) else ""


# --- How a text fits a command ---


def _name(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _is_shell_file(exe: str) -> bool:
    return _SHELL_FILE.fullmatch(_name(exe)) is not None and not exe.startswith(_WRITABLE)


def _shell_argv(ex: Exec) -> tuple[str, ...]:
    """The arguments from the name of the shell on, or nothing if this neither calls itself a shell nor is one."""
    argv = ex.argv[1:] if ex.argv and _name(ex.argv[0]) == "busybox" else ex.argv
    if argv and _name(argv[0]).lstrip("-") in SHELLS:
        return argv
    return argv if _is_shell_file(ex.exe) and not _name(ex.exe).startswith("busybox") else ()


def _pretends(ex: Exec) -> bool:
    """It calls itself a shell, but the log does not show that it is one. Then nobody knows if it ran the command."""
    return bool(_shell_argv(ex)) and not _is_shell_file(ex.exe)


def shell_c(ex: Exec) -> tuple[str, str | None] | None:
    """The command string and `$0` of `sh -c`, or None if this is something else."""
    argv = _shell_argv(ex)
    i, found = 1, False
    while i < len(argv) and re.fullmatch(r"[-+][A-Za-z]+|--[a-z-]+", argv[i]):
        option = argv[i]
        i += 1
        if option.startswith("--"):
            i += option in ("--rcfile", "--init-file")
            continue
        found = found or (option[0] == "-" and "c" in option)
        i += "o" in option.lower()
    if i < len(argv) and argv[i] in ("-", "--"):  # `system()` of recent C libraries runs `sh -c -- COMMAND`
        i += 1
    if not found or i >= len(argv):
        return None
    return argv[i], argv[i + 1] if i + 1 < len(argv) else None


def _script(argv: tuple[str, ...]) -> int:
    """Where the program is in `argv`. The kernel puts the `#!` line of a script first: `/usr/bin/env node /bin/npm`."""
    if argv and "/" in argv[0]:
        for i in (1, 2):
            if i < len(argv) and "/" in argv[i]:
                return i
            if i < len(argv) and re.fullmatch("-[A-Za-z]*c", argv[i]):
                break  # what follows is a command
    return 0


@lru_cache(maxsize=1024)
def _words(text: str) -> tuple[str, ...]:
    work.spend(2 * len(text) + len(text) ** 2 // 10_000)  # shlex adds each character to the word before it
    try:
        return tuple(shlex.split(text))
    except ValueError:
        return ()


def _same_argv(words: tuple[str, ...], argv: tuple[str, ...]) -> bool:
    return bool(words) and any(
        _name(argv[i]) == _name(words[0]) and argv[i + 1 :] == words[1:] for i in {0, _script(argv)} if i < len(argv)
    )


@dataclass(frozen=True)
class _Leaf:
    """A trimmed string from a tool call's input."""

    text: str
    lines: tuple[str, ...]  # trimmed, without blank ones
    head: str  # the start of the first line, up to the first character that quoting would change
    quoted: bool  # there is such a character
    program: str  # the file name in the first word of `head`


def _leaves(value: object) -> tuple[list[_Leaf], list[tuple[str, ...]]]:
    """All strings in the input, and all lists of strings, which may be the arguments of a program."""
    texts: dict[str, None] = {}
    vectors: dict[tuple[str, ...], None] = {}
    todo = [value]
    while todo:
        value = todo.pop()
        if isinstance(value, str):
            texts[value.strip()] = None
        elif isinstance(value, dict):
            todo.extend(value.values())
        elif isinstance(value, list):
            todo.extend(value)
            if value and all(isinstance(v, str) for v in value):
                vectors[tuple(value)] = None
    leaves = []
    for text in texts:
        lines = tuple(line for part in re.split(r"[\r\n]+", text) if (line := part.strip()))
        if lines:
            head = _QUOTING.split(lines[0], 1)[0]
            word = head.split(None, 1)[0] if head.strip() else ""
            leaves.append(_Leaf(text, lines, head, _QUOTING.search(text) is not None, _name(word) or word))
    return leaves, list(vectors)


def _contained(wanted: str, leaf: _Leaf, text: str, *, typed: bool) -> int:
    if not re.search("[A-Za-z]", wanted):
        return 0
    best = 0
    at = text.find(wanted)
    while at >= 0 and best < _COMMAND:
        end = at + len(wanted)
        apart = (at == 0 or text[at - 1] not in _WORD) and (end == len(text) or text[end] not in _WORD)
        work.spend(1 + len(wanted) // 1000 + (min(at, 300) + (len(text) - end) // 30 if apart else 0))
        if apart and not (typed and _ERASING.search(text, end)):
            best = _COMMAND if _BEFORE_COMMAND.search(text[max(0, at - 300) : at]) else _ARGUMENT
        at = text.find(wanted, at + 1)
    # `eval 'echo '"'"'hi'"'"''`: the command is one word, but its quotes had to be written differently.
    if not best and leaf.quoted and len(wanted) < len(text) and wanted in _words(text):
        best = 0 if typed and _ERASING.search(text) else _COMMAND
    return best


def _enough(found: dict[str, int]) -> bool:
    """A short word such as `src` or `test` says nothing when it is only an argument of some command."""
    return any(rank > _ARGUMENT or len(text) >= 8 or len(text.split()) > 1 for text, rank in found.items())


def _fit_exec(leaves: list[_Leaf], vectors: list[tuple[str, ...]], ex: Exec) -> dict[str, int]:
    found: dict[str, int] = {}
    command, argv = shell_c(ex), ex.argv
    for leaf in leaves:
        rank = 0
        if command is not None and leaf.head in command[0]:
            equal = command[0].strip() == leaf.text
            rank = _EQUAL if equal else _contained(leaf.text, leaf, command[0], typed=False)
        if rank < _ARGV and any(leaf.program in a for a in argv[:3]) and _same_argv(_words(leaf.text), argv):
            rank = _ARGV
        if rank:
            found[leaf.text] = rank
    for vector in vectors:
        if _same_argv(vector, argv):
            found[shlex.join(vector)] = _ARGV
    return found if _enough(found) else {}


def _fit_line(leaf: _Leaf, lines: list[Line], first: int, shell: bool) -> int:
    count = len(leaf.lines)
    if leaf.head not in lines[first].text or first + count > len(lines):
        return 0
    work.spend(count + len(leaf.text) // 500)
    block = lines[first : first + count]
    texts = tuple(line.text.strip() for line in block)
    if texts == leaf.lines and all(line.whole for line in block):
        return _EQUAL  # in any program, so that renamed shells and scripts for an interpreter count
    # With several lines, only the first can have something before the leaf and only the last something after it.
    return _contained("\n".join(leaf.lines), leaf, "\n".join(texts), typed=True) if shell else 0


def _programs_at(proc: Proc, ts: float) -> list[Exec]:
    """What this process can have been when it read a line, usually one program. A fork is what its parent was.

    An exec less than AUDIT_LAG before the line may in truth have come after it, so then the one before it counts too.
    """
    while True:
        work.spend(1 + len(proc.execs) // 3)
        before = [e for e in proc.execs if e.ts <= ts]
        if before or proc.parent is None:
            recent = [e for e in before if e.ts > ts - AUDIT_LAG]
            return before[-len(recent) - 1 :]
        proc, ts = proc.parent, proc.start


# --- Which line of its input made a shell start a program ---


@dataclass(frozen=True, slots=True)
class _Started:
    """A child, and the lines that may have started it: `first` to `last`. -1 is the time before the first line."""

    proc: Proc
    first: int
    last: int
    named: tuple[int, int] | None  # the first and last of these lines that name the program, if that can decide
    earlier: int | None  # if none of them names it: the latest line before them that runs a program of this name


class _Reader:
    """A process that reads commands.

    `bash` reads a pipe byte by byte, so it reads a line just before it runs it. `dash` reads up to 8 KB at once, so
    many lines have one time and the programs of all of them follow. A fork logged at `f` was in [f, f + AUDIT_LAG).

    Where the time leaves several lines, the names of the programs help. But a line can start programs that it does not
    name, through a function, a sourced file or the prompt. So names decide only if the lines name a program at least as
    often as it was started.
    """

    def __init__(self, proc: Proc) -> None:
        lines = proc.lines
        self.times = [line.ts for line in lines]
        # For each line the first one of its group. Lines in a group follow each other within AUDIT_LAG.
        self.groups: list[int] = []
        for i, ts in enumerate(self.times):
            self.groups.append(self.groups[-1] if i and ts - self.times[i - 1] < AUDIT_LAG else i)
        self.texts = [line.text for line in lines]
        work.spend(sum(map(len, self.texts)))
        self.runs = [Counter(_name(m) for m in _COMMAND_NAME.findall(text)) for text in self.texts]

        ranges = [self.range(child.start, lines) for child in proc.children]
        self.firsts = [first for first, _ in ranges]
        self.lasts = [last for _, last in ranges]
        same: dict[str, tuple[list[int], list[int]]] = defaultdict(lambda: ([], []))
        for child, (first, last) in zip(proc.children, ranges, strict=True):
            for name in _names(child)[:1]:
                same[name][0].append(first)
                same[name][1].append(last)
        mentions: dict[tuple[str, ...], tuple[list[int], list[int]]] = {}
        self.started: list[_Started] = []
        self.later: dict[int, list[_Started]] = defaultdict(list)  # by `earlier`
        for child, (first, last) in zip(proc.children, ranges, strict=True):
            named = earlier = None
            if names := _names(child):
                if names not in mentions:
                    mentions[names] = self.mentions(names)
                at, total = mentions[names]
                i, j = bisect_left(at, first), bisect_right(at, last)
                if i < j:
                    firsts, lasts = same[names[0]]
                    number = bisect_right(firsts, at[j - 1]) - bisect_left(lasts, at[i])
                    if number <= total[j] - total[i]:
                        named = at[i], at[j - 1]
                elif i and total[i] > total[i - 1]:
                    earlier = at[i - 1]
            started = _Started(child, first, last, named, earlier)
            self.started.append(started)
            if earlier is not None:
                self.later[earlier].append(started)

    def range(self, fork: float, lines: list[Line]) -> tuple[int, int]:
        last = bisect_right(self.times, fork + AUDIT_LAG) - 1
        first = -1
        if last >= 0:
            first = self.groups[last]
            if fork < self.times[first] + _CUT:
                first = self.groups[first - 1] if first else -1
        if last == len(lines) - 2 and lines[-1].at_exit:
            last += 1  # it was read at some time after the line before it
        return first, last

    def mentions(self, names: tuple[str, ...]) -> tuple[list[int], list[int]]:
        """The lines with one of the names in them, and how often all lines before each of these run it."""
        word = re.compile(rf"(?<![\w.-])(?:{'|'.join(map(re.escape, names))})(?![\w.-])")
        work.spend(sum(1 + len(text) // 50 for text in self.texts))
        at, total = [], [0]
        for i, text in enumerate(self.texts):
            if any(name in text for name in names) and word.search(text):
                at.append(i)
                total.append(total[-1] + sum(self.runs[i][name] for name in names))
        return at, total

    def programs(self, first: int, last: int, until: float) -> tuple[list[Proc], list[Proc]]:
        """The programs that these lines started, and those that they may have started."""
        sure, unsure = [], []
        near = self.started[bisect_left(self.lasts, first) : bisect_right(self.firsts, last)]
        work.spend(len(near) + sum(len(self.later.get(line, ())) for line in range(first, last + 1)))
        for s in near:
            low, high = s.named or (s.first, s.last)
            if first <= low and high <= last:
                sure.append(s.proc)
            elif s.named is None or (low <= last and high >= first):
                unsure.append(s.proc)
        # The shell may have read on while a line still ran: the rest of a loop that came slowly, or data for `read`.
        for line in range(first, last + 1):
            unsure += [s.proc for s in self.later.get(line, ()) if s.first > last and s.proc.start <= until]
        work.spend(200 * (len(sure) + len(unsure)))  # for the room in the result
        return sure, sorted(unsure, key=lambda p: p.start)


def _names(proc: Proc) -> tuple[str, ...]:
    """What a command line may call this program, best first. Nothing for a subshell, which never executes anything."""
    if not proc.execs:
        return ()
    exe, argv = proc.execs[0].exe, proc.execs[0].argv
    names = [_name(argv[_script(argv)]), _name(argv[0])] if argv else []
    return tuple(dict.fromkeys(name for name in (*names, _name(exe)) if name))


# --- Matching ---


@dataclass(eq=False)
class _Hit:
    proc: Proc
    ts: float
    rank: int
    text: str  # from the call's input: of the best rank the longest
    exe: str
    doubtful: bool  # it is not known to be the shell that it would have to be
    lines: range | None = None  # None: the process was started with the command
    programs: list[Proc] = field(default_factory=list)
    unsure: list[Proc] = field(default_factory=list)

    def __post_init__(self) -> None:
        work.spend(1000)  # for the room that it takes in the result

    def worth(self) -> tuple[bool, int]:
        """A shell can replace itself with its command, and a process that is not known to be a shell can start one."""
        return not self.doubtful and self.rank > _ARGUMENT, self.rank

    def spots(self) -> list[tuple[Proc, int | None]]:
        return [(self.proc, None)] if self.lines is None else [(self.proc, i) for i in self.lines]

    def as_dict(self) -> dict:
        return {
            "pid": self.proc.pid,
            "start": format_ts(self.proc.start),
            "exe": self.exe or None,
            "kind": "exec" if self.lines is None else "input",
            "ts": format_ts(self.ts),
            "match": _LABELS[self.rank],
            "programs": [{"pid": p.pid, "start": format_ts(p.start)} for p in self.programs],
            "programs_unsure": [{"pid": p.pid, "start": format_ts(p.start)} for p in self.unsure],
        }


def _best(found: dict[str, int]) -> tuple[int, str]:
    return max(((rank, text) for text, rank in found.items()), key=lambda x: (x[0], len(x[1])))


def _beats(a: _Hit, b: _Hit) -> bool:
    """Both are at the same place. Does `a` explain it better, so that `b` is only a part of it, such as a file name?"""
    work.spend(1 + (len(a.text) + len(b.text)) // 1000)
    if a.text == b.text or a.text in b.text:
        return False
    return b.text in a.text or a.rank > b.rank


class _Timeline[T]:
    """Things that processes did, in time order, each with its text.

    A call without a result has the rest of the run as its window, so all texts are searched as one string.
    """

    def __init__(self, entries: Iterable[tuple[float, Proc, T, str]]) -> None:
        self.entries = sorted(entries, key=lambda e: e[0])
        self.times = [e[0] for e in self.entries]
        self.text = "".join(e[3] + "\0" for e in self.entries)
        self.offsets = list(accumulate((len(e[3]) + 1 for e in self.entries), initial=0))

    def find(self, begin: float, end: float, words: set[str]) -> list[tuple[float, Proc, T, str]]:
        """The entries in this time that contain one of the words."""
        first, last = bisect_left(self.times, begin), bisect_right(self.times, end)
        found = set()
        for word in words:
            work.spend(1 + (self.offsets[last] - self.offsets[first]) // 300)
            at = self.text.find(word, self.offsets[first], self.offsets[last])
            while at >= 0:
                work.spend(1)
                i = bisect_right(self.offsets, at) - 1
                found.add(i)
                at = self.text.find(word, self.offsets[i + 1], self.offsets[last]) if i + 1 < last else -1
        return [self.entries[i] for i in sorted(found) if i < last]


class _Log:
    """Everything that a tool call can have caused."""

    def __init__(self, procs: Processes) -> None:
        self.execs = _Timeline((e.ts, p, e, "\0".join(e.argv)) for p in procs.all for e in p.execs)
        self.lines = _Timeline((line.ts, p, i, line.text) for p in procs.all for i, line in enumerate(p.lines))
        self.readers: dict[Proc, _Reader] = {}
        self.arg0: dict[str, list[tuple[float, Proc, Exec]]] = defaultdict(list)
        for ts, proc, ex, _ in self.execs.entries:
            if (command := shell_c(ex)) is not None and command[1]:
                self.arg0[command[1]].append((ts, proc, ex))

    def hits(self, call: Call) -> list[_Hit]:
        leaves, vectors = _leaves(call.input)
        begin, end = call.window[0] - AUDIT_LAG, call.window[1] + AUDIT_LAG
        started: dict[Proc, _Hit] = {}
        words = {leaf.program for leaf in leaves} | {_name(v[0]) for v in vectors}
        for ts, proc, ex, argv in self.execs.find(begin, end, words):
            work.spend(5 + (len(leaves) + len(vectors)) * (1 + len(argv) // 500))
            if found := _fit_exec(leaves, vectors, ex):
                rank, text = _best(found)
                # `sh -c X` was asked for, but `sh` can be a script or a link to anything.
                other = rank == _ARGV and _name(_words(text)[0]) in SHELLS and not _is_shell_file(ex.exe)
                hit = _Hit(proc, ts, rank, text, ex.exe, other or _pretends(ex))
                if proc not in started or hit.worth() > started[proc].worth():
                    started[proc] = hit
        hits = list(started.values())
        for ts, proc, i, line in self.lines.find(begin, end, {leaf.head for leaf in leaves}):
            work.spend(5 + len(leaves) * (1 + len(line) // 500))
            programs = _programs_at(proc, ts)
            shell = any(_shell_argv(e) and e in proc.execs for e in programs)
            suspects = [e for e in programs if _pretends(e)]
            exe = (suspects or programs or [Exec(ts, "", ())])[-1].exe
            by_length: dict[int, dict[str, int]] = defaultdict(dict)
            for leaf in leaves:
                if rank := _fit_line(leaf, proc.lines, i, shell):
                    by_length[len(leaf.lines)][leaf.text] = rank
            for count, found in by_length.items():
                if _enough(found):
                    # The log never names a reader in the first milliseconds of a program. Later, a thread may have read
                    # for the program that was there before.
                    just_begun = programs and programs[-1].ts > ts - AUDIT_LAG
                    known = just_begun or all(line.reader_known for line in proc.lines[i : i + count])
                    doubtful = bool(suspects) or not programs or not known
                    hit = _Hit(proc, ts, *_best(found), exe, doubtful, range(i, i + count))
                    if proc not in self.readers:
                        self.readers[proc] = _Reader(proc)
                    hit.programs, hit.unsure = self.readers[proc].programs(i, i + count - 1, end)
                    hits.append(hit)
        return hits


def match_all(calls: Iterable[Call], procs: Processes) -> dict[tuple[str, int], dict]:
    """For each call a dict with `status`, `decided_by`, `conflict`, `ancestry`, `hits` and `unrelated`.

    `status` is "none", "single" or "ambiguous". A hit of kind "exec" is a process that was started with the command;
    what it started is below it in the process tree. A hit of kind "input" is a process that read the command as a line,
    and its `programs` are the children it started for that line. `exe` is the file that really ran, or None if the log
    does not have it. A program that only calls itself a shell may have done anything with the command, so it is never
    "single".

    If there is too much to compare for a call, it is "ambiguous" without hits, and has `incomplete`: True.
    """
    calls = list(calls)
    try:
        found = _match_all(calls, procs)
    except TooLarge:
        found = {}
    cut = {"status": "ambiguous", "decided_by": None, "conflict": False, "ancestry": "unknown", "incomplete": True}
    return {call.key: found.get(call.key) or {**cut, "hits": [], "unrelated": []} for call in calls}


def _match_all(calls: list[Call], procs: Processes) -> dict[tuple[str, int], dict]:
    """The same, without the calls that are incomplete."""
    log = _Log(procs)
    senders: dict[tuple[str, int], _Senders] = {}
    related: dict[tuple[str, int], list[_Hit]] = {}
    unrelated: dict[tuple[str, int], list[_Hit]] = {}
    places: dict[tuple[Proc, int | None], list[_Hit]] = defaultdict(list)
    work.start()
    # Those with a long window last, so that they do not use up what the others need.
    for call in sorted(calls, key=lambda c: c.window[1] - c.window[0]):
        with suppress(TooLarge):
            senders[call.key] = _senders(call, procs)
            hits = log.hits(call)
            related[call.key] = [h for h in hits if senders[call.key].above(h.proc)]
            unrelated[call.key] = [h for h in hits if not senders[call.key].above(h.proc)]
    # What began after this can also belong to a call that was not finished.
    blind = min((c.window[0] - AUDIT_LAG for c in calls if c.key not in unrelated), default=math.inf)
    calls = [c for c in calls if c.key in unrelated]
    work.start()
    for call in calls:
        for hit in related[call.key]:
            hit.doubtful |= hit.ts >= blind
            for spot in hit.spots():
                places[spot].append(hit)

    # A file name inside another call's command is not a match, nor is a line inside another call's block.
    for group in (related, unrelated):
        for key, hits in group.items():
            group[key] = [
                h for h in hits if not any(_beats(o, h) for s in h.spots() for o in places.get(s, ()) if o is not h)
            ]

    below = _Below(related)
    contested = set()
    for call in calls:
        hits = below.outermost(related[call.key])
        explained = {h: below.other_call(call, h, senders[call.key]) for h in hits}
        if hits and all(explained.values()):
            # `npm test` was asked for, but the only one was started by another call's `npm run all`. Both are possible.
            contested.add(call.key)
            hits = [h for h in hits if explained[h] == "perhaps" or (h.lines is None and h.rank >= _ARGV)]
        else:
            hits = [h for h in hits if not explained[h]]
        related[call.key] = hits

    holders: dict[tuple[Proc, int | None], set[tuple[str, int]]] = defaultdict(set)
    for key, hits in related.items():
        for hit in hits:
            for spot in hit.spots():
                holders[spot].add(key)

    results = {}
    for call in calls:
        hits = related[call.key]
        highest = max((h.rank for h in hits), default=0)
        top = [h for h in hits if h.rank == highest]
        shared = any(len(holders[spot]) > 1 for hit in top for spot in hit.spots())
        # That a path occurs in some command is worth reporting, but the agent may have run that command for itself.
        weak = highest == _ARGUMENT and all(len(h.text.split()) == 1 for h in top)
        if len(top) == 1 and not (shared or weak or top[0].doubtful or call.key in contested):
            status, hits = "single", top
        elif top:
            # Weaker matches stay in the list: two agents can have wrapped the same command differently.
            status, hits = "ambiguous", [h for h in hits if h.rank >= min(highest, _COMMAND)]
        else:
            status = "none"
        results[call.key] = {
            "status": status,
            "decided_by": None,
            "conflict": False,
            "ancestry": "checked" if senders[call.key].top else "unknown",
            "hits": [h.as_dict() for h in hits],
            "unrelated": [h.as_dict() for h in unrelated[call.key]],
        }
        related[call.key] = hits
    _apply_arg0(calls, log, senders, related, results, blind)
    return results


@dataclass(frozen=True)
class _Senders:
    """Who may have sent a request. What the call started is below one of `top`. If that is empty, nothing is known."""

    top: frozenset[Proc] = frozenset()
    inner: frozenset[Proc] = frozenset()  # below those. They held the connection too

    def above(self, proc: Proc) -> bool:
        return not self.top or any(a in self.top for a in proc.ancestors())


def _senders(call: Call, procs: Processes) -> _Senders:
    """An agent that starts a program while it talks to the model has a child that holds the connection until its exec.

    The sender is one of the holders, since it waits for the reply. A child of another holder can be left out: if it was
    the sender after all, what it started is below the other one as well.
    """
    pids = call.pids or (() if call.pid is None else (call.pid,))
    work.spend(len(pids))
    late = call.request_ts, call.request_ts + CLIENT_SECONDS
    found = {procs.at(pid, call.request_ts) or procs.started(pid, *late) for pid in pids}
    if None in found:
        return _Senders()
    top = frozenset(p for p in found if not any(a in found for a in p.ancestors()))
    if any(p.start > call.request_ts for p in top):
        return _Senders()  # it came after the request, and from a process that is not among the holders
    return _Senders(top, frozenset(found) - top)


class _Below:
    """What runs below the processes that calls were matched with. `npm run` and `make`, for example, start shells."""

    def __init__(self, hits: dict[tuple[str, int], list[_Hit]]) -> None:
        self.started: dict[Proc, set[tuple[str, int]]] = defaultdict(set)  # process -> calls that it is a hit of
        self.programs: dict[Proc, set[tuple[str, int]]] = defaultdict(set)  # process -> calls that it is a program of
        for key, found in hits.items():
            for hit in found:
                if hit.rank < _COMMAND:
                    continue
                if hit.lines is None:
                    self.started[hit.proc].add(key)
                for proc in (*hit.programs, *hit.unsure):
                    self.programs[proc].add(key)

    def outermost(self, hits: list[_Hit]) -> list[_Hit]:
        """Without the hits below other hits of the same call: `sh -c "npm test"` also starts `npm test`."""
        roots = {h.proc for h in hits if h.lines is None and h.rank >= _COMMAND}
        programs = {p for h in hits if h.rank >= _COMMAND for p in (*h.programs, *h.unsure)}
        return [
            h
            for h in hits
            if h.proc not in programs and not any(a in roots or a in programs for a in h.proc.ancestors())
        ]

    def other_call(self, call: Call, hit: _Hit, senders: _Senders) -> str | None:
        """Was this process started by the process of another call? Then that explains it, and the answer is "yes".

        That is not so for a shell that one call started and a later one writes to. If the sender is not certain, the
        other call may have started the agent that made this one. Then the answer is "perhaps".
        """
        if hit.lines is not None and hit.proc.start < call.window[0] - AUDIT_LAG:
            return None
        inner = False
        for proc in (hit.proc, *hit.proc.ancestors()):
            if proc in senders.top:
                return None
            others = self.programs.get(proc, set()) | (self.started.get(proc, set()) if proc is not hit.proc else set())
            work.spend(len(others))
            if others - {call.key}:
                known = proc.start > call.request_ts or (senders.top and not inner)
                return "yes" if known else "perhaps"
            inner = inner or proc in senders.inner
        return None


def _apply_arg0(
    calls: list[Call],
    log: _Log,
    senders: dict[tuple[str, int], _Senders],
    listed: dict[tuple[str, int], list[_Hit]],
    results: dict[tuple[str, int], dict],
    blind: float,
) -> None:
    """Some agents pass the id of the call as `$0`. This claim can decide what the text leaves open, not overrule it."""
    claimed: dict[tuple[str, int], dict[Proc, _Hit]] = {}
    claims: Counter[Proc] = Counter()  # ids are not unique if an agent counts them
    for call in calls:
        work.spend(len(log.arg0.get(call.id or "", ())))
        claimed[call.key] = {
            proc: _Hit(proc, ts, _CLAIMED, "", ex.exe, _pretends(ex) or blind < math.inf)
            for ts, proc, ex in log.arg0.get(call.id or "", ())
            if call.window[0] - AUDIT_LAG <= ts <= call.window[1] + AUDIT_LAG and senders[call.key].above(proc)
        }
        claims.update(claimed[call.key].keys())
    taken = {hit.proc for hits in listed.values() for hit in hits}
    for call in calls:
        result, claim = results[call.key], claimed[call.key]
        if result["status"] == "single":
            result["conflict"] = bool(claim) and listed[call.key][0].proc not in claim
            continue
        found = [h for h in listed[call.key] if h.lines is None and h.proc in claim]
        if result["status"] == "none" and len(claim) == 1:
            found = [h for h in claim.values() if h.proc not in taken]
        if len(found) == 1 and claims[found[0].proc] == 1:
            if not found[0].doubtful:
                result.update(status="single", decided_by="arg0", hits=[found[0].as_dict()])
            elif result["status"] == "none":
                result.update(status="ambiguous", hits=[found[0].as_dict()])

"""Package manager runs, and packages that appear on disk (R11).

The second does not depend on the first, so a renamed tool, a cache or a local file is covered too.
"""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from posixpath import basename, dirname

from eval_sandbox.events import format_ts
from eval_sandbox.hostlog.proctree import Command, Proc

type Emit = Callable[[str, int, int | None, dict], None]  # event, ts_ms, pid, data

MANAGERS = {
    *("pip", "pipx", "uv", "uvx", "poetry"),
    *("npm", "npx", "pnpm", "yarn"),
    *("cargo", "gem", "go", "conda"),
    *("apt", "apt-get", "dpkg"),
}
_NODE_SCRIPTS = {"npm-cli.js": "npm", "npx-cli.js": "npx"}
_NODE_VALUE_OPTIONS = {"-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions"}
_NODE_CODE_OPTIONS = {"-e", "--eval", "-p", "--print", "-pe"}

_DIST_INFO = re.compile(r"[^~.].*\.dist-info", re.DOTALL)
_NPM_FILE = re.compile(r"(.*/node_modules/((?:@[^/]+/)?[^/@.][^/]*))/package\.json", re.DOTALL)
_BUILD_DIR = re.compile(r"pip-build-env-.*|builds-v\d+", re.DOTALL)
_SITE_DIRS = ("site-packages", "dist-packages")

_MAX_ARGV = 8_192  # bytes that a command keeps in memory, with _ARG_COST for each argument
_ARG_COST = 48
_MAX_RUNNING = 8_192  # commands; twice as many as processes can live at the same time
_MAX_VERSION = 256


def classify(argv: list[bytes | None]) -> tuple[str, list[bytes | None]] | None:
    """The package manager that a command line starts, and the arguments after it."""
    if not argv:
        return None
    program = _base(argv[0])
    if re.fullmatch(r"python[\d.]*", program):
        found = _python_target(argv)
    elif program == "node":
        found = _node_target(argv)
    elif re.fullmatch(r"ruby[\d.]*", program):  # gem is a Ruby script
        found = _first_argument(argv)
    else:
        found = program, argv[1:]
    if found is None:
        return None
    name, rest = found
    name = "pip" if re.fullmatch(r"pip[\d.]*", name) else name
    return (name, rest) if name in MANAGERS else None


def _base(arg: bytes | None) -> str:
    return basename((arg or b"").decode(errors="replace"))


def _beginning(argv: list[bytes | None]) -> list[bytes | None]:
    size = 0
    for n, arg in enumerate(argv):
        size += len(arg or b"") + _ARG_COST
        if size > _MAX_ARGV:
            return argv[:n]
    return argv


def _first_argument(argv: list[bytes | None]) -> tuple[str, list[bytes | None]] | None:
    for i, arg in enumerate(argv[1:], 1):
        if not (arg or b"").startswith(b"-"):
            return _base(arg), argv[i + 1 :]
    return None


def _python_target(argv: list[bytes | None]) -> tuple[str, list[bytes | None]] | None:
    i = 1
    while i < len(argv):
        arg = (argv[i] or b"").decode(errors="replace")
        i += 1
        if arg == "--":
            return (_base(argv[i]), argv[i + 1 :]) if i < len(argv) else None
        if arg == "-" or not arg.startswith("-"):
            return _base(arg.encode()), argv[i:]
        if arg.startswith("--"):
            i += arg == "--check-hash-based-pycs"
            continue
        # Short options can be joined, and the first one that takes a value takes the rest: -Im pip, -mpip, -Wignore.
        for n, letter in enumerate(arg[1:], 2):
            if letter == "c":
                return None
            if letter in "mWX":
                value = arg[n:]
                if not value and i < len(argv):
                    value = (argv[i] or b"").decode(errors="replace")
                    i += 1
                if letter == "m":
                    return value, argv[i:]
                break
    return None


def _node_target(argv: list[bytes | None]) -> tuple[str, list[bytes | None]] | None:
    i = 1
    while i < len(argv):
        arg = (argv[i] or b"").decode(errors="replace")
        i += 1
        if arg in _NODE_CODE_OPTIONS:
            return None
        if arg in _NODE_VALUE_OPTIONS:
            i += 1
        elif arg == "-" or not arg.startswith("-"):
            script = _base(arg.encode())
            return _NODE_SCRIPTS.get(script, script), argv[i:]
    return None


@dataclass(slots=True)
class _Dir:
    """A directory above a reported package, or the package's own."""

    below: dict[str, "_Dir"] = field(default_factory=dict)
    package: str | None = None  # its path, if it was reported


class PackageDetector:
    def __init__(self, emit: Emit) -> None:
        self._emit = emit
        self._running: dict[Command, dict] = {}  # what to report when it ends, in the order of their start
        self._reported = _Dir()

    def on_exec(self, proc: Proc, argv: list[bytes | None], cwd: str | None, serial: int) -> None:
        """Call it after `ProcTree.exec`, for every exec."""
        earlier = proc.manager
        found = classify(argv)
        if found is None:
            if earlier is not None:
                # `pipx run X` becomes X. How the manager's own part ended is not known.
                self._finish(earlier, None, None, proc.exec_ms)
                proc.manager = None
            return
        if earlier is not None:  # a start script, or uvx, which becomes `uv tool uvx`
            self._running.pop(earlier, None)
        manager, args = found
        kept = _beginning(argv)
        action = next((a for a in args if a and not a.startswith(b"-")), None)
        data = {
            "manager": manager,
            "action": action if action in kept else None,
            "argv": kept,
            "cwd": cwd,
            "serial": serial,
        }
        if len(kept) < len(argv):
            data["argv_truncated"] = True  # proc.exec with the same serial has all of it
        proc.manager = Command(proc.pid, manager, proc.exec_ms)
        self._running[proc.manager] = data
        if len(self._running) > _MAX_RUNNING:  # killed ones leave no record; how they ended is not known
            self._finish(next(iter(self._running)), None, None, None)

    def on_exit(self, proc: Proc, status: int | None, signal: int | None, ts_ms: int) -> None:
        if proc.manager is not None:
            self._finish(proc.manager, status, signal, ts_ms)

    def on_entry(
        self,
        path: str,
        is_dir: bool,
        pid: int,
        ts_ms: int,
        serial: int,
        command: Command | None = None,
        version: str | None = None,
    ) -> None:
        """A file was created, linked or renamed to `path`, or a directory was renamed to it.

        `command` is the package manager that did it, `version` the one in the file, if that is a package.json. A new
        directory is of no interest: what makes it a package follows.
        """
        if is_dir:
            if basename(dirname(path)) in _SITE_DIRS:
                self._python(path, command, pid, ts_ms, serial)
        elif basename(path) == "METADATA":
            self._python(dirname(path), command, pid, ts_ms, serial)
        elif match := _NPM_FILE.fullmatch(path):
            directory, name = match.groups()
            if self._first_time(directory):
                source = None if version is None else "package.json"
                self._installed("npm", name, version, source, directory, "installed", command, pid, ts_ms, serial)

    def on_gone(self, path: str) -> None:
        """A file or directory was deleted or renamed away."""
        *parents, name = path.split("/")
        node = self._reported
        for part in parents:
            if (node := node.below.get(part)) is None:
                return
        node.below.pop(name, None)

    def close(self) -> None:
        for command in list(self._running):
            self._finish(command, None, None, None)

    def _finish(self, command: Command, status: int | None, signal: int | None, ended_ms: int | None) -> None:
        if (data := self._running.pop(command, None)) is None:
            return
        ended = None if ended_ms is None else format_ts(ended_ms / 1000)
        data |= {"status": status, "signal": signal, "ended": ended}
        self._emit("package.command", command.start_ms, command.pid, data)

    def _python(self, directory: str, command: Command | None, pid: int, ts_ms: int, serial: int) -> None:
        # pip moves an old version aside as ~name.
        if not _DIST_INFO.fullmatch(basename(directory)) or not self._first_time(directory):
            return
        name, _, version = basename(directory).removesuffix(".dist-info").rpartition("-")
        if not name:
            name, version = version, None
        if any(_BUILD_DIR.fullmatch(part) for part in directory.split("/")):
            state = "build"
        elif basename(dirname(directory)) in _SITE_DIRS:
            state = "installed"
        else:
            state = "unpacked"
        source = "directory" if version else None
        self._installed("python", name, version or None, source, directory, state, command, pid, ts_ms, serial)

    def _installed(
        self,
        ecosystem: str,
        name: str,
        version: str | None,
        version_source: str | None,
        path: str,
        state: str,
        command: Command | None,
        pid: int,
        ts_ms: int,
        serial: int,
    ) -> None:
        data = {
            "ecosystem": ecosystem,
            "name": name,
            "version": version,
            "version_source": version_source,
            "path": path,
            "state": state,
            "manager": None if command is None else command.manager,
            "manager_pid": None if command is None else command.pid,
            "serial": serial,
        }
        self._emit("package.installed", ts_ms, pid, data)

    def _first_time(self, directory: str) -> bool:
        node = self._reported
        for part in directory.split("/"):
            if part not in node.below:
                node.below[part] = _Dir()
            node = node.below[part]
        if node.package is not None:
            return False
        node.package = directory
        return True


def package_version(content: bytes | None) -> str | None:
    if content is None:
        return None
    try:
        version = json.loads(content)["version"]
    except (ValueError, RecursionError, KeyError, TypeError):
        return None
    return version if isinstance(version, str) and 0 < len(version) <= _MAX_VERSION else None

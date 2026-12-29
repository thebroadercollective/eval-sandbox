# SPDX-License-Identifier: Apache-2.0
"""Installing harnesses: third-party programs whose setup scripts run code that nobody here has read.

A setup script runs as the user `eval-build` in its own unit, on a copy of the source that is mounted at the final path,
because many trees contain their own absolute path. When everything that the script started is dead, a clean copy of the
result becomes the installed tree. A tree without a stamp counts as not installed, so an interrupted installation is
repeated from the start.
"""

import contextlib
import errno
import hashlib
import json
import os
import posixpath
import re
import stat
import sys
import time
from pathlib import Path
from typing import IO

from eval_sandbox import constants, provision, system
from eval_sandbox.config import Config, Harness

BUILD_USER = "eval-build"
SETUP_SECONDS = 3300  # less than the online window
# For systemd, a program that ends by SIGTERM has succeeded. An aborted setup, for example by `systemctl stop` or by a
# shutdown of the VM, would then count as a complete one. As an exit code it is a failure.
SETUP_SHELL = 'trap "exit 143" HUP INT PIPE TERM; "$0"; exit $?'

# An installed tree, or what an interrupted installation leaves.
_TREE_NAME = re.compile(r"([a-z0-9-]{1,32})|\.([a-z0-9-]{1,32})\.(?:new|old)")


# --- what is installed ------------------------------------------------------------------------------------------------


def fingerprint(h: Harness) -> str:
    """Changes with anything that would change the installed tree. Modification times would not."""
    _refuse_source(h)
    try:
        return _hash_tree(h.source, json.dumps(["setup", h.setup]))
    except OSError as e:
        raise system.SandboxError(f"harness.{h.name}.source: cannot read {e.filename!r}: {e.strerror}") from e


def installed(name: str) -> dict[str, str] | None:
    """The stamp of a complete installation: `fingerprint` of the source, `sha256` of the installed tree and the time,
    `installed`. Trees with the same `sha256` have the same files, but one version can be installed with different ones:
    compiled Python, for example, contains the time."""
    try:
        stamp = json.loads(_stamp(name).read_text(encoding="utf-8"))
        return {key: stamp[key] for key in ("fingerprint", "sha256", "installed")}
    except (FileNotFoundError, ValueError, KeyError, TypeError):
        return None


def pending(cfg: Config) -> list[Harness]:
    """The harnesses that have to be installed."""
    return [
        h
        for h in cfg.harness.values()
        if (installed(h.name) or {}).get("fingerprint") != fingerprint(h) or not os.path.isdir(_tree(h.name))
    ]


def prune(cfg: Config) -> list[str]:
    """Remove what belongs to harnesses that are no longer configured."""
    changes = []
    for entry in sorted(os.listdir(constants.HARNESS_ROOT)):
        path = f"{constants.HARNESS_ROOT}/{entry}"
        match = _TREE_NAME.fullmatch(entry)
        if match and (match[1] or match[2]) not in cfg.harness and os.path.isdir(path):
            _remove(path)
            changes.append(f"removed {path}")
    for stamp in sorted(Path(constants.STATE, "harness").glob("*.json")):
        if stamp.stem not in cfg.harness:
            stamp.unlink()
            changes.append(f"removed {stamp}")
    return changes


def _hash_tree(root: str, start: str = "") -> str:
    """Over `start`, and the path and `_describe` of everything below `root`. Modification times do not count."""
    digest = hashlib.sha256(start.encode())
    paths = []
    for directory, directories, files in os.walk(root, onerror=_raise):
        paths += [os.path.join(directory, name) for name in directories + files]
    for path in sorted(paths):
        entry = [os.path.relpath(path, root), *_describe(path)]
        digest.update(json.dumps(entry).encode() + b"\n")
    return digest.hexdigest()


def _describe(path: str) -> tuple[str, bool, str]:
    """Type, execute bit, and content or link target. Directories always get the same mode when copied."""
    mode = os.lstat(path).st_mode
    if stat.S_ISLNK(mode):
        return "link", False, os.readlink(path)
    if stat.S_ISDIR(mode):
        return "directory", False, ""
    if not stat.S_ISREG(mode):
        return "other", False, ""  # never copied
    with open(path, "rb") as f:
        return "file", bool(mode & 0o111), hashlib.file_digest(f, "sha256").hexdigest()


def _refuse_source(h: Harness) -> None:
    """Installing would delete such a source, or copy it into itself."""
    source = Path(os.path.realpath(h.source))
    for ours in (constants.HARNESS_ROOT, constants.STATE):
        path = Path(os.path.realpath(ours))
        if source.is_relative_to(path) or path.is_relative_to(source):
            raise system.SandboxError(
                f"harness.{h.name}.source: {h.source} overlaps {ours}, where eval-sandbox keeps its own files: "
                "move the source to another directory"
            )


def _raise(error: OSError) -> None:
    raise error


def _tree(name: str) -> str:
    return f"{constants.HARNESS_ROOT}/{name}"


def _stamp(name: str) -> Path:
    return Path(constants.STATE, "harness", f"{name}.json")


# --- installation -----------------------------------------------------------------------------------------------------


def install(h: Harness, log: IO[str] | None) -> None:
    """Install or replace one harness. With a setup script, this needs the online window.

    If it fails, the old tree stays, but without a stamp, so that no run uses it.
    """
    current = fingerprint(h)
    tree = _tree(h.name)
    new, old = f"{constants.HARNESS_ROOT}/.{h.name}.new", f"{constants.HARNESS_ROOT}/.{h.name}.old"
    _stamp(h.name).unlink(missing_ok=True)
    _remove(new)
    _remove(old)
    try:
        if h.setup is None:
            _copy(h, h.source, new, log)
        else:
            _build(h, new, log)
        _check_command(h, new)
        try:
            sha256 = _hash_tree(new)
        except OSError as e:
            raise system.SandboxError(f'harness "{h.name}": cannot read {e.filename!r}: {e.strerror}') from e
        if os.path.lexists(tree):
            os.rename(tree, old)
        os.rename(new, tree)
    finally:
        _remove(new)
    _remove(old)
    os.sync()  # otherwise a power failure could leave a valid stamp and empty files
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    stamp = {"fingerprint": current, "sha256": sha256, "installed": now}
    system.write_file(_stamp(h.name), json.dumps(stamp) + "\n", mode=0o600)


def _build(h: Harness, new: str, log: IO[str] | None) -> None:
    build = f"{constants.STATE}/build/{h.name}"
    uid = constants.UIDS[BUILD_USER]
    _end_setup(h)  # one that outlived an interrupted `apply` could still write to the build directory
    _remove(build)
    try:
        _copy(h, h.source, build, log, uid=uid)
        os.makedirs(_tree(h.name), mode=0o755, exist_ok=True)  # the mount point
        try:
            _run_setup(h, build)
        finally:
            _end_setup(h)
        _copy(h, build, new, log)
    finally:
        _remove(build)


def _run_setup(h: Harness, build: str) -> None:
    system.forget_files()  # what an agent could have left there for this script
    started = time.strftime("%Y%m%dt%H%M%Sz", time.gmtime())
    log_path = f"{constants.LOG_ROOT}/system/setup-{h.name}-{started}.log"
    with (
        open(os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "w", encoding="utf-8") as file,
        contextlib.redirect_stdout(_Printable(sys.stdout)),
    ):
        try:
            # systemd ends the script. The limit here is only for a systemd-run that hangs.
            system.run(setup_command(h, build), timeout=SETUP_SECONDS + 120, log=_Printable(file))
        except system.CommandError as e:
            # The output is in the log. It is not ours, so it does not go into the message.
            raise system.SandboxError(
                f'setup of harness "{h.name}" failed (exit {e.returncode}), see {log_path}'
            ) from None


def setup_command(h: Harness, build: str) -> list[str]:
    assert h.setup is not None
    tree = _tree(h.name)
    script = posixpath.normpath(f"{tree}/{h.setup}")
    properties = (
        f"User={BUILD_USER}",
        f"Group={BUILD_USER}",
        f"WorkingDirectory={tree}",
        f"BindPaths={build}:{tree}",
        "ProtectSystem=strict",
        f"ReadWritePaths={tree}",
        "ProtectHome=yes",
        # An agent can open its home to every user, and the homes of earlier runs are kept. This script has internet.
        # journald writes messages of the highest priority to the owner's terminal as they are.
        f"InaccessiblePaths={constants.LOG_ROOT} {constants.STATE} {constants.ETC} /run/systemd/journal",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "RestrictSUIDSGID=yes",
        "PrivateIPC=yes",  # RemoveIPC does not find shared memory that was given to another user
        "RemoveIPC=yes",  # what it left in /dev/shm, which is the host's even with PrivateDevices and PrivateIPC
        "KillMode=control-group",
        # At once: if systemd has to wait for a process that ignores SIGTERM, it calls the whole setup a failure.
        "KillSignal=SIGKILL",
        f"RuntimeMaxSec={SETUP_SECONDS}",
        "UMask=0022",
        "LimitCORE=0",
    )
    # Installers write to $HOME, so that is the tree. Caches do not belong in it.
    environment = {
        "HOME": tree,
        "XDG_CACHE_HOME": "/tmp/cache",
        "npm_config_cache": "/tmp/npm",
        "LANG": "C.UTF-8",
    }
    return [
        "systemd-run",
        f"--unit={_setup_unit(h)}",
        "--wait",
        "--collect",
        "--pipe",
        "--quiet",
        "--expand-environment=no",
        *(word for value in properties for word in ("-p", value)),
        *(f"--setenv={name}={value}" for name, value in environment.items()),
        "--",
        # Not the script itself: systemd-run looks for the program on the host, where it does not exist at this path.
        "/bin/sh",
        "-c",
        SETUP_SHELL,
        script,
    ]


def _setup_unit(h: Harness) -> str:
    return f"eval-setup-{h.name}"


def _end_setup(h: Harness) -> None:
    """End everything the setup script started, inside its unit and outside. Raises if something survives."""
    system.run(["systemctl", "stop", f"{_setup_unit(h)}.service"], check=False, timeout=120)  # fails if it is gone
    uid = constants.UIDS[BUILD_USER]
    system.kill_uid(uid)
    if left := system.processes_of(uid):
        raise system.SandboxError(
            f"processes of {BUILD_USER} cannot be killed: {', '.join(map(str, left))}: reboot the VM, "
            'then run "eval-sandbox apply" again'
        )
    provision.remove_linger(BUILD_USER)  # now that nothing is left to turn it on again


def _copy(h: Harness, source: str, target: str, log: IO[str] | None, *, uid: int = 0) -> None:
    try:
        report = system.copy_tree(source, target, uid=uid, gid=uid)
    except (OSError, RecursionError) as e:  # a script can nest directories deeper than we can follow
        raise system.SandboxError(f'harness "{h.name}": cannot copy {source}: {e}') from e
    for skipped in report.skipped:
        line = f'harness "{h.name}": not copied: {skipped}'
        print(line)
        if log is not None:
            log.write(line + "\n")


def _check_command(h: Harness, new: str) -> None:
    """A program inside the harness must exist in the new tree, before that replaces the old one."""
    program, tree = h.command[0], _tree(h.name)
    if not program.startswith(tree + "/"):
        return
    try:
        mode = os.stat(_resolve(program, tree, new)).st_mode
    except OSError:
        mode = 0
    if not (stat.S_ISREG(mode) and mode & 0o111):
        raise system.SandboxError(f'harness "{h.name}": {program} does not exist or is not executable')


def _resolve(path: str, tree: str, new: str) -> str:
    """The file that `path` will name once `new` has been renamed to `tree`.

    Links inside a tree are often absolute. Followed as they are, they would lead to the old tree.
    """

    def now(path: str) -> str:
        return new + path[len(tree) :] if path == tree or path.startswith(tree + "/") else path

    done, parts, links = "/", path.split("/"), 0
    while parts:
        part = parts.pop(0)
        if part == "..":
            done = os.path.dirname(done)
        elif part not in ("", "."):
            step = os.path.join(done, part)
            if os.path.islink(now(step)):
                links += 1
                if links > 40:
                    raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), path)
                target = os.readlink(now(step))
                done = "/" if target.startswith("/") else done
                parts = target.split("/") + parts
            else:
                done = step
    return now(done)


def _remove(path: str) -> None:
    # Not shutil.rmtree: a script can nest directories deeper than Python can follow.
    if os.path.lexists(path):
        system.run(["rm", "-rf", "--one-file-system", "--", path], timeout=None)


class _Printable:
    """Passes text on without control characters, with which a setup script could take over the owner's terminal."""

    def __init__(self, stream: IO[str]) -> None:
        self._stream = stream

    def write(self, text: str) -> int:
        plain = text.replace("\r\n", "\n").replace("\r", "\n")
        self._stream.write("".join(c for c in plain if c.isprintable() or c in "\n\t"))
        return len(text)

    def flush(self) -> None:
        self._stream.flush()

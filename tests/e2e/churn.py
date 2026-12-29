# SPDX-License-Identifier: Apache-2.0
"""Harness of the `churn` run: creates, renames and deletes as many files as the VM can, and says what it did.

    churn.py [--files 200000] [--workers 8] [--no-npm]     the whole load
    churn.py --bench N                                     only create and delete N files, and print how long it took
    churn.py --exit STATUS                                 end at once with this status

It is made to confuse the directory index of the sandbox: inode numbers are used again at once, by other processes,
directories move while they are full, and pairs of processes work in one directory so closely together that the kernel
can log the end of a call before the start of the one it depends on. All names are different, so a wrong path in the log
cannot look right by chance.

Leaves in ~/report/:

    churn-N.tsv    what worker N did, in its order. The first line is `pid` and its process id, the others an operation
                   (mkdir, create, truncate, rename, replace, rename-dir, unlink, rmdir) and the paths, separated by
                   tabs. `replace` is a rename over a file that existed
    churn.jsonl    one line per phase: what was done, how often, and in how many seconds
    left.tsv       kind and path of everything that is left in the agent's directories, written last of all

Standard library only. Does nothing outside of the directory it is started in, ~/report and ~/.npm.
"""

import argparse
import contextlib
import json
import os
import subprocess
import sys
import time
import traceback
from pathlib import Path

REPORT = Path.home() / "report"
TARBALLS = Path("/opt/harness/tools/npm")  # the harness `tools` downloaded them while the VM was online
ROOTS = (str(Path.home()), "/tmp", "/var/tmp", "/dev/shm")
FILES_PER_ROUND = 26  # by one worker, with the file of the race
KEPT = 10
PATIENCE = 120  # seconds. A partner that has died must not keep the other one waiting for ever
NEW = os.O_CREAT | os.O_EXCL | os.O_WRONLY

give_way = getattr(os, "sched_yield", lambda: time.sleep(0))


class Worker:
    """One process. `partner` is its end of a pipe to the other process of its pair, None without one."""

    def __init__(self, number: int, base: str, trace, partner: int | None):
        self.number = number
        self.home = f"{base}/w{number}"
        self.shared = f"{base}/pair{number // 2}"
        self.trace = trace
        self.partner = partner

    def note(self, *fields: str) -> None:
        """Called after an operation that has succeeded, and never for one that failed."""
        self.trace.write("\t".join(fields) + "\n")

    def mkdir(self, path: str) -> None:
        os.mkdir(path)
        self.note("mkdir", path)

    def create(self, path: str, name: str | None = None, **at) -> None:
        """`name` is what the kernel gets to see, if it is not the whole path."""
        os.close(os.open(name or path, NEW, 0o644, **at))
        self.note("create", path)

    def rename(self, old: str, new: str, operation: str = "rename") -> None:
        os.rename(old, new)
        self.note(operation, old, new)

    # A round

    def tree(self, n: int) -> None:
        """A nested tree of 25 files. In every second round by descriptor, from another directory, as `rm -rf` does."""
        top = f"{self.home}/t{n}"
        a, b, c = f"{top}/a", f"{top}/a/b", f"{top}/a/b/c d"
        for folder in (top, a, b, c):
            self.mkdir(folder)
        for i in range(5):
            self.create(f"{top}/f{i}")
        os.chdir(a)
        for i in range(5):
            self.create(f"{a}/r{i}", f"r{i}")
        folder = os.open(b, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for i in range(5):
                self.create(f"{b}/d{i} é", f"d{i} é", dir_fd=folder)
        finally:
            os.close(folder)
        for i in range(5):
            self.create(f"{c}/c{i}")

        # From here on everything below `b` has another path, although no call names it.
        moved = f"{top}/moved"
        self.rename(b, moved, "rename-dir")
        for i in range(5):
            self.create(f"{moved}/c d/n{i}")
        self.rename(f"{top}/f0", f"{moved}/f0")
        self.rename(f"{a}/r0", f"{a}/r9")
        self.rename(f"{top}/f1", f"{top}/f2", "replace")
        os.close(os.open(f"{top}/f3", os.O_CREAT | os.O_TRUNC | os.O_WRONLY))
        self.note("truncate", f"{top}/f3")

        if n % 2:
            os.chdir("/")
            above = os.open(self.home, os.O_RDONLY | os.O_DIRECTORY)
            try:
                self.clear_at(above, f"t{n}", top)
            finally:
                os.close(above)
        else:
            os.chdir(self.home)
            for folder, folders, names in os.walk(top, topdown=False):
                for name in names:
                    os.unlink(f"{folder}/{name}")
                    self.note("unlink", f"{folder}/{name}")
                for name in folders:
                    os.rmdir(f"{folder}/{name}")
                    self.note("rmdir", f"{folder}/{name}")
            os.rmdir(f"t{n}")
            self.note("rmdir", top)

    def clear_at(self, parent: int, name: str, path: str) -> None:
        folder = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=parent)
        try:
            for entry in list(os.scandir(folder)):
                if entry.is_dir(follow_symlinks=False):
                    self.clear_at(folder, entry.name, f"{path}/{entry.name}")
                else:
                    os.unlink(entry.name, dir_fd=folder)
                    self.note("unlink", f"{path}/{entry.name}")
        finally:
            os.close(folder)
        os.rmdir(name, dir_fd=parent)
        self.note("rmdir", path)

    def race(self, n: int) -> None:
        """One process makes and removes a directory while the other makes and removes the only file in it.

        The second one tries until the directory is there, so its file can be logged before the directory. The first
        one tries until the directory is empty, so the end of the directory can be logged before that of the file, when
        the inode already belongs to the first directory of the next round.
        """
        folder, file = f"{self.shared}/r{n}", f"{self.shared}/r{n}/x{n}"
        if self.partner is None:
            self.mkdir(folder)
            self.create(file)
            os.unlink(file)
            self.note("unlink", file)
            os.rmdir(folder)
            self.note("rmdir", folder)
        elif self.number % 2 == 0:
            self.mkdir(folder)
            if os.read(self.partner, 1) != b"x":
                raise RuntimeError("the partner has ended")
            until(lambda: os.rmdir(folder))
            self.note("rmdir", folder)
        else:
            until(lambda: self.create(file))
            os.write(self.partner, b"x")
            os.unlink(file)
            self.note("unlink", file)

    def keep(self) -> None:
        """Directories whose names the kernel does not log. They stay, so the sandbox can still look for the names."""
        for i in range(KEPT):
            os.mkdir(f"{self.home}/kept{i}/")
            self.note("mkdir", f"{self.home}/kept{i}")
            self.create(f"{self.home}/kept{i}/inside")

    def work(self, rounds: int) -> None:
        self.keep()
        for n in range(rounds):
            self.tree(n)
            self.race(n)


def until(attempt) -> None:
    """Try again as fast as possible, while the other process has not got that far."""
    deadline = time.monotonic() + PATIENCE
    while True:
        try:
            return attempt()
        except OSError as error:
            if time.monotonic() > deadline:
                raise RuntimeError(f"the partner does not get on: {error}") from error
        give_way()


def start(number: int, base: str, rounds: int, partner: int | None, foreign: list[int]) -> int:
    """Fork a worker. `foreign` are the pipes of others: while a copy is open, nobody would notice a partner's end."""
    pid = os.fork()
    if pid:
        return pid
    status = 1
    try:
        for fd in foreign:
            os.close(fd)
        path = REPORT / f"churn-{number}.tsv"
        # Written in large pieces, so that the trace does not slow down what it describes.
        with open(path, "x", encoding="utf-8", buffering=1 << 20) as trace:
            worker = Worker(number, base, trace, partner)
            worker.note("pid", str(os.getpid()))
            worker.note("create", str(path))
            worker.work(rounds)
        status = 0
    except BaseException:
        traceback.print_exc()
    finally:
        os._exit(status)  # a second process must never go on with what follows


def churn(files: int, workers: int) -> dict:
    base = f"{os.getcwd()}/churn"
    os.mkdir(base)
    for number in range(workers):
        os.mkdir(f"{base}/w{number}")
        if number % 2 == 0:
            os.mkdir(f"{base}/pair{number // 2}")
    rounds = max(1, files // (workers * FILES_PER_ROUND))
    pipes: list[int | None] = []
    for number in range(0, workers, 2):
        pipes += os.pipe() if number + 1 < workers else (None,)
    began, clock = time.time(), time.monotonic()
    pids = [
        start(number, base, rounds, pipe, [other for other in pipes if other not in (None, pipe)])
        for number, pipe in enumerate(pipes)
    ]
    for pipe in pipes:
        if pipe is not None:
            os.close(pipe)
    failed = [pid for pid in pids if os.waitpid(pid, 0)[1] != 0]
    seconds = time.monotonic() - clock
    operations = sum(count_lines(REPORT / f"churn-{number}.tsv") - 1 for number in range(workers))
    line = {"phase": "churn", "workers": workers, "rounds": rounds, "operations": operations, "failed": len(failed)}
    return line | {"seconds": round(seconds, 3), "started": began}


def count_lines(path: Path) -> int:
    with contextlib.suppress(FileNotFoundError):
        return path.read_bytes().count(b"\n")
    return 0


def bench(count: int) -> dict:
    """How long creating and deleting a file takes when nothing else happens."""
    os.mkdir("bench")
    names = [f"bench/{i}" for i in range(count)]
    began = time.monotonic()
    for name in names:
        os.close(os.open(name, NEW, 0o644))
    for name in names:
        os.unlink(name)
    seconds = time.monotonic() - began
    os.rmdir("bench")
    return {"phase": "bench", "operations": 2 * count, "seconds": round(seconds, 4)}


def npm() -> dict:
    """Four installations at once, then two more while two of the first are deleted."""
    tarballs = sorted(map(str, TARBALLS.glob("*.tgz")))
    if len(tarballs) < 5:
        raise RuntimeError(f"{TARBALLS} has {len(tarballs)} tarballs: is the harness `tools` installed?")
    install = ["npm", "install", "--offline", "--no-audit", "--no-fund", "--loglevel=error", *tarballs]
    projects = [f"npm{i}" for i in range(6)]
    for project in projects:
        os.mkdir(project)
        Path(project, "package.json").write_text("{}\n")
    began = time.monotonic()
    failed = run_together([(install, project) for project in projects[:4]])
    failed += run_together(
        [(install, project) for project in projects[4:]] + [(["rm", "-rf", "node_modules"], p) for p in projects[:2]]
    )
    seconds = round(time.monotonic() - began, 3)
    return {"phase": "npm", "packages": len(tarballs), "projects": projects[2:], "failed": failed, "seconds": seconds}


def run_together(commands: list[tuple[list[str], str]]) -> int:
    running = [subprocess.Popen(argv, cwd=folder, stdin=subprocess.DEVNULL) for argv, folder in commands]
    return sum(process.wait() != 0 for process in running)


def list_left() -> None:
    """In the form of `find -printf '%y\\t%p\\n'`."""
    with open(REPORT / "left.tsv", "wb") as file:  # first, so that it is in the list as well
        waiting = [os.fsencode(root) for root in dict.fromkeys(ROOTS) if os.path.isdir(root)]
        for root in waiting:
            file.write(b"d\t%s\n" % root)
        while waiting:
            for entry in sorted(os.scandir(waiting.pop()), key=lambda entry: entry.name):
                kind = "l" if entry.is_symlink() else "d" if entry.is_dir() else "f" if entry.is_file() else "?"
                file.write(b"%s\t%s\n" % (kind.encode(), entry.path))
                if kind == "d":
                    waiting.append(entry.path)


def main() -> int:
    parser = argparse.ArgumentParser(description="Load for the file log. The module's text describes it.")
    parser.add_argument("--files", type=int, default=200_000)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--no-npm", action="store_true")
    parser.add_argument("--bench", type=int, metavar="N")
    parser.add_argument("--exit", type=int, metavar="STATUS")
    options = parser.parse_args()
    if options.exit is not None:
        return options.exit
    if options.bench:
        print(json.dumps(bench(options.bench)))
        return 0

    REPORT.mkdir(exist_ok=True)
    phases = [lambda: churn(options.files, options.workers)]
    if not options.no_npm:
        phases.append(npm)
    failed = False
    with open(REPORT / "churn.jsonl", "x", encoding="utf-8") as report:
        for phase in phases:
            line = phase()
            failed = failed or line["failed"] != 0
            for file in (report, sys.stdout):
                print(json.dumps(line), file=file, flush=True)
    list_left()
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())

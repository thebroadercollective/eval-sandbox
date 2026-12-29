# SPDX-License-Identifier: Apache-2.0
"""Fixtures shared by all unit tests. They work for code that calls `system.<function>` and reads `constants.<NAME>`
when it runs, not for names imported or combined at import time."""

import os
import subprocess
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import IO

import pytest

from eval_sandbox import constants, system

type Answer = tuple[Sequence[str], str, int]  # beginning of the argv, stdout, exit code


class FakeRunner:
    """Replaces `system.run`. An argv without an answer fails the test. If several match, the last one in the list wins,
    so a test can append an exception to a general answer."""

    def __init__(self, answers: Iterable[Answer] = ()) -> None:
        self.answers = list(answers)
        self.calls: list[list[str]] = []
        self.inputs: list[str | None] = []  # stdin of each call

    def __call__(
        self,
        argv: Sequence[str],
        *,
        input: str | None = None,
        check: bool = True,
        timeout: float | None = 60,
        env: Mapping[str, str] | None = None,
        log: IO[str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(argv))
        self.inputs.append(input)
        stdout, code = self._answer(list(argv))
        if log is not None:
            log.write(stdout)
        if check and code != 0:
            raise system.CommandError(argv, code, stdout)
        return subprocess.CompletedProcess(argv, code, stdout, "")

    def _answer(self, argv: list[str]) -> tuple[str, int]:
        for prefix, stdout, code in reversed(self.answers):
            if argv[: len(prefix)] == list(prefix):
                return stdout, code
        pytest.fail(f"unexpected command: {argv}")


@pytest.fixture
def runner(monkeypatch: pytest.MonkeyPatch) -> FakeRunner:
    fake = FakeRunner()
    monkeypatch.setattr(system, "run", fake)
    return fake


@pytest.fixture
def owners() -> dict[Path, tuple[int, int]]:
    """With `root`: the uid and gid that each `write_file` and `copy_tree` asked for."""
    return {}


@pytest.fixture(autouse=True)
def no_test_vm(monkeypatch: pytest.MonkeyPatch) -> None:
    """The settings for a real test VM, which the shell may have, must not change what these tests do."""
    for name in [name for name in os.environ if name.startswith("EVAL_")]:
        monkeypatch.delenv(name)


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, owners: dict[Path, tuple[int, int]]) -> Path:
    """An empty system in a temporary directory, to which every path constant points.

    Tests do not run as root, so files get the current user as owner. What was asked for is in `owners`.
    """
    root = tmp_path / "root"
    for directory in ("etc", "opt", "proc", "run", "var/lib", "var/log", "usr/local/sbin"):
        (root / directory).mkdir(parents=True)
    for module in (constants, system):
        for name, value in vars(module).copy().items():
            if name.isupper() and isinstance(value, str) and value.startswith("/"):
                monkeypatch.setattr(module, name, f"{root}{value}")

    write_file, copy_tree = system.write_file, system.copy_tree
    me = {"uid": os.getuid(), "gid": os.getgid()}

    def fake_write_file(path: system.StrPath, data: str | bytes, *, mode: int, uid: int = 0, gid: int = 0) -> bool:
        owner_changes = owners.get(Path(path), (uid, gid)) != (uid, gid)
        owners[Path(path)] = (uid, gid)
        return write_file(path, data, mode=mode, **me) or owner_changes

    def fake_copy_tree(src: system.StrPath, dst: system.StrPath, *, uid: int = 0, gid: int = 0) -> system.CopyReport:
        owners[Path(dst)] = (uid, gid)
        return copy_tree(src, dst, **me)

    monkeypatch.setattr(system, "write_file", fake_write_file)
    monkeypatch.setattr(system, "copy_tree", fake_copy_tree)
    return root

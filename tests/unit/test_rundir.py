# SPDX-License-Identifier: Apache-2.0

import json
import os
import re
import shutil
import stat
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest

from eval_sandbox import config, constants, rundir, system
from eval_sandbox.events import EventWriter

RUN = "20261226t230210z-7f3a"
SHA256SUM = ["sha256sum"] if shutil.which("sha256sum") else ["shasum", "-a", "256"]


@pytest.fixture
def owned(monkeypatch: pytest.MonkeyPatch) -> dict[Path, tuple[int, int]]:
    """The owner that each path was given. Tests cannot really change it."""
    owned: dict[Path, tuple[int, int]] = {}
    monkeypatch.setattr(os, "chown", lambda path, uid, gid, **_: owned.__setitem__(Path(path), (uid, gid)))
    return owned


@pytest.fixture
def modes(monkeypatch: pytest.MonkeyPatch) -> dict[Path, int]:
    """The mode that each path was given. The owner may write all the same, because root can."""
    modes: dict[Path, int] = {}
    chmod = os.chmod

    def fake(path: system.StrPath, mode: int) -> None:
        modes[Path(path)] = mode
        chmod(path, mode | 0o200)

    monkeypatch.setattr(os, "chmod", fake)
    return modes


@pytest.fixture(autouse=True)
def rm(root: Path, monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """Carries out `rm`, but only below the test's directory. Any other command fails the test."""
    calls: list[list[str]] = []

    def run(argv: Sequence[str], **_: object) -> None:
        assert argv[:4] == ["rm", "-rf", "--one-file-system", "--"]
        calls.append(list(argv))
        for path in map(Path, argv[4:]):
            assert path.is_relative_to(root)
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            else:
                path.unlink(missing_ok=True)

    monkeypatch.setattr(system, "run", run)
    monkeypatch.setattr(rundir, "SHM", str(root / "shm"))
    monkeypatch.setattr(os, "posix_fallocate", lambda fd, _, size: os.ftruncate(fd, size), raising=False)  # macOS
    (root / "shm").mkdir()
    return calls


@pytest.fixture
def run_dir(root: Path) -> Path:
    path = Path(constants.LOG_ROOT, RUN)
    path.mkdir(parents=True)
    return path


@pytest.fixture
def current(root: Path) -> Path:
    path = Path(constants.AGENT_DATA, "current")
    path.parent.mkdir(parents=True)
    return path


# --- names ------------------------------------------------------------------------------------------------------------


def test_run_ids_sort_by_time_and_are_recognised() -> None:
    first, second = rundir.new_run_id(1798326130.9), rundir.new_run_id(1798326131)
    assert re.fullmatch(r"20261226t230210z-[0-9a-f]{4}", first)
    assert first < second and rundir.is_run_id(first)


@pytest.mark.parametrize(
    "name", ["audit", "system", "lost+found", "", RUN + "\n", RUN + ".new", RUN.upper(), "x" + RUN, RUN[:-1]]
)
def test_other_names_are_not_runs(name: str) -> None:
    assert not rundir.is_run_id(name)


def test_unfinished_ignores_sealed_runs_and_everything_that_is_no_run(root: Path) -> None:
    assert rundir.unfinished() == []  # before the first `apply` there is no log volume
    logs = Path(constants.LOG_ROOT)
    old, sealed, new = (logs / f"2026122{n}t000000z-0000" for n in (3, 4, 5))
    for path in (new, sealed, old, logs / "audit", logs / "lost+found"):
        path.mkdir(parents=True)
    (sealed / "SHA256SUMS").touch()
    (logs / "20261226t000000z-0000").touch()
    assert rundir.unfinished() == [old, new]


# --- the run directory ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("registry", [False, True])
def test_create_gives_each_service_its_own_files(
    run_dir: Path, owned: dict[Path, tuple[int, int]], registry: bool
) -> None:
    run_dir.rmdir()
    rundir.create(run_dir, registry)
    assert (run_dir / "reserve").stat().st_size == rundir.RESERVE_BYTES
    rundir.release_reserve(run_dir)
    root_files = {"run.jsonl": 0, "host.jsonl": 0, "audit.log": 0, "shellinput.log": 0, "output.log": 0}
    files = root_files | {"dns.jsonl": 6104, "net.jsonl": 6102, "llm.jsonl": 6101}
    directories = {"net-bodies": 6102, "llm-bodies": 6101}
    if registry:
        files["registry.jsonl"] = 6103
    assert {p.name for p in run_dir.iterdir()} == files.keys() | directories.keys()
    assert {path.name: owner for path, owner in owned.items()} == {
        name: (uid, uid) for name, uid in (files | directories).items()
    }
    assert {stat.S_IMODE((run_dir / name).stat().st_mode) for name in files} == {0o600}
    assert {stat.S_IMODE((run_dir / name).stat().st_mode) for name in directories} == {0o700}
    assert stat.S_IMODE(run_dir.stat().st_mode) == 0o711


def test_the_reserve_is_given_back_in_parts(run_dir: Path, owned: dict[Path, tuple[int, int]]) -> None:
    run_dir.rmdir()
    rundir.create(run_dir, False)
    reserve = run_dir / "reserve"
    for keep, left in ((1000, 1000), (5000, 1000), (10, 10)):  # it never grows again
        rundir.release_reserve(run_dir, keep)
        assert reserve.stat().st_size == left
    rundir.release_reserve(run_dir)
    rundir.release_reserve(run_dir)
    assert not reserve.exists()


def test_create_never_uses_an_existing_directory(run_dir: Path) -> None:
    with pytest.raises(FileExistsError):
        rundir.create(run_dir, False)
    assert list(run_dir.iterdir()) == []


# --- the agent's directories ------------------------------------------------------------------------------------------


def test_every_run_starts_with_empty_directories(current: Path, owned: dict[Path, tuple[int, int]]) -> None:
    for name in ("home", "tmp", "var-tmp"):
        (current / name).mkdir(parents=True)
        (current / name / "left by the last run").touch()
    assert rundir.prepare_agent_dirs(RUN, None) == []
    assert sorted(str(p.relative_to(current)) for p in current.rglob("*")) == [
        "home",
        "home/work",
        "run",
        "tmp",
        "var-tmp",
    ]
    assert owned == {current / "home": (6100, 6100), current / "home/work": (6100, 6100)}
    assert stat.S_IMODE((current / "tmp").stat().st_mode) == 0o1777
    assert stat.S_IMODE(current.stat().st_mode) == 0o711


def test_the_work_directory_is_a_copy_for_the_agent(
    current: Path, root: Path, owned: dict[Path, tuple[int, int]], owners: dict[Path, tuple[int, int]]
) -> None:
    source = root / "project"
    source.mkdir()
    (source / "a.txt").write_text("text")
    os.mkfifo(source / "pipe")
    assert rundir.prepare_agent_dirs(RUN, str(source)) == ["pipe (FIFO)"]
    assert (current / "home/work/a.txt").read_text() == "text"
    assert owners[current / "home/work"] == (6100, 6100)


def test_the_home_is_kept_once(current: Path, owned: dict[Path, tuple[int, int]]) -> None:
    rundir.prepare_agent_dirs(RUN, None)
    (current / "home/result").write_text("42")
    rundir.archive_home(RUN)
    rundir.archive_home(RUN)
    assert (Path(constants.AGENT_DATA, RUN) / "home/result").read_text() == "42"
    assert not (current / "home").exists()


def test_a_run_never_gets_the_home_of_another(current: Path, owned: dict[Path, tuple[int, int]]) -> None:
    other = "20261225t000000z-0000"
    rundir.archive_home(RUN)  # interrupted before there was any directory
    rundir.prepare_agent_dirs(other, None)
    rundir.archive_home(RUN)
    assert (current / "home").exists() and not Path(constants.AGENT_DATA, RUN).exists()


def test_a_home_that_cannot_be_kept_is_an_error(current: Path, owned: dict[Path, tuple[int, int]]) -> None:
    rundir.prepare_agent_dirs(RUN, None)
    shutil.rmtree(current / "home")
    with pytest.raises(FileNotFoundError):
        rundir.archive_home(RUN)


def test_clearing_removes_what_the_agent_left(
    current: Path, root: Path, owned: dict[Path, tuple[int, int]], monkeypatch: pytest.MonkeyPatch
) -> None:
    rundir.prepare_agent_dirs(RUN, None)
    (current / "tmp/file").touch()
    (root / "shm/b").mkdir()
    (root / "shm/a").touch()
    monkeypatch.setitem(constants.UIDS, "agent", os.getuid())
    assert rundir.clear_agent_dirs() == ["a", "b"]
    assert not (current / "tmp").exists() and not (current / "var-tmp").exists()
    assert list((root / "shm").iterdir()) == [] and (current / "home").exists()


def test_clearing_leaves_the_shared_memory_of_others_alone(root: Path) -> None:
    (root / "shm/of a service").touch()  # not of uid 6100
    assert rundir.clear_agent_dirs() == []
    assert (root / "shm/of a service").exists()


# --- the raw audit log ------------------------------------------------------------------------------------------------


def test_the_kept_files_are_links_to_all_finished_files(
    run_dir: Path, root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit = root / "audit"
    audit.mkdir()
    for name in ("audit.log", "audit.log.1", "audit.log.2"):
        (audit / name).write_text(name)
    link, before = os.link, {"audit.log", "audit.log.1", "audit.log.2"}

    def rotate_meanwhile(source: Path, target: Path) -> None:
        link(source, target)
        if not (audit / "audit.log.3").exists():
            for number in (2, 1):
                (audit / f"audit.log.{number}").rename(audit / f"audit.log.{number + 1}")
            (audit / "audit.log").rename(audit / "audit.log.1")

    monkeypatch.setattr(os, "link", rotate_meanwhile)
    for _ in range(2):  # the second time as after an interruption
        rundir.keep_raw_log(run_dir, audit)
        kept = list((run_dir / "raw-audit").iterdir())
        assert {path.read_text() for path in kept} == before and len(kept) == 3
        assert all(path.stat().st_ino == (audit / path.name).stat().st_ino for path in kept)


# --- counting ---------------------------------------------------------------------------------------------------------


def write(run_dir: Path, name: str, *entries: tuple[str, dict], **envelope: object) -> None:
    log = EventWriter(run_dir / f"{name}.jsonl", name, RUN)
    for event, data in entries:
        log.emit(event, data, **envelope)
    log.close()


def test_counting_a_complete_run(run_dir: Path) -> None:
    write(run_dir, "dns", ("dns.query", {}), ("dns.query", {}), ("dns.stop", {"queries": 2, "dropped": 0}), pid=7)
    write(run_dir, "net", ("conn.open", {}), pid=None, pids=[1, 2])
    write(run_dir, "llm", ("llm.request", {"text": '"event":"x","pid":7'}), ("llm.response", {}))
    write(run_dir, "run", ("run.start", {}))
    write(run_dir, "host")
    assert rundir.count_events(run_dir) == {
        "events": {
            "dns": {"dns.query": 2, "dns.stop": 1},
            "host": {},
            "llm": {"llm.request": 1, "llm.response": 1},
            "net": {"conn.open": 1},
        },
        "without_pid": {"net.denied": 0, "conn.open": 0, "dns.query": 0, "llm.request": 1},
        "problems": [],
        "dns": {"queries": 2, "dropped": 0},
        "proxy_fatal": [],
        "partial_bodies": [],
    }


@pytest.mark.parametrize(
    "damage",
    [
        pytest.param(lambda lines: lines[1:], id="first line missing"),
        pytest.param(lambda lines: [lines[0], lines[2]], id="line missing"),
        pytest.param(lambda lines: [lines[0], lines[1], lines[1], lines[2]], id="line twice"),
        pytest.param(lambda lines: [*lines, lines[2][:40]], id="torn in the envelope"),
        pytest.param(lambda lines: [*lines, lines[2].replace(b'"seq":3', b'"seq":4')[:-9]], id="torn in the data"),
        pytest.param(lambda lines: [*lines, lines[2].replace(b'"seq":3', b'"seq":4')[:-1]], id="no newline"),
        pytest.param(lambda lines: [*lines, b"\0" * 100 + b"\n"], id="zeros after a crash"),
    ],
)
@pytest.mark.parametrize("name", ["net", "run"])
def test_a_missing_or_unreadable_line_is_found(run_dir: Path, damage: object, name: str) -> None:
    write(run_dir, name, *[("http.request", {"url": "http://x/"})] * 3)
    path = run_dir / f"{name}.jsonl"
    assert rundir.count_events(run_dir)["problems"] == []
    path.write_bytes(b"".join(damage(path.read_bytes().splitlines(keepends=True))))
    assert rundir.count_events(run_dir)["problems"] == [f"seq_gap:{name}.jsonl"]


def test_open_bodies_and_proxy_failures_are_listed(run_dir: Path) -> None:
    for name in ("net-bodies/partial-3-request", "net-bodies/ab12.gz", "llm-bodies/x1.part", "llm-bodies/cd34.gz"):
        (run_dir / name).parent.mkdir(exist_ok=True)
        (run_dir / name).touch()
    write(run_dir, "net", ("proxy.fatal", {"error": "disk full"}))
    counted = rundir.count_events(run_dir)
    assert counted["partial_bodies"] == ["llm-bodies/x1.part", "net-bodies/partial-3-request"]
    assert (counted["proxy_fatal"], counted["problems"], counted["dns"]) == (["disk full"], [], None)


# --- sealing ----------------------------------------------------------------------------------------------------------


def test_a_sealed_run_belongs_to_root_and_can_be_checked(
    run_dir: Path, owned: dict[Path, tuple[int, int]], modes: dict[Path, int], owners: dict[Path, tuple[int, int]]
) -> None:
    (run_dir / "net-bodies/below").mkdir(parents=True)
    for name in ("run.jsonl", "net-bodies/ab.gz", "net-bodies/below/cd.gz"):
        (run_dir / name).write_text(name)
    for name in ("SHA256SUMS.new", "host.jsonl.new", "audit.log.new"):
        (run_dir / name).write_text("left by an interrupted call")
    rundir.seal(run_dir, {"result": "complete", "command": ["\udcff"]})

    listed = [line.split("  ")[1] for line in (run_dir / "SHA256SUMS").read_text().splitlines()]
    assert listed == ["net-bodies/ab.gz", "net-bodies/below/cd.gz", "run.jsonl", "summary.json"]
    subprocess.run([*SHA256SUM, "-c", "SHA256SUMS"], cwd=run_dir, check=True, capture_output=True)
    assert json.loads((run_dir / "summary.json").read_text())["result"] == "complete"
    directories = {run_dir, run_dir / "net-bodies", run_dir / "net-bodies/below"}
    assert modes == {path: 0o550 for path in directories} | {run_dir / name: 0o440 for name in listed}
    assert owned == dict.fromkeys(modes, (0, 0))
    assert owners[run_dir / "SHA256SUMS"] == (0, 0)
    assert stat.S_IMODE((run_dir / "SHA256SUMS").stat().st_mode) == 0o440


def test_the_hashes_come_after_everything_else_is_on_the_disk(
    run_dir: Path, owned: dict[Path, tuple[int, int]], modes: dict[Path, int], monkeypatch: pytest.MonkeyPatch
) -> None:
    (run_dir / "run.jsonl").touch()

    def sync() -> None:
        assert set(modes) == {run_dir, run_dir / "run.jsonl", run_dir / "summary.json"}
        assert not (run_dir / "SHA256SUMS").exists()
        raise OSError("power failure")

    monkeypatch.setattr(os, "sync", sync)
    with pytest.raises(OSError, match="power failure"):
        rundir.seal(run_dir, {})
    assert not (run_dir / "SHA256SUMS").exists()


def test_links_are_reported_and_never_followed(
    run_dir: Path, root: Path, owned: dict[Path, tuple[int, int]], modes: dict[Path, int]
) -> None:
    secret = root / "etc/shadow"
    secret.write_text("secret")
    (run_dir / "net-bodies").mkdir()
    (run_dir / "net-bodies/file").symlink_to(secret)
    (run_dir / "net-bodies/directory").symlink_to(root / "etc")
    os.mkfifo(run_dir / "net-bodies/pipe")
    assert rundir.count_events(run_dir)["problems"] == [
        "unexpected_file:net-bodies/directory",
        "unexpected_file:net-bodies/file",
        "unexpected_file:net-bodies/pipe",
    ]
    rundir.seal(run_dir, {})
    assert set(owned) == set(modes) == {run_dir, run_dir / "net-bodies", run_dir / "summary.json"}
    assert "net-bodies" not in (run_dir / "SHA256SUMS").read_text()


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read everything")
def test_a_directory_that_cannot_be_read_is_not_left_out_silently(
    run_dir: Path, owned: dict[Path, tuple[int, int]], monkeypatch: pytest.MonkeyPatch
) -> None:
    chmod = os.chmod
    (run_dir / "net-bodies").mkdir(mode=0o000)
    monkeypatch.setattr(os, "chmod", lambda path, mode: None)
    try:
        with pytest.raises(PermissionError):
            rundir.seal(run_dir, {})
    finally:
        chmod(run_dir / "net-bodies", 0o700)
    assert not (run_dir / "SHA256SUMS").exists()


def test_a_volume_that_the_configuration_accepts_has_room_for_a_run():
    smallest = 2 * config.parse_size("768M") + config.parse_size("512M")  # test_config.py has this case
    assert smallest == config.parse_size("2G")
    needed = 2 * config.parse_size("768M") + rundir.RESERVE_BYTES
    assert needed < 0.95 * smallest  # ext4 keeps a few percent for itself

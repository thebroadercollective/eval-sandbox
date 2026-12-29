# SPDX-License-Identifier: Apache-2.0

import contextlib
import errno
import inspect
import io
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from eval_sandbox import config, constants, harness, provision, system
from tests.unit.conftest import FakeRunner

BUILD_UID = 6105


class Builder(FakeRunner):
    """Runs a Python function in place of a setup script, on the build directory, and records the order of events."""

    def __init__(self) -> None:
        super().__init__()
        self.script = lambda build: None
        self.output = "installing\n"
        self.code = 0
        self.events: list[str] = []
        self.survivors: list[int] = []

    def _answer(self, argv: list[str]) -> tuple[str, int]:
        if argv[0] == "rm":
            assert argv[1:4] == ["-rf", "--one-file-system", "--"]
            subprocess.run(["rm", "-rf", "--", argv[4]], check=True)
            return "", 0
        if argv[:2] == ["systemctl", "stop"]:
            self.events.append(f"stop {argv[2]}")
            return "Unit not loaded.", 5
        assert argv[0] == "systemd-run"
        self.events.append("setup")
        bind = next(word for word in argv if word.startswith("BindPaths="))
        self.script(Path(bind.removeprefix("BindPaths=").partition(":")[0]))
        return self.output, self.code


@pytest.fixture
def builder(root, monkeypatch) -> Builder:
    fake = Builder()
    monkeypatch.setattr(system, "run", fake)
    monkeypatch.setattr(provision, "LINGER", f"{root}/linger")
    monkeypatch.setattr(system, "kill_uid", lambda uid: fake.events.append(f"kill {uid}") or [])
    monkeypatch.setattr(system, "processes_of", lambda *uids: fake.survivors)
    monkeypatch.setattr(system, "forget_files", lambda: fake.events.append("forget files"))
    copy_tree = system.copy_tree

    def recorded(src, dst, **owner):
        fake.events.append(f"copy {Path(src).name} to {Path(dst).name}")
        return copy_tree(src, dst, **owner)

    monkeypatch.setattr(system, "copy_tree", recorded)
    for path in (
        constants.HARNESS_ROOT,
        f"{constants.STATE}/build",
        f"{constants.STATE}/harness",
        f"{constants.LOG_ROOT}/system",
        provision.LINGER,
    ):
        os.makedirs(path)
    return fake


@pytest.fixture
def source(tmp_path) -> Path:
    path = tmp_path / "source"
    (path / "lib").mkdir(parents=True)
    write(path / "agent", "#!/bin/sh\n", 0o755)
    write(path / "lib/data.txt", "data")
    (path / "link").symlink_to("lib/data.txt")
    return path


def write(path: Path, text: str, mode: int = 0o644) -> None:
    path.write_text(text)
    path.chmod(mode)


def make(source: Path, name: str = "x", setup: str | None = None, command: str = "agent") -> config.Harness:
    command = f"{constants.HARNESS_ROOT}/{name}/{command}" if "/" not in command[:1] else command
    return config.Harness(name, str(source), setup, (command,), "m", {}, False)


def make_config(*harnesses: config.Harness) -> config.Config:
    llm = '[[llm]]\nname = "l"\nurl = "http://192.168.1.5"\nmodels = ["m"]'
    cfg = config.parse(f'version = 1\n{llm}\n[admin]\nssh_from = ["10.0.0.0/8"]')
    return config.Config(**{**vars(cfg), "harness": {h.name: h for h in harnesses}})


def tree(name: str = "x") -> Path:
    return Path(constants.HARNESS_ROOT, name)


def stamp(name: str = "x") -> Path:
    return Path(constants.STATE, "harness", f"{name}.json")


def leftovers() -> list[str]:
    """Everything that an installation uses and should have removed."""
    return [n for n in os.listdir(constants.HARNESS_ROOT) if n.startswith(".")] + os.listdir(f"{constants.STATE}/build")


# --- fingerprint and pending ------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [
        lambda s: write(s / "lib/data.txt", "DATA"),
        lambda s: (s / "agent").chmod(0o644),
        lambda s: ((s / "link").unlink(), (s / "link").symlink_to("agent")),
        lambda s: ((s / "link").unlink(), write(s / "link", "data")),  # what the link pointed to
        lambda s: (s / "lib/data.txt").rename(s / "data.txt"),
        lambda s: (s / "empty").mkdir(),
    ],
    ids=["content", "execute bit", "link target", "link becomes file", "moved", "new directory"],
)
def test_fingerprint_changes_with_what_is_installed(root, source, change):
    before = harness.fingerprint(make(source))
    change(source)
    assert harness.fingerprint(make(source)) != before


def test_fingerprint_changes_with_the_setup_script_only_in_the_config(root, source):
    assert len({harness.fingerprint(make(source, setup=s)) for s in (None, "agent", "./agent")}) == 3


def test_fingerprint_ignores_what_is_not_installed(root, source):
    before = harness.fingerprint(make(source))
    os.utime(source / "agent", (1, 1))
    (source / "lib/data.txt").chmod(0o600)  # the copy is 0644 anyway
    (source / "lib").chmod(0o700)
    assert harness.fingerprint(make(source, command="other")) == before


def test_fingerprint_does_not_open_a_fifo_or_follow_a_broken_link(root, source):
    os.mkfifo(source / "fifo")
    (source / "broken").symlink_to("/nonexistent")
    assert harness.fingerprint(make(source))


def test_missing_source_is_a_message(root, tmp_path):
    with pytest.raises(system.SandboxError, match=r"harness\.x\.source: cannot read .*: No such file"):
        harness.fingerprint(make(tmp_path / "gone"))


@pytest.mark.parametrize("where", ["opt/harness/x", "opt/harness/other/deep", "opt", "var/lib/eval-sandbox/build"])
def test_a_source_among_our_own_files_is_refused(builder, root, where):
    """It would be deleted by the installation or by `prune`, or copied into itself."""
    (root / where).mkdir(parents=True, exist_ok=True)
    with pytest.raises(system.SandboxError, match="move the source to another directory"):
        harness.pending(make_config(make(root / where)))


def test_pending(builder, source):
    h = make(source)
    cfg = make_config(h)
    assert harness.pending(cfg) == [h]
    harness.install(h, None)
    assert harness.pending(cfg) == []
    write(source / "agent", "#!/bin/sh\necho new\n", 0o755)
    assert harness.pending(cfg) == [h]
    harness.install(h, None)
    stamp().write_text("{broken")
    assert harness.pending(cfg) == [h]
    harness.install(h, None)
    stamp().write_text(json.dumps({"fingerprint": harness.fingerprint(h), "installed": "2026-12-26T10:00:00Z"}))
    assert harness.pending(cfg) == [h]  # from a version that kept no hash of the tree
    harness.install(h, None)
    tree().rename(tree("moved"))
    assert harness.pending(cfg) == [h]


# --- which agent is installed -----------------------------------------------------------------------------------------


def installed_hash(source: Path, setup: str | None = None) -> str:
    harness.install(make(source, setup=setup), None)
    found = harness.installed("x")
    assert found is not None and re.fullmatch(r"20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ", found["installed"])
    return found["sha256"]


def test_equal_trees_have_equal_hashes_whatever_made_them(builder, source):
    before = installed_hash(source)
    os.utime(source / "agent", (1, 1))
    assert re.fullmatch("[0-9a-f]{64}", before) and installed_hash(source) == before
    builder.script = lambda build: None
    assert installed_hash(source, setup="agent") == before != harness.fingerprint(make(source, setup="agent"))


@pytest.mark.parametrize(
    "script",
    [
        lambda build: write(build / "lib/data.txt", "Data"),
        lambda build: (build / "lib/data.txt").chmod(0o755),
        lambda build: (build / "lib/data.txt").rename(build / "lib/other.txt"),
        lambda build: (build / "empty").mkdir(),
        lambda build: ((build / "link").unlink(), (build / "link").symlink_to("agent")),
        lambda build: ((build / "link").unlink(), write(build / "link", "lib/data.txt")),
        lambda build: write(build / os.fsdecode(b"\xff" if sys.platform == "linux" else "é"), ""),
    ],
    ids=["content", "execute bit", "name", "directory", "link target", "file for link", "unusual name"],
)
def test_the_hash_changes_with_everything_that_the_setup_script_makes(builder, source, script):
    before = installed_hash(source, setup="agent")
    builder.script = script
    assert installed_hash(source, setup="agent") != before


def test_a_harness_without_a_valid_stamp_is_not_installed(builder, source):
    assert harness.installed("x") is None
    harness.install(make(source), None)
    for text in ("{broken", "[]", "7", '{"sha256": "x"}'):
        stamp().write_text(text)
        assert harness.installed("x") is None


# --- installation without a setup script ------------------------------------------------------------------------------


def test_install_without_setup(builder, source, owners):
    harness.install(make(source), None)
    assert (tree() / "agent").read_text() == "#!/bin/sh\n"
    assert os.readlink(tree() / "link") == "lib/data.txt"
    assert owners[Path(constants.HARNESS_ROOT, ".x.new")] == (0, 0)
    assert json.loads(stamp().read_text())["fingerprint"] == harness.fingerprint(make(source))
    assert builder.events == ["copy source to .x.new"]  # no unit, nothing to kill
    assert leftovers() == []


def test_reinstalling_replaces_the_whole_tree(builder, source):
    harness.install(make(source), None)
    (source / "lib/data.txt").unlink()
    write(source / "new", "new")
    harness.install(make(source), None)
    assert sorted(os.listdir(tree())) == ["agent", "lib", "link", "new"]
    assert os.listdir(tree() / "lib") == []


# --- setup scripts ----------------------------------------------------------------------------------------------------


def test_setup_command_is_the_reviewed_one(source):
    """Section 4.6 of the installer plan. Each property is a restriction."""
    h = make(source, name="n", setup="./bin/setup.sh")
    assert harness.setup_command(h, "/var/lib/eval-sandbox/build/n") == [
        *("systemd-run", "--unit=eval-setup-n", "--wait", "--collect", "--pipe", "--quiet"),
        "--expand-environment=no",
        *("-p", "User=eval-build", "-p", "Group=eval-build", "-p", "WorkingDirectory=/opt/harness/n"),
        *("-p", "BindPaths=/var/lib/eval-sandbox/build/n:/opt/harness/n"),
        *("-p", "ProtectSystem=strict", "-p", "ReadWritePaths=/opt/harness/n", "-p", "ProtectHome=yes"),
        "-p",
        "InaccessiblePaths=/var/log/eval-sandbox /var/lib/eval-sandbox /etc/eval-sandbox /run/systemd/journal",
        *("-p", "PrivateTmp=yes", "-p", "PrivateDevices=yes", "-p", "NoNewPrivileges=yes"),
        *("-p", "CapabilityBoundingSet=", "-p", "RestrictSUIDSGID=yes"),
        *("-p", "PrivateIPC=yes", "-p", "RemoveIPC=yes"),
        *("-p", "KillMode=control-group", "-p", "KillSignal=SIGKILL", "-p", "RuntimeMaxSec=3300"),
        *("-p", "UMask=0022", "-p", "LimitCORE=0"),
        *("--setenv=HOME=/opt/harness/n", "--setenv=XDG_CACHE_HOME=/tmp/cache"),
        *("--setenv=npm_config_cache=/tmp/npm", "--setenv=LANG=C.UTF-8"),
        *("--", "/bin/sh", "-c", harness.SETUP_SHELL, "/opt/harness/n/bin/setup.sh"),
    ]


@pytest.mark.parametrize(
    ("script", "code"),
    [("exit 0", 0), ("exit 7", 7), ("kill -TERM $$", 143), ("kill -TERM 0; sleep 5", 143), ("kill -PIPE $$", 141)],
    ids=["success", "failure", "script killed", "unit stopped", "broken pipe"],
)
def test_a_script_ended_by_a_signal_has_failed(tmp_path, script, code):
    """systemd takes a main process that ended by one of these signals for a success."""
    write(tmp_path / "a=b $x", f"#!/bin/sh\n{script}\n", 0o755)
    argv = ["/bin/sh", "-c", harness.SETUP_SHELL, str(tmp_path / "a=b $x")]
    assert subprocess.run(argv, start_new_session=True, timeout=10).returncode == code


def test_install_with_setup(builder, source, owners, capsys):
    def script(build):
        assert (build / "agent").exists()
        write(build / "agent", "built", 0o4777)
        write(build / "installed", "new")
        os.mkfifo(build / "fifo")
        with socket.socket(socket.AF_UNIX) as s, contextlib.chdir(build):  # the full path is too long
            s.bind("sock")

    builder.script = script
    log = io.StringIO()
    harness.install(make(source, setup="agent"), log)
    assert (tree() / "agent").read_text() == "built"
    assert (tree() / "agent").stat().st_mode & 0o7777 == 0o755
    assert sorted(os.listdir(tree())) == ["agent", "installed", "lib", "link"]
    assert owners[Path(constants.STATE, "build/x")] == (BUILD_UID, BUILD_UID)
    assert owners[Path(constants.HARNESS_ROOT, ".x.new")] == (0, 0)
    for text in (capsys.readouterr().out, log.getvalue()):
        assert 'harness "x": not copied: fifo (FIFO)\nharness "x": not copied: sock (socket)\n' in text
    assert stamp().exists() and leftovers() == []
    assert (source / "agent").read_text() == "#!/bin/sh\n"


def test_nothing_is_copied_before_everything_of_the_script_is_dead(builder, source):
    harness.install(make(source, setup="agent"), None)
    end = ["stop eval-setup-x.service", f"kill {BUILD_UID}"]
    # The first pair is for a unit that outlived an interrupted `apply`.
    assert builder.events == [*end, "copy source to x", "forget files", "setup", *end, "copy x to .x.new"]


def test_a_surviving_process_stops_the_installation(builder, source):
    harness.install(make(source), None)
    builder.script = lambda build: builder.survivors.append(77)
    with pytest.raises(system.SandboxError, match="processes of eval-build cannot be killed: 77: reboot"):
        harness.install(make(source, setup="agent"), None)
    assert not any(event.endswith("copy x to .x.new") for event in builder.events)
    assert tree().exists() and not stamp().exists()


def test_lingering_that_the_script_turned_on_is_removed(builder, source, monkeypatch):
    # Until it is killed, it could turn it on again.
    monkeypatch.setattr(system, "kill_uid", lambda uid: Path(provision.LINGER, "eval-build").touch())
    harness.install(make(source, setup="agent"), None)
    assert os.listdir(provision.LINGER) == []


def failed_install(builder: Builder, h: config.Harness, message: str) -> None:
    """The old tree stays as it was, but counts as not installed."""
    before = {str(p): p.read_bytes() for p in tree().rglob("*") if p.is_file()}
    assert before and stamp().exists()
    with pytest.raises(system.SandboxError, match=message):
        harness.install(h, None)
    assert {str(p): p.read_bytes() for p in tree().rglob("*") if p.is_file()} == before
    assert not stamp().exists()
    assert leftovers() == []
    assert harness.pending(make_config(h)) == [h]


def test_a_failed_setup_leaves_the_old_tree_and_no_stamp(builder, source):
    harness.install(make(source), None)
    builder.script = lambda build: write(build / "agent", "half done")
    builder.code, builder.output = 7, "npm ERR! \x1b]52;c;ZXZpbA==\x07 no network\r\n"
    failed_install(
        builder, make(source, setup="agent"), r'setup of harness "x" failed \(exit 7\), see .*/setup-x-\w+\.log'
    )
    [log] = Path(constants.LOG_ROOT, "system").iterdir()
    # What the script prints must not control the terminal, now or when the log is read.
    assert log.read_text() == "npm ERR! ]52;c;ZXZpbA== no network\n"
    assert log.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "script",
    [
        lambda build: (build / "agent").unlink(),
        lambda build: (build / "agent").chmod(0o644),
        lambda build: ((build / "agent").unlink(), (build / "agent").mkdir()),
        lambda build: ((build / "agent").unlink(), (build / "agent").symlink_to("agent")),
        lambda build: ((build / "agent").unlink(), (build / "agent").symlink_to("/nonexistent")),
    ],
    ids=["missing", "not executable", "directory", "loop", "broken link"],
)
def test_a_missing_program_leaves_the_old_tree_and_no_stamp(builder, source, script):
    harness.install(make(source), None)
    builder.script = script
    failed_install(builder, make(source, setup="agent"), 'harness "x": .*/x/agent does not exist or is not executable')


def test_absolute_links_are_followed_into_the_new_tree(builder, source):
    """uv and others link with the final path. While the old tree is there, that leads to the wrong place."""

    def script(build):
        (build / "python/v2").mkdir(parents=True)
        write(build / "python/v2/run", "new", 0o755)
        (build / "python/current").symlink_to(tree() / "python/v2")
        (build / "bin").mkdir()
        (build / "bin/run").symlink_to(tree() / "python/current/../v2/run")

    builder.script = script
    h = make(source, setup="agent", command="bin/run")
    harness.install(h, None)  # there is no old tree
    assert (tree() / "bin/run").read_text() == "new"
    builder.script = lambda build: (script(build), (build / "python/v2/run").unlink())
    failed_install(builder, h, "does not exist or is not executable")  # although the old tree has it


def test_a_program_outside_the_harness_is_not_checked(builder, source):
    harness.install(make(source, command="/usr/bin/nonexistent"), None)
    assert stamp().exists()


@pytest.mark.parametrize("stop", [KeyboardInterrupt, SystemExit])
def test_ctrl_c_ends_the_setup_unit(builder, source, stop):
    """Ending systemd-run does not end the unit."""

    def script(build):
        raise stop

    builder.script = script
    with pytest.raises(stop):
        harness.install(make(source, setup="agent"), None)
    assert builder.events[-3:] == ["setup", "stop eval-setup-x.service", f"kill {BUILD_UID}"]
    assert not stamp().exists() and leftovers() == []


def test_what_an_interrupted_installation_left_is_not_used(builder, source):
    for path in (f"{constants.STATE}/build/x", tree(".x.new"), tree(".x.old")):
        Path(path).mkdir()
        write(Path(path, "stale"), "stale")
    harness.install(make(source, setup="agent"), None)
    assert not (tree() / "stale").exists()
    assert leftovers() == []


def test_a_tree_that_cannot_be_copied_is_a_message(builder, source):
    """A script can nest directories deeper than Python can follow, or than there are file descriptors."""
    harness.install(make(source), None)

    def script(build):
        with contextlib.chdir(build):
            for _ in range(200):
                os.mkdir("d")
                os.chdir("d")

    builder.script = script
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(len(inspect.stack(0)) + 150)
    try:
        failed_install(builder, make(source, setup="agent"), 'harness "x": cannot copy')
    finally:
        sys.setrecursionlimit(limit)


# Sets the clipboard, begins a line of its own, clears the screen (as one character, U+009B), and turns text around.
EVIL = "\x1b]52;c;ZXZpbA==\x07\r\nharness \x9b2J\u202e"


def test_names_that_a_script_chose_cannot_control_the_terminal(builder, source, capsys):
    builder.script = lambda build: os.mkfifo(build / EVIL)
    log = io.StringIO()
    harness.install(make(source, setup="agent"), log)
    for text in (capsys.readouterr().out, log.getvalue()):
        assert text.isascii() and text.count("\n") == 1 and text[:-1].isprintable()
        assert "not copied: \\x1b]52;c;ZXZpbA==\\x07\\r\\nharness \\x9b2J\\u202e (FIFO)" in text


@pytest.mark.parametrize("where", ["source", "result of the script"])
def test_names_in_error_messages_cannot_control_the_terminal(builder, source, monkeypatch, where):
    """Copying never uses whole paths, but hashing does, and these can become too long."""

    def fails(root, start=""):
        if bool(start) == (where == "source"):
            raise OSError(errno.ENAMETOOLONG, os.strerror(errno.ENAMETOOLONG), f"{root}/{EVIL}")
        return "0" * 64

    monkeypatch.setattr(harness, "_hash_tree", fails)
    with pytest.raises(system.SandboxError, match="cannot read .*: File name too long") as caught:
        harness.install(make(source, setup="agent"), None)
    assert str(caught.value).isprintable()


# --- prune ------------------------------------------------------------------------------------------------------------


def test_prune(builder, source):
    kept, gone = make(source, "kept"), make(source, "gone")
    for h in (kept, gone):
        harness.install(h, None)
    tree(".gone.old").mkdir()
    tree(".git").mkdir()
    write(tree("notes.txt"), "mine")
    assert len(harness.prune(make_config(kept))) == 3
    assert sorted(os.listdir(constants.HARNESS_ROOT)) == [".git", "kept", "notes.txt"]
    assert os.listdir(f"{constants.STATE}/harness") == ["kept.json"]
    assert harness.prune(make_config(kept)) == []

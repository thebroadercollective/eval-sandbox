# SPDX-License-Identifier: Apache-2.0

import inspect
import signal
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from eval_sandbox import apply, cli, constants, sessions, supervisor, system, timeline, update, verify
from eval_sandbox.config import ConfigError
from eval_sandbox.system import CommandError, SandboxError, UsageError

RUN = "20261226t230210z-7f3a"
LOG = {"src": [], "event": None, "pid": None, "since": None, "until": None, "as_json": False}


@pytest.fixture(autouse=True)
def environment(root: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    Path(constants.LOG_ROOT, RUN).mkdir(parents=True)
    monkeypatch.setattr(system, "require_target", lambda: None)
    before = {number: signal.getsignal(number) for number in (signal.SIGHUP, signal.SIGTERM)}
    yield
    for number, handler in before.items():
        signal.signal(number, handler)


@pytest.mark.parametrize(
    ("line", "module", "function", "args", "options"),
    [
        ("apply", apply, "command", (False,), {}),
        ("apply --check", apply, "command", (True,), {}),
        ("update", update, "command", (), {}),
        ("verify", verify, "command", (), {}),
        ("stop", supervisor, "stop_command", (), {}),
        ("run bot", supervisor, "run_command", ("bot", [], None, None), {}),
        (
            "run bot --workdir d --max-runtime 90m -- --workdir x -- -h",
            supervisor,
            "run_command",
            ("bot", ["--workdir", "x", "--", "-h"], "d", "90m"),
            {},
        ),
        ("run bot --", supervisor, "run_command", ("bot", [], None, None), {}),
        ("log", timeline, "command", (None,), LOG),
        (
            f"log {RUN} --src host --src net --event file.* --pid 7 --since 10:00 --until 11:00 --json",
            timeline,
            "command",
            (RUN,),
            {
                "src": ["host", "net"],
                "event": "file.*",
                "pid": 7,
                "since": "10:00",
                "until": "11:00",
                "as_json": True,
            },
        ),
        (f"sessions {RUN}", sessions, "command", ("<run>", None), {}),
        ("sessions", sessions, "command", ("<run>", None), {}),
        (f"sessions {RUN} --out d", sessions, "command", ("<run>", Path("d")), {}),
    ],
)
def test_each_command_reaches_its_function(line, module, function, args, options, monkeypatch):
    calls = []

    def record(*args, **options) -> int:
        calls.append((args, options))
        return 3

    # The signature of the real function must accept the call.
    real = getattr(module, function)
    monkeypatch.setattr(module, function, record)
    assert cli.main(line.split()) == 3
    args = tuple(Path(constants.LOG_ROOT, RUN) if arg == "<run>" else arg for arg in args)
    assert calls == [(args, options)]
    inspect.signature(real).bind(*args, **options)


def test_log_shows_a_real_run(capsys):
    line = f'{{"v":1,"ts":"2026-12-26T23:02:10.000000Z","run":"{RUN}","src":"host","event":"proc.fork","seq":1,"pid":5,'
    Path(constants.LOG_ROOT, RUN, "host.jsonl").write_text(line + '"conn":null,"data":{"child":6}}\n')
    assert cli.main(["log", "--src", "net"]) == 0
    assert capsys.readouterr().out == ""
    assert cli.main(["log"]) == 0
    assert capsys.readouterr().out == "23:02:10.000  host  proc.fork  5  -> 6\n"


@pytest.mark.parametrize("name", ["audit", "system", "..", "../x", "/etc", "20261226t230210z-0000", ""])
def test_only_a_run_is_accepted_as_a_run(name, capsys):
    Path(constants.LOG_ROOT, "audit").mkdir()
    Path(constants.LOG_ROOT, "system").mkdir()
    assert cli.main(["sessions", name]) == 1
    message = capsys.readouterr().err
    assert message.startswith(f"eval-sandbox: no such run: {name} (see: ls ")
    assert cli.main(["log", name]) == 1
    assert capsys.readouterr().err == message


# --- errors -----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("error", "code", "expected"),
    [
        (SandboxError("a run is active"), 1, "eval-sandbox: a run is active\n"),
        (UsageError('no harness "x"'), 2, 'eval-sandbox: no harness "x"\n'),
        (CommandError(["nft"], 1, "bad\n"), 1, "eval-sandbox: nft failed (exit 1): bad\n"),
        (
            ConfigError(["version: required", "llm: required"]),
            2,
            'eval-sandbox: version: required\nllm: required\nCorrect {config}, then run "eval-sandbox apply".\n',
        ),
        (KeyboardInterrupt(), 130, "eval-sandbox: interrupted\n"),
    ],
)
def test_expected_errors_are_messages(error, code, expected, monkeypatch, capsys):
    def fail(check: bool) -> int:
        raise error

    monkeypatch.setattr(apply, "command", fail)
    assert cli.main(["apply"]) == code
    assert capsys.readouterr().err == expected.replace("{config}", constants.CONFIG_PATH)


@pytest.mark.parametrize(
    "line", ["", "x", "apply x", "run", "run bot x", "log --pid x", "sessions x y", "apply -- x", "log -- x"]
)
def test_wrong_usage(line, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(line.split())
    assert e.value.code == 2
    assert "usage: eval-sandbox" in capsys.readouterr().err


# --- help -------------------------------------------------------------------------------------------------------------


def printed(line: str, capsys) -> str:
    with pytest.raises(SystemExit) as e:
        cli.main(line.split())
    assert e.value.code == 0
    return " ".join(capsys.readouterr().out.split())


def test_version(capsys):
    assert printed("--version", capsys) == f"eval-sandbox {constants.VERSION}"


def test_log_help_explains_times_and_order(capsys):
    text = printed("log --help", capsys)
    assert "Order within a few milliseconds means nothing if the events come from different sources" in text
    assert "TIME is UTC: HH:MM[:SS[.f]] or YYYY-MM-DDTHH:MM[:SS[.f]], with or without a Z" in text


# --- signals ----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("number", [signal.SIGHUP, signal.SIGTERM])
def test_a_signal_lets_the_command_clean_up_and_a_second_one_does_not_disturb_it(number, monkeypatch):
    done = []

    def interrupted(check: bool) -> int:
        try:
            signal.raise_signal(number)
            done.append("went on")
        finally:
            signal.raise_signal(signal.SIGHUP)
            signal.raise_signal(signal.SIGTERM)
            done.append("cleaned up")
        return 0

    monkeypatch.setattr(apply, "command", interrupted)
    with pytest.raises(SystemExit) as e:
        cli.main(["apply"])
    assert done == ["cleaned up"]
    assert e.value.code == 128 + number


def test_nohup_is_respected(monkeypatch):
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    monkeypatch.setattr(apply, "command", lambda check: signal.raise_signal(signal.SIGHUP) or 0)
    assert cli.main(["apply"]) == 0


def test_modules_are_imported_only_for_their_command():
    code = "import sys, eval_sandbox.cli; print(*(m for m in sys.modules if m.startswith('eval_sandbox.')))"
    loaded = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.split()
    commands = {"apply", "update", "verify", "supervisor", "timeline", "sessions"}
    assert not commands & {name.partition(".")[2] for name in loaded}

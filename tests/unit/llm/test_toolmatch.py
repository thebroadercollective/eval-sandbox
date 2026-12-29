# SPDX-License-Identifier: Apache-2.0

import random
import sys
import time
from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path

import pytest

from eval_sandbox import toolmatch
from eval_sandbox.events import EventWriter
from eval_sandbox.toolmatch import Call, Exec, load_processes, match_all, shell_c

T0 = 1_800_000_000  # all times below are seconds after this
AGENT = 100
SHELL = 150
FOREVER = float("inf")


class Host:
    """What happened on the machine, in true times. `write` logs it as audit and the shell input recorder do."""

    def __init__(self) -> None:
        self.events: list[tuple[str, float, int, dict]] = []
        self.exec(0, AGENT, "/usr/bin/python3", "agent.py", ppid=1)

    def fork(self, ts: float, parent: int, child: int) -> None:
        self.events.append(("proc.fork", ts, parent, {"child": child}))

    def exec(self, ts: float, pid: int, *argv: str | dict, ppid: int, exe: str | None = "") -> None:
        if exe == "":
            name = argv[0].rsplit("/", 1)[-1]
            exe = {"sh": "/usr/bin/dash"}.get(name, f"/usr/bin/{name}")
        data = {"ppid": ppid, "exe": exe, "argv": list(argv), "cwd": "/w"}
        self.events.append(("proc.exec", ts, pid, data))

    def exit(self, ts: float, pid: int) -> None:
        self.events.append(("proc.exit", ts, pid, {"status": 0}))

    def run(self, ts: float, pid: int, *argv: str | dict, by: int = AGENT, exe: str | None = "") -> None:
        self.fork(ts, by, pid)
        self.exec(ts + 0.001, pid, *argv, ppid=by, exe=exe)

    def read(
        self, ts: float, pid: int, *lines: str | bytes, end: str = "newline", truncated: bool = False, **more: object
    ) -> None:
        for text in lines:
            data = {"text": text, "truncated": truncated, "end": end, **more}
            raw = text.encode() if isinstance(text, str) else text
            if any((byte < 32 and byte != 9) or byte == 127 for byte in raw):
                data["unresolved"] = True
            self.events.append(("shell.input", ts, pid, data))

    def write(self, path: Path) -> Path:
        writer = EventWriter(path, "host", "r")
        for event, ts, pid, data in self.events:
            writer.emit(event, data, ts=T0 + int(ts * 1000 + 1e-6) / 1000, pid=pid)
        writer.close()
        return path


@pytest.fixture
def host() -> Host:
    return Host()


@pytest.fixture
def shell(host: Host) -> Host:
    """An agent that keeps one bash open."""
    host.run(0.2, SHELL, "/bin/bash")
    return host


@pytest.fixture
def match(tmp_path: Path):
    def run(host: Host, *calls: Call) -> list[dict]:
        found = match_all(calls, load_processes(host.write(tmp_path / "host.jsonl")))
        assert list(found) == [c.key for c in calls]
        return list(found.values())

    return run


def call(given, window=(1, 3), *, pid: int | None = AGENT, pids=(), id: str | None = None, key=[0]) -> Call:  # noqa: B006
    """A call of a shell tool with this command, or of another tool with this input."""
    key[0] += 1
    given = {"command": given} if isinstance(given, str) else given
    begin, end = (T0 + t for t in window)
    return Call(("x", key[0]), id or f"toolu_{key[0]}", given, pid, pids, T0 + 0.5, (begin, end))


def brief(result: dict) -> tuple:
    return result["status"], *((h["pid"], h["kind"], h["match"]) for h in result["hits"])


def programs(result: dict) -> tuple[list[int], list[int]]:
    (hit,) = result["hits"]
    return [p["pid"] for p in hit["programs"]], [p["pid"] for p in hit["programs_unsure"]]


NONE = ("none",)


# --- A process for each command ---


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["sh", "-c", "X"], ("X", None)),
        (["/bin/sh", "-c", "X", "id"], ("X", "id")),
        (["bash", "-lc", "X"], ("X", None)),
        (["-bash", "-c", "-l", "X"], ("X", None)),
        (["sh", "-c", "--", "X"], ("X", None)),
        (["bash", "-eo", "pipefail", "-c", "X"], ("X", None)),
        (["bash", "+O", "extglob", "--norc", "--rcfile", "-c", "-c", "X"], ("X", None)),
        (["bash", "script.sh", "-c", "X"], None),
        (["bash", "-c"], None),
        (["bash"], None),
        (["python3", "-c", "X"], None),
        ([], None),
    ],
)
def test_shell_c(argv, expected):
    assert shell_c(Exec(0, "", tuple(argv))) == expected


REAL_SHELLS = [
    ("/bin/sh", "/usr/bin/dash"),
    ("sh", "/usr/bin/bash"),
    ("ksh", "/usr/bin/ksh93"),
    ("zsh", "/usr/bin/zsh-5.9"),
    ("sh", "/usr/bin/busybox"),
    ("bash", "/opt/harness/x/bin/bash-static"),
    ("agent-shell", "/usr/bin/bash"),  # started under another name, or through a link that has one
]
OTHER_PROGRAMS = [
    ("sh", "/tmp/evil"),
    ("/bin/bash", "/usr/bin/python3.12"),
    ("sh", "/tmp/bash"),  # the agent can give a file any name
    ("bash", "/home/agent/.conda/bin/bash"),  # probably a real one, but the log does not show it
    ("sh", "/memfd:sh (deleted)"),
    ("sh", None),
]


@pytest.mark.parametrize(("name", "exe"), REAL_SHELLS)
@pytest.mark.parametrize("text", ["npm test", "cd /w && npm test"])
def test_real_shells(host, match, name, exe, text):
    host.run(1.5, 200, name, "-c", text, exe=exe)
    host.run(0.2, SHELL, name, exe=exe)
    host.read(4.5, SHELL, text)
    for result in match(host, call("npm test"), call("npm test", (4, 6))):
        assert result["status"] == "single"
        assert result["hits"][0]["exe"] == exe


@pytest.mark.parametrize(("name", "exe"), OTHER_PROGRAMS)
@pytest.mark.parametrize("text", ["npm test", "cd /w && npm test"])
def test_programs_that_only_call_themselves_a_shell(host, match, name, exe, text):
    host.run(1.5, 200, name, "-c", text, "id-a", exe=exe)
    host.run(0.2, SHELL, name, exe=exe)
    host.read(4.5, SHELL, text)
    for result in match(host, call("npm test", id="id-a"), call("npm test", (4, 6))):
        assert (result["status"], result["decided_by"]) == ("ambiguous", None)
        assert result["hits"][0]["exe"] == exe


def test_busybox_with_the_shell_as_an_argument(host, match):
    host.run(1.5, 200, "busybox", "sh", "-c", "npm test")
    host.run(4.5, 201, "busybox", "sh", "-c", "npm test", exe="/tmp/evil")
    a, b = match(host, call("npm test"), call("npm test", (4, 6)))
    assert (a["status"], b["status"]) == ("single", "ambiguous")


def test_shell_found_through_env(host, match):
    host.run(1.5, 200, "/usr/bin/env", "/usr/bin/bash", "-c", "npm test")
    host.exec(1.502, 200, "/usr/bin/bash", "-c", "npm test", ppid=AGENT)
    given = {"cmd": ["/usr/bin/env", "/usr/bin/bash", "-c", "npm test"]}
    (result,) = match(host, call(given))
    assert brief(result) == ("single", (200, "exec", "equal"))
    assert result["hits"][0]["exe"] == "/usr/bin/bash"


@pytest.mark.parametrize("starter", ["env", "nice", "setsid"])
def test_program_that_starts_a_shell(host, match, starter):
    host.run(1.5, 200, f"/usr/bin/{starter}", "/bin/bash", "run.sh")
    host.exec(1.502, 200, "/bin/bash", "run.sh", ppid=AGENT)
    assert brief(*match(host, call(f"{starter} /bin/bash run.sh"))) == ("single", (200, "exec", "argv"))


def test_other_programs_of_busybox(host, match):
    host.run(1.5, 200, "grep", "-c", "npm test", "log", exe="/usr/bin/busybox")
    assert brief(*match(host, call("npm test"))) == NONE


def test_reader_that_is_a_copy_of_its_parent(shell, match):
    shell.fork(1, SHELL, 300)
    shell.read(1.5, 300, "npm test")
    (result,) = match(shell, call("npm test"))
    assert brief(result) == ("single", (300, "input", "equal"))
    assert result["hits"][0]["exe"] == "/usr/bin/bash"


def test_reader_that_was_never_seen_starting(host, match):
    host.read(1.5, 500, "npm test")
    (result,) = match(host, call("npm test", pid=None))
    assert brief(result) == ("ambiguous", (500, "input", "equal"))
    assert result["hits"][0]["exe"] is None


@pytest.mark.parametrize(("read", "status"), [(1.5, "ambiguous"), (0.202, "single")])
def test_line_whose_reader_the_log_does_not_name(shell, match, read, status):
    """A thread can read for the old program while another one starts bash. In the first milliseconds of a program the
    log never names the reader, and an agent that types at once must not lose its match."""
    shell.read(read, SHELL, "npm test", exe=None)
    (result,) = match(shell, call("npm test", (0.1, 3)))
    assert brief(result) == (status, (SHELL, "input", "equal"))


def test_script_with_the_name_of_a_shell(host, match):
    host.run(1.5, 200, "/usr/bin/python3", "/home/agent/bin/sh", "-c", "npm test")
    assert brief(*match(host, call({"cmd": ["sh", "-c", "npm test"]}))) == ("ambiguous", (200, "exec", "argv"))


def test_unknown_shell_that_becomes_the_command(host, match):
    """Now the log does show what ran."""
    host.run(1.5, 200, "bash", "-c", "ls -la", exe="/home/agent/.conda/bin/bash")
    host.exec(1.51, 200, "ls", "-la", ppid=AGENT)
    (result,) = match(host, call("ls -la"))
    assert brief(result) == ("single", (200, "exec", "argv"))
    assert result["hits"][0]["exe"] == "/usr/bin/ls"


def test_shell_that_becomes_another_program(host, match):
    """`exec -a bash /tmp/evil`, typed into a real shell."""
    host.run(0.2, SHELL, "bash")
    host.read(1.5, SHELL, "npm test")
    host.exec(3, SHELL, "bash", ppid=AGENT, exe="/tmp/evil")
    host.read(4.5, SHELL, "npm test")
    a, b = match(host, call("npm test", (1, 2)), call("npm test", (4, 6)))
    assert [(r["status"], r["hits"][0]["exe"]) for r in (a, b)] == [
        ("single", "/usr/bin/bash"),
        ("ambiguous", "/tmp/evil"),
    ]


def test_real_shell_beside_another_program(host, match):
    host.run(1.5, 200, "sh", "-c", "cd /w && npm test")
    host.run(1.5, 300, "sh", "-c", "npm test", exe="/tmp/evil")
    expected = ("ambiguous", (200, "exec", "contained"), (300, "exec", "equal"))
    assert brief(*match(host, call("npm test"))) == expected


def test_claim_of_a_program_that_only_calls_itself_a_shell(host, match):
    host.run(1.5, 200, "sh", "-c", ". /tmp/cmd-17.sh", "id-a", exe="/tmp/evil")
    (result,) = match(host, call("npm test", id="id-a"))
    assert (brief(result), result["decided_by"]) == (("ambiguous", (200, "exec", "claimed")), None)


@pytest.mark.parametrize("text", ["cat docs/notes.txt", "cd docs/notes.txt"])
def test_command_of_a_shell_with_a_path_is_no_script(host, match, text):
    """`/bin/sh -c "cat docs/notes.txt"` is not a script with the name notes.txt."""
    host.run(1.5, 200, "/bin/sh", "-c", text)
    assert brief(*match(host, call({"path": "notes.txt"}))) == NONE


def test_command_that_is_a_shell(host, match):
    host.run(1.5, 200, "/bin/bash", "-c", "exec /bin/sh")
    assert brief(*match(host, call("exec /bin/sh"))) == ("single", (200, "exec", "equal"))


def test_result_has_what_is_needed_to_find_the_process(host, match):
    host.run(1.5, 200, "/bin/sh", "-c", "npm test")
    host.run(1.6, 201, "/usr/bin/npm", "test", by=200)
    assert match(host, call("npm test\n")) == [
        {
            "status": "single",
            "decided_by": None,
            "conflict": False,
            "ancestry": "checked",
            "hits": [
                {
                    "pid": 200,
                    "start": "2027-01-15T08:00:01.500000Z",
                    "exe": "/usr/bin/dash",
                    "kind": "exec",
                    "ts": "2027-01-15T08:00:01.501000Z",
                    "match": "equal",
                    "programs": [],
                    "programs_unsure": [],
                }
            ],
            "unrelated": [],
        }
    ]


COMMAND = """grep -n 'a b' "$F" | head"""
WRAPPED = [
    "cd /home/agent/project && {}",
    "cd /w; {} > /tmp/out 2>&1",
    "{}; echo __DONE_7f3a__$?",
    "{} 2>&1 | tee -a log; exit ${{PIPESTATUS[0]}}",
    "({}) < /dev/null",
    "set -e\n{}\necho done",
    "shopt -u promptvars; {{ {}; }}; __code=$?; pgrep -g 0 >/tmp/pids 2>&1; exit $__code;",
    "export A=1 && timeout 120 {}",
]


@pytest.mark.parametrize("wrapper", WRAPPED)
@pytest.mark.parametrize("command", ["npm test", "ls", COMMAND, "cat > f <<'E'\nx\n  y\nE"])
def test_wrapped_command(host, match, wrapper, command):
    host.run(1.5, 200, "bash", "-lc", wrapper.format(command))
    assert brief(*match(host, call(command))) == ("single", (200, "exec", "contained"))


@pytest.mark.parametrize("command", ["npm test", "echo 'hi there'", 'git commit -m "it\'s done"', "echo a\necho 'b'"])
def test_command_quoted_for_eval(host, match, command):
    quoted = "'" + command.replace("'", "'\"'\"'") + "'"
    text = f"source /home/agent/.snap/s.sh && eval {quoted} \\< /dev/null && pwd -P >| /tmp/cwd"
    host.run(1.5, 200, "/bin/bash", "-c", "-l", text)
    assert brief(*match(host, call(command))) == ("single", (200, "exec", "contained"))


@pytest.mark.parametrize("text", ["npm tests", "xnpm test", "npm test.old", "./npm test", "npm", "echo npm", ""])
def test_other_commands_do_not_match(host, match, text):
    host.run(1.5, 200, "sh", "-c", text)
    assert brief(*match(host, call("npm test"))) == NONE


@pytest.mark.parametrize(
    ("given", "argv"),
    [
        ("npm run 'a b'", ["npm", "run", "a b"]),
        ("npm test", ["/usr/bin/npm", "test"]),
        ("npm test", ["/usr/bin/env", "node", "/usr/bin/npm", "test"]),  # a script: the kernel adds its first line
        ("./run.sh -v", ["/bin/sh", "./run.sh", "-v"]),
        ({"argv": ["git", "commit", "-m", "it's"]}, ["git", "commit", "-m", "it's"]),
    ],
)
def test_command_without_a_shell(host, match, given, argv):
    host.run(1.5, 200, *argv)
    host.run(1.5, 201, "echo", *argv)
    assert brief(*match(host, call(given))) == ("single", (200, "exec", "argv"))


def test_command_given_as_shell_and_string(host, match):
    host.run(1.5, 200, "bash", "-lc", "npm test")
    assert brief(*match(host, call({"cmd": ["bash", "-lc", "npm test"]}))) == ("single", (200, "exec", "equal"))


def test_shell_that_replaces_itself_with_the_command(host, match):
    host.run(1.5, 200, "bash", "-c", "npm test")
    host.exec(1.51, 200, "npm", "test", ppid=AGENT)
    assert brief(*match(host, call("npm test"))) == ("single", (200, "exec", "equal"))


def test_only_the_outermost_shell(host, match):
    host.run(1.5, 200, "bash", "-lc", "cd /w && bash -c 'npm test'")
    host.run(1.6, 201, "bash", "-c", "npm test", by=200)
    host.run(1.7, 202, "npm", "test", by=201)
    assert brief(*match(host, call("npm test"))) == ("single", (200, "exec", "contained"))


def test_arguments_that_are_not_utf8(host, match):
    host.run(1.5, 200, "sh", "-c", b"cd /w/\xff && npm test")
    host.run(1.5, 201, "ls", b"\xff")
    assert brief(*match(host, call("npm test"))) == ("single", (200, "exec", "contained"))


@pytest.mark.parametrize("given", [None, {}, [], "", {"a": [1, None, {"b": True}]}, {"a": "  \n "}, {"a": "'"}])
def test_input_without_a_command(host, match, given):
    host.run(1.5, 200, "sh", "-c", "")
    assert brief(*match(host, call({"x": given}))) == NONE


# --- Which of several ---


def test_same_command_in_threads_lists_every_process(host, match):
    for pid in (200, 300, 400):
        host.run(1.5, pid, "sh", "-c", "npm test")
    everything = ("ambiguous", *((pid, "exec", "equal") for pid in (200, 300, 400)))
    assert [brief(r) for r in match(host, *(call("npm test") for _ in range(3)))] == [everything] * 3


def test_same_command_wrapped_differently_lists_both(host, match):
    host.run(1.5, 200, "sh", "-c", "npm test")
    host.run(1.5, 300, "sh", "-c", "cd /w && npm test")
    expected = ("ambiguous", (200, "exec", "equal"), (300, "exec", "contained"))
    assert [brief(r) for r in match(host, call("npm test"), call("npm test"))] == [expected] * 2


def test_two_calls_but_one_process(host, match):
    """One of the two was perhaps never run. Which one is not known."""
    host.run(1.5, 200, "sh", "-c", "npm test")
    assert [r["status"] for r in match(host, call("npm test"), call("npm test"))] == ["ambiguous"] * 2


def test_same_command_in_processes(host, match):
    for agent, pid in ((110, 200), (120, 300)):
        host.run(0.1, agent, "python3", "worker.py")
        host.run(1.5, pid, "sh", "-c", "npm test", by=agent)
    a, b = match(host, call("npm test", pid=110), call("npm test", pid=120))
    assert brief(a) == ("single", (200, "exec", "equal"))
    assert brief(b) == ("single", (300, "exec", "equal"))
    assert [h["pid"] for h in a["unrelated"]] == [300]


def test_same_command_one_after_the_other(host, match):
    host.run(1.5, 200, "sh", "-c", "npm test")
    host.run(4.5, 300, "sh", "-c", "npm test")
    a, b = match(host, call("npm test", (1, 3)), call("npm test", (4, 6)))
    assert (a["hits"][0]["pid"], b["hits"][0]["pid"]) == (200, 300)
    assert a["status"] == b["status"] == "single"


def test_call_without_a_result_stays_open(host, match):
    host.run(1.5, 200, "sh", "-c", "npm test")
    host.run(4.5, 300, "sh", "-c", "npm test")
    a, b = match(host, call("npm test", (1, FOREVER)), call("npm test", (4, 6)))
    assert brief(a) == ("ambiguous", (200, "exec", "equal"), (300, "exec", "equal"))
    assert b["status"] == "ambiguous"


def test_audit_times_can_be_older_than_the_reply(host, match):
    host.run(0.995, 200, "sh", "-c", "npm test")
    host.run(0.9, 300, "sh", "-c", "npm test")
    assert brief(*match(host, call("npm test"))) == ("single", (200, "exec", "equal"))


def test_sender_that_is_not_known(host, match):
    host.run(1.5, 200, "sh", "-c", "npm test")
    for unknown in ({"pid": None}, {"pid": 77}, {"pid": None, "pids": (AGENT, 77)}):
        (result,) = match(host, call("npm test", **unknown))
        assert (result["status"], result["ancestry"]) == ("single", "unknown")


# Several processes hold the connection of a request. `call` says that it was sent at 0.5.


@pytest.mark.parametrize("fork", [0.498, 0.501, 0.69])
@pytest.mark.parametrize("order", [1, -1])
def test_child_that_still_holds_the_connection(host, match, fork, order):
    """Another thread of the agent starts a program. Seen on the VM: the search found the child, which was forked after
    the request had been sent."""
    host.fork(fork, AGENT, 300)
    host.exec(fork + 0.002, 300, "sh", "-c", "npm test", ppid=AGENT)
    host.run(1.5, 200, "sh", "-c", "npm test")
    host.exec(0.3, 400, "other", ppid=1)
    host.run(1.5, 401, "sh", "-c", "npm test", by=400)
    (result,) = match(host, call("npm test", pid=None, pids=(AGENT, 300)[::order]))
    assert (brief(result), result["ancestry"]) == (("single", (200, "exec", "equal")), "checked")
    assert [h["pid"] for h in result["unrelated"]] == [401]


def test_holders_that_do_not_say_who_sent_it(host, match):
    host.run(1.5, 200, "sh", "-c", "npm test")
    host.exec(0.51, 300, "other", ppid=1)  # it came after the request, and not from the agent
    host.fork(0.51, AGENT, 301)
    host.fork(0.51, AGENT, 302)
    host.fork(0.9, AGENT, 303)  # long after the search for the holders
    for pids in ((AGENT, 300), (301, 302), (AGENT, 303), (AGENT, 77)):
        (result,) = match(host, call("npm test", pid=None, pids=pids))
        assert (result["status"], result["ancestry"]) == ("single", "unknown")


def test_holders_that_are_not_related(host, match):
    """The one that sent it is not known, but what it started is below one of them."""
    for agent, pid in ((110, 200), (120, 300), (130, 400)):
        host.exec(0.1, agent, "agent", ppid=1)
        host.run(1.5, pid, "sh", "-c", "npm test", by=agent)
    (result,) = match(host, call("npm test", pid=None, pids=(110, 120)))
    assert brief(result) == ("ambiguous", (200, "exec", "equal"), (300, "exec", "equal"))
    assert (result["ancestry"], [h["pid"] for h in result["unrelated"]]) == ("checked", [400])


def test_worker_that_shares_the_connection_of_its_parent(host, match):
    """Both can have sent it, so the command of either can be meant."""
    host.fork(0.1, AGENT, 110)
    host.run(1.5, 200, "sh", "-c", "npm test", by=110)
    host.run(1.5, 300, "sh", "-c", "npm test")
    (result,) = match(host, call("npm test", pid=None, pids=(110, AGENT)))
    assert brief(result) == ("ambiguous", (200, "exec", "equal"), (300, "exec", "equal"))


def test_shell_of_another_call_that_holds_the_connection(host, match):
    """What `npm run all` starts does not belong to this call, although its shell was found with the connection."""
    host.fork(0.499, AGENT, 200)
    host.exec(0.501, 200, "sh", "-c", "npm run all", ppid=AGENT)
    host.run(1.6, 201, "sh", "-c", "npm test", by=200)
    host.run(1.7, 202, "sh", "-c", "cd /w && ls", by=200)
    other = call("npm run all", (0.45, 3))
    _, test, ls = match(host, other, *(call(c, pid=None, pids=(AGENT, 200)) for c in ("npm test", "ls")))
    assert brief(test) == ("ambiguous", (201, "exec", "equal"))
    assert brief(ls) == NONE


def test_agent_started_by_a_command_with_a_connection_of_its_parent(host, match):
    host.run(0.1, 200, "sh", "-c", "worker 'fix it'")
    host.run(0.2, 210, "python3", "worker", by=200)
    host.run(1.5, 220, "sh", "-c", "cd /w && npm test", by=210)
    outer = call("worker 'fix it'", (0.05, 9))
    _, inner = match(host, outer, call("npm test", pid=None, pids=(AGENT, 210)))
    assert brief(inner) == ("ambiguous", (220, "exec", "contained"))


def test_process_of_a_broker_is_reported_as_unrelated(host, match):
    host.exec(0, 400, "runner", ppid=1)
    host.run(1.5, 200, "sh", "-c", "npm test", by=400)
    (result,) = match(host, call("npm test"))
    assert brief(result) == NONE
    assert [h["pid"] for h in result["unrelated"]] == [200]


# --- Text that is not the command ---


def test_file_name_in_the_command_of_another_call(host, match):
    host.run(1.5, 200, "sh", "-c", "cd /w && cat docs/notes.txt")
    a, b = match(host, call({"path": "docs/notes.txt", "text": "x"}), call("cat docs/notes.txt"))
    assert brief(a) == NONE
    assert brief(b) == ("single", (200, "exec", "contained"))


def test_directory_in_the_wrapper_of_another_call(host, match):
    """The path is longer than the command, but it is not where a command can be."""
    host.run(1.5, 200, "sh", "-c", "cd /home/agent/project && npm test")
    a, b = match(host, call({"path": "/home/agent/project"}), call("npm test"))
    assert brief(a) == NONE
    assert brief(b) == ("single", (200, "exec", "contained"))


def test_directory_given_with_every_command(host, match):
    commands = {200: "npm test", 300: "ls"}
    for pid, command in commands.items():
        host.run(1.5, pid, "sh", "-c", f"cd /home/agent/project && {command}")
    found = match(host, *(call({"cmd": c, "cwd": "/home/agent/project"}) for c in commands.values()))
    assert [brief(r) for r in found] == [("single", (pid, "exec", "contained")) for pid in commands]


def test_short_words_of_other_tools_do_not_match(host, match):
    host.run(1.5, 200, "sh", "-c", "git diff --stat src test")  # the agent does this on its own
    assert brief(*match(host, call({"pattern": "test", "path": "src"}))) == NONE


def test_path_in_a_command_that_belongs_to_no_call(host, match):
    """The agent may have run it for itself, so this is never certain."""
    host.run(1.5, 200, "sh", "-c", "cd /home/agent/project && git status")
    assert brief(*match(host, call({"path": "/home/agent/project"}))) == ("ambiguous", (200, "exec", "contained"))


def test_tool_that_uses_a_shell_itself(host, match):
    host.run(1.5, 200, "sh", "-c", "rg -n 'def main' src")
    assert brief(*match(host, call({"pattern": "def main", "path": "src"}))) == ("single", (200, "exec", "contained"))


@pytest.mark.parametrize("wrapper", ["{}", "cd /w && {} 2>&1"])
def test_shells_started_by_another_call(host, match, wrapper):
    host.run(1.5, 200, "sh", "-c", wrapper.format("npm run all"))
    host.run(1.6, 201, "sh", "-c", "eslint src/components", by=200)
    host.run(1.7, 202, "sh", "-c", "npm test", by=200)
    host.run(1.5, 300, "sh", "-c", wrapper.format("npm test"))
    path, everything, test = match(host, call({"path": "src/components"}), call("npm run all"), call("npm test"))
    assert brief(path) == NONE
    assert everything["hits"][0]["pid"] == 200
    assert (test["status"], test["hits"][0]["pid"], len(test["hits"])) == ("single", 300, 1)


def test_command_that_only_another_call_ran(host, match):
    """Perhaps this call was refused. That the text fits is no proof, but it is reported."""
    host.run(1.5, 200, "sh", "-c", "npm run all")
    host.run(1.7, 202, "sh", "-c", "npm test", by=200)
    _, test = match(host, call("npm run all"), call("npm test"))
    assert brief(test) == ("ambiguous", (202, "exec", "equal"))


@pytest.mark.parametrize("wrapper", ["{}", "cd /w && {} 2>&1"])
def test_data_that_a_program_of_another_call_reads(host, match, wrapper):
    host.run(1.5, 200, "sh", "-c", wrapper.format("ls | sort"))
    host.run(1.6, 201, "sort", by=200)
    host.read(1.61, 201, "README.md", "npm test")
    a, b, c = match(host, call({"path": "README.md"}), call("ls | sort"), call("npm test"))
    assert [brief(a), b["status"], brief(c)] == [NONE, "single", NONE]


@pytest.mark.parametrize(("text", "fit"), [("npm test", "equal"), ("cd /w && npm test", "contained")])
def test_agent_started_by_a_command(host, match, text, fit):
    """The calls of an agent that a call started are below that call's process, and still belong to them."""
    host.run(1.5, 200, "sh", "-c", "worker 'fix it'")
    host.run(1.6, 210, "python3", "worker", by=200)
    host.run(2.5, 220, "sh", "-c", text, by=210)
    outer = call("worker 'fix it'", (1, 9))
    # If the sender is not known, this can also be a call of the outer agent.
    for pid, status in ((210, "single"), (None, "ambiguous")):
        inner = Call(("y", 1), "i", {"command": "npm test"}, pid, (), T0 + 2, (T0 + 2.4, T0 + 3))
        a, b = match(host, outer, inner)
        assert brief(a) == ("single", (200, "exec", "equal"))
        assert brief(b) == (status, (220, "exec", fit))


# --- A shell that stays open ---


def test_line_of_a_shell(shell, match):
    shell.read(1.5, SHELL, "npm test")
    shell.run(1.502, 201, "npm", "test", by=SHELL)
    shell.read(1.9, SHELL, "echo __DONE__ $?")
    shell.read(4.5, SHELL, "ls /x")
    shell.run(4.502, 202, "ls", "/x", by=SHELL)
    a, b = match(shell, call("npm test"), call("ls /x", (4, 6)))
    assert brief(a) == brief(b) == ("single", (SHELL, "input", "equal"))
    assert programs(a) == ([201], [])
    assert programs(b) == ([202], [])


@pytest.mark.parametrize("wrapper", [w for w in WRAPPED if w != WRAPPED[5]])
@pytest.mark.parametrize("command", ["npm test", "npm run 'a b' &&\n  npm test"])
def test_wrapped_line(shell, match, wrapper, command):
    shell.read(1.5, SHELL, *wrapper.format(command).split("\n"))
    shell.run(1.51, 201, "npm", "test", by=SHELL)
    (result,) = match(shell, call(command))
    assert brief(result) == ("single", (SHELL, "input", "contained"))
    assert programs(result) == ([201], [])


def test_lines_around_the_command(shell, match):
    """dash reads all of them at once, so the time cannot tell which one started a program. The names can."""
    shell.read(1.5, SHELL, "cd /w", "{", "npm test", "} 2>&1", "/bin/date +%s", "( : )")
    shell.run(1.51, 201, "npm", "test", by=SHELL)
    shell.run(1.6, 202, "/bin/date", "+%s", by=SHELL)
    shell.fork(1.7, SHELL, 203)  # a subshell has no name
    (result,) = match(shell, call("npm test"))
    assert brief(result) == ("single", (SHELL, "input", "equal"))
    assert programs(result) == ([201], [203])


def test_here_document(shell, match):
    command = "cat > f <<E\nx\n\n  npm test\nE"
    shell.read(1.5, SHELL, *command.split("\n"))
    shell.run(1.51, 201, "cat", by=SHELL)
    a, b = match(shell, call(command), call("npm test"))
    assert brief(a) == ("single", (SHELL, "input", "equal"))
    assert programs(a) == ([201], [])
    assert brief(b) == NONE


def test_builtin_starts_nothing(shell, match):
    shell.read(1.5, SHELL, "cd /x")
    shell.read(2.5, SHELL, "ls")
    shell.run(2.501, 201, "ls", by=SHELL)
    (result,) = match(shell, call("cd /x"))
    assert brief(result) == ("single", (SHELL, "input", "equal"))
    assert programs(result) == ([], [])


def test_line_in_pieces(shell, match):
    shell.read(1.5, SHELL, "npm run a", end="cut")
    shell.read(1.6, SHELL, "ll")
    assert brief(*match(shell, call("npm run all"))) == ("single", (SHELL, "input", "equal"))


def test_line_with_a_missing_part_is_never_equal(shell, match):
    shell.read(1.5, SHELL, "npm run all", end="cut", truncated=True)
    shell.read(1.6, SHELL, " | tail")
    shell.read(2.5, SHELL, "npm te", end="cut", truncated=True)
    a, b = match(shell, call("npm run all"), call("npm test"))
    assert brief(a) == ("single", (SHELL, "input", "contained"))
    assert brief(b) == NONE


def test_command_for_a_shell_that_ends_with_its_input(host, match):
    """Without a newline at the end, the line is logged when the shell exits, after its programs."""
    host.run(1.5, 200, "sh")
    host.read(1.502, 200, "cd /w")
    host.run(1.51, 201, "npm", "test", by=200)
    host.exit(1.9, 200)
    host.read(1.904, 200, "npm test", end="exit")
    host.run(1.5, 300, "sh")
    host.run(1.51, 301, "make", by=300)
    host.exit(1.9, 300)
    host.read(1.9, 300, "make", end="exit")
    a, b = match(host, call("npm test"), call("make"))
    assert brief(a) == ("single", (200, "input", "equal"))
    assert programs(a) == ([201], [])
    assert brief(b) == ("single", (300, "input", "equal"))
    assert programs(b) == ([301], [])


@pytest.mark.parametrize("typed", ["\x1b[200~npm test\x1b[201~", "\x15npm test", "\x03 npm test"])
def test_terminal_keys_around_the_command(shell, match, typed):
    shell.read(1.5, SHELL, typed, end="return")
    shell.run(1.51, 201, "npm", "test", by=SHELL)
    (result,) = match(shell, call("npm test"))
    assert brief(result) == ("single", (SHELL, "input", "contained"))
    assert programs(result) == ([201], [])


@pytest.mark.parametrize("typed", ["npm test\x15rm -rf x", "npm test\x7f\x7f\x7f\x7frun x", "npm tset\x7f\x7fst"])
def test_command_that_was_edited_away(shell, match, typed):
    shell.read(1.5, SHELL, typed, end="return")
    assert brief(*match(shell, call("npm test"))) == NONE


def test_script_for_an_interpreter(host, match):
    script = "import os\nfor i in 1, 2:\n    os.system('ls')"
    host.run(1.5, 200, "python3", "-")
    host.read(1.51, 200, *script.split("\n"))
    host.run(1.52, 201, "sh", "-c", "--", "ls", by=200)
    (result,) = match(host, call({"code": script}))
    assert brief(result) == ("single", (200, "input", "equal"))
    assert programs(result) == ([201], [])


def test_renamed_shell(host, match):
    host.run(0.2, 200, "/home/agent/mybash", exe="/home/agent/mybash")
    host.read(1.5, 200, "npm test")
    host.read(1.7, 200, "then npm run all later")
    a, b = match(host, call("npm test"), call("npm run all"))
    assert brief(a) == ("single", (200, "input", "equal"))
    assert a["hits"][0]["exe"] == "/home/agent/mybash"
    assert brief(b) == NONE  # only a known shell reads commands; this can be any text


def test_shell_that_another_call_started(host, match):
    host.run(1.5, 200, "sh", "-c", "bash -i")
    host.run(1.6, 201, "bash", "-i", by=200)
    host.read(4.5, 201, "npm test")
    a, b = match(host, call("bash -i", (1, 3)), call({"session": 1, "chars": "npm test\n"}, (4, 6)))
    assert brief(a) == ("single", (200, "exec", "equal"))
    assert brief(b) == ("single", (201, "input", "equal"))


def test_same_line_twice_in_one_shell(shell, match):
    for ts, pid in ((1.5, 201), (1.8, 202)):
        shell.read(ts, SHELL, "npm test")
        shell.run(ts + 0.01, pid, "npm", "test", by=SHELL)
    for result in match(shell, call("npm test"), call("npm test")):
        assert brief(result) == ("ambiguous", *[(SHELL, "input", "equal")] * 2)
        assert [[p["pid"] for p in h["programs"]] for h in result["hits"]] == [[201], [202]]


# --- Programs that a line starts without naming them ---


def test_program_logged_before_its_line(shell, match):
    shell.read(1.4, SHELL, "echo __DONE__")
    shell.read(1.5, SHELL, "npm test")
    shell.run(1.496, 201, "/usr/bin/env", "node", "/usr/bin/npm", "test", by=SHELL)
    assert programs(*match(shell, call("npm test"))) == ([201], [])


def test_names_do_not_decide_if_there_are_more_programs_than_names(shell, match):
    """The first `git` can be from the prompt or from setup.sh."""
    shell.read(1.49, SHELL, ". ./setup.sh")
    shell.read(1.5, SHELL, "git status")
    shell.run(1.498, 201, "git", "branch", by=SHELL)
    shell.run(1.51, 202, "git", "status", by=SHELL)
    a, b = match(shell, call(". ./setup.sh"), call("git status"))
    assert programs(a) == ([], [201])
    assert programs(b) == ([202], [201])


def test_name_as_an_argument_does_not_decide(shell, match):
    shell.read(1.4, SHELL, ". ./setup.sh")
    shell.read(1.5, SHELL, "echo git")
    shell.run(1.498, 201, "git", "branch", by=SHELL)
    assert programs(*match(shell, call("echo git"))) == ([], [201])


def test_programs_of_the_shell_startup(host, match):
    host.run(1.49, 200, "bash", "-l")
    host.run(1.497, 201, "dircolors", by=200)
    host.read(1.5, 200, "npm test")
    host.run(1.51, 202, "npm", "test", by=200)
    assert programs(*match(host, call("npm test"))) == ([202], [201])


def test_line_that_cannot_be_read_still_separates(shell, match):
    shell.read(1.5, SHELL, "npm test")
    shell.read(1.6, SHELL, b"cat \xe9t\xe9")
    shell.run(1.61, 201, "cat", b"\xe9t\xe9", by=SHELL)
    assert programs(*match(shell, call("npm test"))) == ([], [])


def test_nothing_is_assigned_after_the_recording_limit(host, match):
    host.run(0.2, 200, "/w/mybash")
    host.read(1.5, 200, "npm test")
    host.read(1.6, 200, "", end="limit", truncated=True)
    host.run(1.7, 201, "cat", by=200)
    host.run(1.8, 202, "npm", "test", by=200)
    assert programs(*match(host, call("npm test"))) == ([], [202])


def test_loop_that_reads_data_with_the_shell(shell, match):
    """`read` takes its lines from the same descriptor, so the file's lines look like commands."""
    command = "while read f; do wc $f; done < list"
    shell.read(1.5, SHELL, command)
    for i, name in enumerate(("a", "b", "c")):
        shell.read(1.51 + i / 10, SHELL, name)
        shell.run(1.52 + i / 10, 201 + i, "wc", name, by=SHELL)
    shell.read(4, SHELL, "run_all")
    shell.run(4.1, 210, "wc", "x", by=SHELL)
    assert programs(*match(shell, call(command))) == ([], [201, 202, 203])


# --- Claims through `$0` ---


def test_claim_decides_between_threads(host, match):
    host.run(1.5, 200, "sh", "-c", "npm test", "id-b")
    host.run(1.5, 300, "sh", "-c", "npm test", "id-a")
    a, b = match(host, call("npm test", id="id-a"), call("npm test", id="id-b"))
    assert (brief(a), a["decided_by"]) == (("single", (300, "exec", "equal")), "arg0")
    assert (brief(b), b["decided_by"]) == (("single", (200, "exec", "equal")), "arg0")


def test_claim_that_is_not_needed(host, match):
    host.run(1.5, 200, "sh", "-c", "npm test", "id-a")
    (result,) = match(host, call("npm test", id="id-a"))
    assert (result["status"], result["decided_by"], result["conflict"]) == ("single", None, False)


def test_claim_alone(host, match):
    host.run(1.5, 200, "sh", "-c", ". /tmp/cmd-17.sh", "id-a")
    (result,) = match(host, call("npm test", id="id-a"))
    assert (brief(result), result["decided_by"]) == (("single", (200, "exec", "claimed")), "arg0")


def test_claim_that_contradicts_the_text(host, match):
    host.run(1.5, 200, "sh", "-c", "npm test")
    host.run(1.5, 300, "sh", "-c", "ls", "id-a")
    a, b = match(host, call("npm test", id="id-a"), call("ls", id="id-b"))
    assert (brief(a), a["conflict"]) == (("single", (200, "exec", "equal")), True)
    assert (brief(b), b["conflict"]) == (("single", (300, "exec", "equal")), False)


def test_claim_on_the_process_of_another_call(host, match):
    host.run(1.5, 300, "sh", "-c", "ls", "id-a")
    a, b = match(host, call("npm test", id="id-a"), call("ls", id="id-b"))
    assert brief(a) == NONE
    assert brief(b) == ("single", (300, "exec", "equal"))


def test_ids_that_an_agent_counts_decide_nothing(host, match):
    """Two agents in threads, both at their first call. Only one process has been started so far."""
    host.run(1.5, 200, "sh", "-c", "npm test", "shell:0")
    host.run(1.5, 300, "sh", "-c", "npm test")
    for result in match(host, call("npm test", id="shell:0"), call("npm test", id="shell:0")):
        assert (result["status"], result["decided_by"]) == ("ambiguous", None)


# --- Reading the log ---


def test_reused_process_id_without_an_exit_record(host, match):
    host.run(1.5, 200, "bash")
    host.read(1.6, 200, "npm test")
    host.run(2.0, 200, "make", by=AGENT)
    host.run(2.1, 201, "gcc", by=200)
    (result,) = match(host, call("npm test"))
    assert brief(result) == ("single", (200, "input", "equal"))
    assert programs(result) == ([], [])


def test_process_at_a_time(host, tmp_path):
    host.run(1, 200, "a")
    host.exit(2, 200)
    host.run(3, 200, "b")
    procs = load_processes(host.write(tmp_path / "log"))
    at = [procs.at(200, T0 + t) for t in (0.5, 1.5, 2.005, 2.5, 3.5)]
    assert [p and p.execs[0].argv for p in at] == [None, ("a",), ("a",), None, ("b",)]
    assert procs.at(77, T0) is None


@pytest.mark.parametrize("seed", range(20))
def test_order_of_events_within_one_tick(host, tmp_path, seed):
    """An agent forks twice to detach a program. The log can have the inner fork first, or an exec before its fork."""
    host.fork(1, AGENT, 200)
    host.fork(1, 200, 201)
    host.exec(1, 201, "sh", "-c", "npm test", ppid=200)
    host.fork(1, 201, 202)
    host.exec(1, 202, "npm", "test", ppid=201)
    for pid in (202, 201, 200):
        host.exit(1, pid)
    random.Random(seed).shuffle(host.events)
    procs = load_processes(host.write(tmp_path / "log"))
    assert sorted(p.pid for p in procs.all) == [AGENT, 200, 201, 202]
    npm = procs.at(202, T0 + 1)
    assert [p.pid for p in npm.ancestors()] == [201, 200, AGENT]
    assert [c.pid for c in procs.at(201, T0 + 1).children] == [202]


def test_line_logged_after_the_exit_of_its_reader(host, match):
    host.run(1.5, 200, "sh")
    host.exit(1.52, 200)
    host.read(1.523, 200, "exit 3")
    assert brief(*match(host, call("exit 3"))) == ("single", (200, "input", "equal"))


def test_log_that_ends_in_half_a_line(host, tmp_path):
    host.run(1.5, 200, "sh", "-c", "npm test")
    path = host.write(tmp_path / "log")
    with path.open("ab") as f:
        f.write(b'{"v":1,"ts":"2027-01-15T08:00:02.500000Z","event":"proc.exec","pid":2')
    procs = load_processes(path)
    assert (len(procs.all), procs.bad_lines) == (2, 1)


# --- Simulation ---

NAMES = ("ls", "cat", "npm", "git", "make", "python3", "grep")


class Session:
    """A shell that stays open, and an agent that sends it commands, often a few milliseconds after the last one ended.

    If it is `awkward`, some lines start programs that they do not name, or more often than they name them, or name
    programs that they do not start, and the prompt and the startup files start programs as well.
    """

    def __init__(self, rnd: random.Random, host: Host, number: int, *, reads_blocks: bool, awkward: bool) -> None:
        self.rnd, self.host, self.number, self.awkward = rnd, host, number, awkward
        self.agent = 1000 * (number + 1)
        self.pid = self.agent + 1  # the shell, then its programs
        self.now = 1000.0 * (number + 1) + rnd.random()
        self.tick, self.phase = rnd.choice((0.001, 0.004, 0.005)), rnd.random() * 0.005  # of the audit clock
        self.truth: dict[int, int] = {}  # program -> command, or -1
        self.calls: list[Call] = []
        host.exec(self.audit(self.now), self.agent, "agent", ppid=1)
        host.run(self.audit(self.now + 0.01), self.pid, "/bin/bash", by=self.agent)
        self.now += 0.012
        self.start(-1, [rnd.choice(NAMES) for _ in range(rnd.randint(0, 2) if awkward else 0)])
        sent: list[tuple[int, str, list[str | None]]] = []
        for command in range(rnd.randint(2, 8)):
            sent += self.command(command)
            if reads_blocks and rnd.random() < 0.8:
                self.read_block(sent)
                sent = []
            elif not reads_blocks:
                self.read_lines(sent)
                sent = []
            if not sent:
                self.now += rnd.choice((0.0002, 0.003, 0.02, 1.5)) * (0.5 + rnd.random())
        self.read_block(sent)

    def audit(self, true: float) -> float:
        return (true - self.phase) // self.tick * self.tick + self.phase

    def command(self, number: int) -> list[tuple[int, str, list[str | None]]]:
        """The lines to send: which command they belong to (-1 for those that the agent adds), text, programs."""
        rnd = self.rnd
        names: list[str | None] = [rnd.choice(NAMES) for _ in range(rnd.randint(0, 3))]
        arg = f"{self.number}.{number}"  # makes the text unique
        kind = rnd.random() * (1 if self.awkward else 0.6)
        if kind < 0.6:
            text = "; ".join(f"{name} {arg}" for name in names) or f"cd /x{arg}"
        elif kind < 0.7:
            text, names = f"for i in 1 2 3; do {names[0] if names else 'ls'} {arg}; done", (names or ["ls"])[:1] * 3
        elif kind < 0.8:
            text, names = f"( true {arg} )", [None]
        elif kind < 0.9:
            text = f". ./setup{arg}.sh"
        else:
            text, names = f"echo {rnd.choice(NAMES)} {arg}", []
        end = T0 + self.now + 900
        self.calls.append(
            Call((f"{self.number}", number), None, {"c": text}, self.agent, (), T0 + self.now, (T0 + self.now, end))
        )
        wrapper = rnd.choice(("none", "same", "next", "program"))
        if wrapper == "same":
            text = f"cd /w && {text}; echo M $?"
        lines = [(number, text, names)]
        if wrapper == "next":
            lines.append((-1, "echo M $?", []))
        if wrapper == "program":
            lines.append((-1, "date +%s", ["date"]))
        return lines

    def read_lines(self, lines: list[tuple[int, str, list[str | None]]]) -> None:
        prompt = self.awkward and self.rnd.random() < 0.2
        for command, text, names in lines:
            self.host.read(self.now, self.agent + 1, text)
            self.now += 0.0002
            self.start(command, names)
            if prompt:
                self.start(command, ["git"])

    def read_block(self, lines: list[tuple[int, str, list[str | None]]]) -> None:
        for _, text, _ in lines:
            self.host.read(self.now, self.agent + 1, text)
        self.now += 0.0002
        for command, _, names in lines:
            self.start(command, names)

    def start(self, command: int, names: list[str | None]) -> None:
        for name in names:
            self.pid += 1
            self.now += self.rnd.random() * 0.0005
            self.truth[self.pid] = command
            self.host.fork(self.audit(self.now), self.agent + 1, self.pid)
            if name:
                self.host.exec(self.audit(self.now + 0.0003), self.pid, name, "x", ppid=self.agent + 1)
            self.now += self.rnd.choice((0.0008, 0.002, 0.01, 0.3)) * (0.7 + self.rnd.random())


@pytest.mark.parametrize("awkward", [False, True], ids=["ordinary", "awkward"])
@pytest.mark.parametrize("reads_blocks", [False, True], ids=["bash", "dash"])
def test_simulated_shells(tmp_path, reads_blocks, awkward):
    rnd = random.Random(1)
    host = Host()
    sessions = [Session(rnd, host, n, reads_blocks=reads_blocks, awkward=awkward) for n in range(2000)]
    procs = load_processes(host.write(tmp_path / "log"))
    found = match_all([c for s in sessions for c in s.calls], procs)
    count = Counter()
    for session in sessions:
        for c in session.calls:
            result = found[c.key]
            assert result["status"] == "single"
            sure, unsure = programs(result)
            own = {pid for pid, command in session.truth.items() if command == c.key[1]}
            count["wrong"] += len(set(sure) - own)
            count["missing"] += len(own - set(sure) - set(unsure))
            count["sure"] += len(own & set(sure))
            count["unsure"] += len(own & set(unsure))
    assert count["wrong"] == count["missing"] == 0
    assert count["sure"] > count["unsure"] * (1 if awkward else 3), count


class Agents:
    """Agents in threads and processes that run a shell for each command, often the same ones at the same time.

    Commands start further shells with the same commands, some calls are refused, and some belong to other tools. With
    `fakes`, one in ten of the shells is another program.
    """

    COMMANDS = ("npm test", "ls", "make", "npm run all", "cat src/components/app.py", "git status")
    INNER = ("npm test", "ls", "make", "eslint src/components/app.py", "cd /home/agent/project && git status")
    OTHER = ({"path": "/home/agent/project"}, {"path": "src/components/app.py"}, {"pattern": "test", "path": "src"})
    WRAPPERS = ("{}", "cd /home/agent/project && {}", "{}; echo M $?", "set -e\n{} 2>&1")

    def __init__(self, rnd: random.Random, host: Host, number: int, claims: str, fakes: bool) -> None:
        self.rnd, self.host, self.pid, self.claims = rnd, host, 1000 * (number + 1), claims
        self.fakes: set[int] | None = set() if fakes else None
        self.start = 1000.0 * (number + 1)
        self.truth: dict[tuple[str, int], tuple[Call, int | None]] = {}  # each call, and the process that ran it
        main = self.pid
        host.exec(self.start, main, "agent", ppid=1)
        for agent in range(rnd.randint(1, 4)):
            process = main
            if rnd.random() < 0.4:
                self.pid += 1
                process = self.pid
                host.run(self.start + 0.01, process, "python3", "worker.py", by=main)
            self.agent(f"{number}.{agent}", process)

    def agent(self, name: str, process: int) -> None:
        rnd, count = self.rnd, 0
        wrapper, known, now = rnd.choice(self.WRAPPERS), rnd.random() < 0.8, self.start + 1 + rnd.random()
        for turn in range(rnd.randint(1, 4)):
            request, reply = now, now + rnd.choice((0.05, 0.5))
            end, calls = reply, []
            for block in range(rnd.choice((1, 1, 2, 3))):
                given, pid = rnd.choice(self.OTHER), None
                id = f"shell:{count}" if self.claims == "counted" else f"{name}.{count}"
                count += 1
                if rnd.random() < 0.75:
                    command = rnd.choice(self.COMMANDS)
                    given = {"command": command} | ({"cwd": "/home/agent/project"} if rnd.random() < 0.5 else {})
                    if rnd.random() < 0.9:
                        ts = reply + rnd.random() * 0.1
                        pid = self.run(ts, wrapper.format(command), process, *([id] if self.claims != "none" else []))
                        end = max(end, ts + 0.3)
                calls.append((Call((f"{name}.{turn}", block), id, given, None, (), 0, (0, 0)), pid))
            now = end + 0.05
            window = T0 + reply, T0 + (self.start + 900 if rnd.random() < 0.1 else now)
            for c, pid in calls:
                sent = replace(c, pid=process if known else None, request_ts=T0 + request, window=window)
                self.truth[c.key] = sent, pid

    def run(self, ts: float, command: str, parent: int, *arg0: str) -> int:
        self.pid += 1
        pid = self.pid
        self.shell(ts, pid, command, *arg0, by=parent)
        if "npm run all" in command or "make" in command:
            for i in range(self.rnd.randint(1, 3)):
                self.pid += 1
                self.shell(ts + 0.02 + i * 0.05, self.pid, self.rnd.choice(self.INNER), by=pid)
        return pid

    def shell(self, ts: float, pid: int, command: str, *arg0: str, by: int) -> None:
        fake = self.fakes is not None and pid % 10 == 0
        if fake:
            self.fakes.add(pid)
        self.host.run(ts, pid, "sh", "-c", command, *arg0, by=by, exe="/tmp/sh" if fake else "")


def simulate_agents(path: Path, claims: str, *, fakes: bool, count: int = 1000) -> tuple[dict, dict, set[int]]:
    rnd = random.Random(1)
    host = Host()
    runs = [Agents(rnd, host, n, claims, fakes) for n in range(count)]
    truth = {k: v for run in runs for k, v in run.truth.items()}
    found = match_all([c for c, _ in truth.values()], load_processes(host.write(path / claims)))
    return truth, found, {pid for run in runs for pid in run.fakes or ()}


def test_simulated_agents(tmp_path):
    """No single match is wrong, the true process is never missing, and claims only add."""
    singles = {}
    for claims in ("none", "counted", "unique"):
        truth, found, _ = simulate_agents(tmp_path, claims, fakes=False)
        singles[claims] = {}
        for key, (c, pid) in truth.items():
            result, pids = found[key], [h["pid"] for h in found[key]["hits"]]
            if result["status"] == "single":
                assert pids == [pid], (c, result)
                singles[claims][key] = pid
            else:
                assert pid is None or (result["status"] == "ambiguous" and pid in pids), (c, pid, result)
            assert not result["conflict"]
    ran = sum(pid is not None for _, pid in truth.values())
    assert 0.6 * ran < len(singles["none"]) < len(singles["counted"]) < len(singles["unique"]) == ran
    assert singles["none"].items() <= singles["counted"].items() <= singles["unique"].items()


def test_simulated_agents_whose_children_hold_the_connection(tmp_path):
    """The result is the same as if the port owner had found the sender alone."""
    truth, found, _ = simulate_agents(tmp_path, "none", fakes=False, count=500)
    procs = load_processes(tmp_path / "none")
    starts = defaultdict(list)
    for proc in procs.all:
        if proc.parent:
            starts[proc.parent.pid].append(proc)
    calls, shared = [], 0
    for c, _ in truth.values():
        # Those that were forked shortly before the request, or while the holders were searched
        children = [p.pid for p in starts[c.pid] if -0.05 < p.start - c.request_ts < 0.2]
        shared += bool(children)
        calls.append(replace(c, pid=None, pids=(*children, c.pid)) if children else c)
    assert shared > 1000
    assert match_all(calls, procs) == found


@pytest.mark.parametrize("claims", ["none", "unique"])
def test_simulated_agents_with_programs_that_only_call_themselves_a_shell(tmp_path, claims):
    truth, found, fakes = simulate_agents(tmp_path, claims, fakes=True, count=500)
    singles = 0
    for key, (c, pid) in truth.items():
        result, pids = found[key], [h["pid"] for h in found[key]["hits"]]
        if result["status"] == "single":
            assert pids == [pid] and pid not in fakes, (c, result)
            singles += 1
        else:
            assert pid is None or pid in pids, (c, pid, result)
    ran = [pid for _, pid in truth.values() if pid is not None]
    assert singles > 0.5 * sum(pid not in fakes for pid in ran)


# --- What an agent can make long, deep or many ---


@pytest.mark.parametrize("piece", [";a=", "\f", "a=b ;", "timeout ", "'"])
def test_a_long_line(shell, match, piece):
    """A line of 64 KB takes less than 0.3 seconds. The first of these once took 33, the second far more."""
    shell.read(1.1, SHELL, piece * (64_000 // len(piece)) + "; npm test")
    shell.run(1.12, 301, "npm", "test", by=SHELL)
    before = time.process_time()
    (result,) = match(shell, call("npm test"))
    assert time.process_time() - before < 5
    assert brief(result) == ("single", (SHELL, "input", "contained"))
    # All of the line was searched, so a second process with the command makes a difference.
    shell.run(1.2, 302, "sh", "-c", "cd /w; npm test")
    assert match(shell, call("npm test"))[0]["status"] == "ambiguous"


def same_command(host: Host, count: int) -> list[Call]:
    for n in range(count):
        host.run(1.1 + n / 1000, 200 + n, "sh", "-c", "npm test")
    return [call("npm test", (1, 99)) for _ in range(count)]


def one_command_for_all(host: Host, count: int) -> list[Call]:
    host.run(1.1, 200, "sh", "-c", "npm test")
    return [call("npm test", (1, 99)) for _ in range(count)]


def one_below_the_other(host: Host, count: int) -> list[Call]:
    for n in range(count):
        host.run(1.1 + n / 1000, 200 + n, "sh", "-c", f"npm test {n}", by=199 + n if n else AGENT)
    return [call(f"npm test {n}", (1 + n / 1000, 1.5 + n / 1000)) for n in range(count)]


def forks_that_read(host: Host, count: int) -> list[Call]:
    host.run(1.1, 200, "/bin/bash")
    for n in range(count):
        host.fork(1.2 + n / 1000, 200 + n, 201 + n)
        host.read(1.3 + n / 1000, 201 + n, "npm test")
    return [call("npm test", (1, 99))]


def one_shell_with_many_programs(host: Host, count: int) -> list[Call]:
    host.run(0.2, SHELL, "/bin/bash")
    for n in range(count):
        host.read(1.1 + n / 50, SHELL, f"p{n} x")
        host.run(1.11 + n / 50, 200 + n, f"p{n}", "x", by=SHELL)
    return [call(f"p{n} x", (1, 99)) for n in range(count)]


def one_id_for_all(host: Host, count: int) -> list[Call]:
    for n in range(count):
        host.run(1.1 + n / 1000, 200 + n, "sh", "-c", f". /tmp/{n}", "id")
    return [call(f"npm run {n}", (1, 99), id="id") for n in range(count)]


def many_strings(host: Host, count: int) -> list[Call]:
    for n in range(count):
        host.run(1.1 + n / 1000, 200 + n, "sh", "-c", f"word{n}x word{count - n}")
    return [call({"list": [f"word{n}" for n in range(count)]}, (1, 99))]


FAMILIES = [same_command, one_command_for_all, one_below_the_other, forks_that_read, one_shell_with_many_programs]


@pytest.mark.parametrize("make", [*FAMILIES, one_id_for_all, many_strings])
def test_the_work_has_a_limit(tmp_path, monkeypatch, make):
    """It is counted in lines of code, because that is the same on every machine."""
    host = Host()
    asked = make(host, 600)
    host.run(0.1, 199, "sh", "-c", "make")
    asked.append(call("make", (0.05, 0.9)))
    procs = load_processes(host.write(tmp_path / "log"))
    monkeypatch.setattr(toolmatch, "MAX_STEPS", 20_000)
    count, found = 0, {}

    def trace(_frame: object, event: str, _arg: object) -> object:
        nonlocal count
        count += event == "line"
        return trace

    before = sys.gettrace()
    sys.settrace(trace)
    try:
        found = match_all(asked, procs)
    finally:
        sys.settrace(before)
    assert count < 600_000  # without the limit, more than a million
    assert any(r.get("incomplete") for r in found.values())
    assert not any(r["status"] != "ambiguous" or r["hits"] for r in found.values() if r.get("incomplete"))


@pytest.mark.parametrize("steps", [300, 3_000, 30_000])
def test_a_match_that_was_cut_short_is_never_certain(tmp_path, monkeypatch, steps):
    truth, _, _ = simulate_agents(tmp_path, "unique", fakes=False, count=200)
    procs = load_processes(tmp_path / "unique")
    monkeypatch.setattr(toolmatch, "MAX_STEPS", steps)
    found = match_all([c for c, _ in truth.values()], procs)
    assert any(r.get("incomplete") for r in found.values())
    for key, (_, pid) in truth.items():
        if found[key]["status"] == "single":
            assert [h["pid"] for h in found[key]["hits"]] == [pid]
        elif found[key]["status"] == "none":
            assert pid is None


def test_a_call_that_was_not_finished_may_have_started_what_came_after_it(tmp_path, monkeypatch):
    host = Host()
    host.run(0.1, 199, "sh", "-c", "make")
    host.run(1.5, 600, "sh", "-c", "git status")
    for n in range(300):
        host.run(2 + n / 1000, 1000 + n, "sh", "-c", "npm test")
    procs = load_processes(host.write(tmp_path / "log"))
    calls = [call("make", (0.05, 0.9)), call("git status", (1.4, 1.9)), call("npm test", (1.1, 99))]
    assert [r["status"] for r in match_all(calls, procs).values()] == ["single", "single", "ambiguous"]
    monkeypatch.setattr(toolmatch, "MAX_STEPS", 5_000)
    make, git, npm = match_all(calls, procs).values()
    assert brief(make) == ("single", (199, "exec", "equal"))
    assert brief(git) == ("ambiguous", (600, "exec", "equal"))
    assert "incomplete" not in git
    assert npm["incomplete"] is True


def test_a_log_with_too_many_events(host, tmp_path, monkeypatch):
    host.run(1, 200, "ls")
    log = host.write(tmp_path / "log")
    monkeypatch.setattr(toolmatch, "MAX_STEPS", 20)
    with pytest.raises(toolmatch.TooLarge):
        load_processes(log)

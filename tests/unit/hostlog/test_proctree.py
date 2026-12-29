# SPDX-License-Identifier: Apache-2.0

import gc
from pathlib import Path

import pytest

from eval_sandbox.hostlog.proctree import Command, Proc, ProcTree
from eval_sandbox.hostlog.records import fields, parse_line

RECORDING = Path(__file__).parent / "fixtures" / "audit-processes.log"
FORKS, EXECS, EXIT = (56, 57, 58), (59, 322), 231
CLONE_THREAD = 0x10000


@pytest.fixture
def tree():
    return ProcTree()


def npm(proc):
    proc.manager = Command(proc.pid, "npm", proc.start_ms)
    return proc.manager


def test_manager_of_a_process_itself_and_of_its_descendants(tree):
    command = npm(tree.exec(10, 1, 100))
    tree.fork(10, 11, 110)
    tree.fork(11, 12, 120)
    assert [tree.manager_of(pid) for pid in (10, 11, 12)] == [command] * 3
    assert tree.manager_of(1) is None
    assert tree.manager_of(999) is None


def test_the_nearest_manager_counts(tree):
    npm(tree.exec(10, 1, 100))
    tree.fork(10, 11, 110)
    inner = npm(tree.exec(11, 10, 111))
    tree.fork(11, 12, 120)
    assert tree.manager_of(12) is inner


def test_a_process_keeps_the_manager_that_started_it(tree):
    """`npm exec tool` starts helpers, and then becomes the tool."""
    tree.fork(10, 11, 90)
    command = npm(tree.exec(10, 1, 100))
    tree.fork(10, 12, 110)
    tree.exec(10, 1, 120).manager = None
    tree.fork(10, 13, 130)
    assert [tree.manager_of(pid) for pid in (11, 12, 13)] == [None, command, None]


def test_exec_logged_before_the_vfork_that_made_the_process(tree):
    outer = npm(tree.exec(10, 1, 50))
    child = tree.exec(11, 1, 101)  # the record may name another parent
    tree.fork(11, 12, 102)
    assert tree.manager_of(12) is None
    command = npm(child)
    tree.exit(11, 103)
    tree.fork(10, 11, 100)
    assert tree.touch(11, 10, 103) is child
    assert child.above is outer
    assert child.end_ms == 103
    assert tree.manager_of(11) is command


def test_fork_in_the_same_millisecond_as_the_exec(tree):
    child = tree.exec(11, 10, 100)
    tree.fork(10, 11, 100)
    assert tree.touch(11, 10, 100) is child


def test_a_reused_id_is_a_new_process(tree):
    npm(tree.exec(11, 10, 100))
    tree.fork(11, 12, 110)
    tree.exit(11, 200)
    tree.fork(20, 11, 5_000)
    assert tree.manager_of(11) is None
    assert tree.manager_of(12) is not None  # still the child of the earlier process


def test_a_reused_id_of_a_process_that_was_killed(tree):
    # SIGKILL leaves no exit record.
    npm(tree.exec(11, 10, 100))
    tree.fork(20, 11, 5_000)
    assert tree.manager_of(11) is None


def test_exec_before_fork_when_the_id_was_used_by_a_killed_process(tree):
    npm(tree.exec(9, 1, 50))
    tree.fork(9, 11, 100)  # killed later
    other = npm(tree.exec(20, 1, 4_000))
    tree.exec(11, 20, 5_001)
    tree.fork(20, 11, 5_000)
    proc = tree.touch(11, 20, 5_002)
    assert proc.exec_ms == 5_001
    assert tree.manager_of(11) is other


def test_a_reused_id_is_noticed_without_a_fork_record(tree):
    npm(tree.exec(11, 10, 100))
    tree.exit(11, 200)
    tree.touch(11, 30, 60_000)
    assert tree.manager_of(11) is None


def test_late_records_belong_to_the_process_that_has_just_ended(tree):
    # Another thread's file can be logged after exit_group.
    proc = tree.exec(11, 10, 100)
    npm(proc)
    tree.exit(11, 200)
    assert tree.touch(11, 10, 201) is proc


def test_a_new_parent_does_not_change_the_ancestry(tree):
    npm(tree.exec(10, 1, 100))
    tree.fork(10, 11, 110)
    tree.exit(10, 120)
    tree.touch(11, 1, 130)
    assert tree.manager_of(11) is not None


def test_ancestry_survives_after_ended_processes_are_forgotten(tree):
    npm(tree.exec(10, 1, 100))
    tree.fork(10, 11, 110)
    tree.exit(10, 120)
    tree.fork(1, 50, 500_000)
    tree.exit(50, 500_001)
    assert tree.manager_of(10) is None
    assert tree.manager_of(11) is not None


def test_memory_does_not_grow_with_the_number_of_processes(tree):
    for n in range(20_000):
        tree.fork(1, 100 + n, n * 100)
        tree.exit(100 + n, n * 100 + 50)
    assert len(tree._procs) < 2_000


def test_memory_does_not_grow_with_processes_that_leave_no_exit_record(tree, monkeypatch):
    monkeypatch.setattr("eval_sandbox.hostlog.proctree._MAX_PROCS", 500)
    for n in range(5_000):
        tree.touch(1, 0, n)
        tree.fork(1, 100 + n, n)
        tree.exec(100 + n, 1, n)
    assert len(tree._procs) == 500


def test_memory_does_not_grow_with_the_speed_of_new_processes(tree, monkeypatch):
    monkeypatch.setattr("eval_sandbox.hostlog.proctree._MAX_PROCS", 500)
    for n in range(5_000):  # all of them in the time in which none is forgotten for its age
        tree.fork(1, 100 + n, n)
        tree.exit(100 + n, n)
    assert sum(isinstance(thing, Proc) for thing in gc.get_objects()) <= 1_000


def test_a_forgotten_process_is_not_given_the_manager_of_its_parent(tree, monkeypatch):
    monkeypatch.setattr("eval_sandbox.hostlog.proctree._MAX_PROCS", 10)
    outer = npm(tree.exec(10, 1, 100))
    tree.fork(10, 11, 110)
    npm(tree.exec(11, 10, 111))
    tree.fork(11, 12, 120)
    for n in range(20):  # killed, all of them
        tree.touch(10, 1, 200 + n)
        tree.fork(10, 100 + n, 200 + n)
    tree.touch(11, 10, 300)
    tree.fork(11, 13, 301)
    assert tree.manager_of(11) is None  # not `outer`, although that is its parent
    assert tree.manager_of(12) is None
    assert tree.manager_of(13) is None
    # What is known to be new is still found.
    tree.exec(14, 10, 400)
    assert tree.manager_of(14) is None
    tree.fork(10, 14, 400)
    tree.fork(14, 15, 401)
    assert tree.manager_of(14) is tree.manager_of(15) is outer


def test_an_endless_chain_of_daemons_is_forgotten(tree):
    """Each process starts the next one and ends. The first one was started by npm."""
    command = npm(tree.exec(1, 0, 0))
    for n in range(1, 5_000):
        tree.fork(n, n + 1, n * 100)
        tree.exit(n, n * 100 + 50)
    assert sum(isinstance(thing, Proc) for thing in gc.get_objects()) < 2_000
    assert tree.manager_of(5_000) is command


def test_a_recorded_run():
    tree, command = ProcTree(), None
    seen = {}
    for line in RECORDING.read_bytes().splitlines():
        record = parse_line(line)
        if record is None or record.type != "SYSCALL":
            continue
        f = fields(record.body)
        if f["uid"] != b"6100" or f.get("success") == b"no":
            continue
        call, pid, ppid = int(f["syscall"]), int(f["pid"]), int(f["ppid"])
        proc = tree.touch(pid, ppid, record.ts_ms)
        command = command or npm(proc)
        seen.setdefault(pid, proc)
        assert seen[pid] is proc, "one process was taken for two"
        if call in FORKS and not int(f["a0"], 16) & CLONE_THREAD:
            tree.fork(pid, int(f["exit"]), record.ts_ms)
        elif call in EXECS:
            tree.exec(pid, ppid, record.ts_ms)
        elif call == EXIT:
            tree.exit(pid, record.ts_ms)
    # All were started by the first, one of them by a child of it that had ended: its first record names process 1.
    assert len(seen) > 10
    assert {tree.manager_of(pid) for pid in seen} == {command}


def test_the_program_at_a_time(tree):
    tree.exec(10, 1, 100, b"/bin/sh")
    tree.fork(10, 11, 200, b"/bin/sh")
    tree.exec(11, 10, 300, b"/bin/wc")
    assert [tree.program_of(10, ms) for ms in (99, 100, 101, 102, 500)] == [None, None, None, b"/bin/sh", b"/bin/sh"]
    assert [tree.program_of(11, ms) for ms in (200, 299, 300, 301, 302)] == [b"/bin/sh"] * 2 + [None] * 2 + [b"/bin/wc"]
    tree.exec(11, 10, 400, b"/bin/wc")  # the same again, so it does not matter which of the two it was
    assert tree.program_of(11, 400) == b"/bin/wc"
    assert tree.program_of(12, 400) is None


def test_the_program_of_a_process_whose_fork_is_logged_after_its_exec(tree):
    tree.exec(11, 10, 205, b"/bin/wc")
    tree.fork(10, 11, 200, b"/bin/sh")
    assert [tree.program_of(11, ms) for ms in (199, 203, 206, 207)] == [None, b"/bin/sh", None, b"/bin/wc"]


def test_the_program_is_unknown_while_other_threads_may_still_read(tree):
    """The kernel copies the arguments of an exec before it ends the other threads, and that can take long."""
    tree.exec(10, 1, 100, b"/bin/player")
    tree.thread(10)
    tree.exec(10, 1, 200, b"/bin/bash")
    assert [tree.program_of(10, ms) for ms in (199, 200, 5_000)] == [b"/bin/player", None, None]
    tree.touch(10, 1, 300)  # the next call: from here on it is certain
    assert [tree.program_of(10, ms) for ms in (199, 299, 302)] == [b"/bin/player", None, b"/bin/bash"]
    tree.exec(10, 1, 400, b"/bin/wc")  # by now without threads
    assert [tree.program_of(10, ms) for ms in (399, 402)] == [b"/bin/bash", b"/bin/wc"]


def test_an_exec_that_is_logged_when_it_begins_does_not_end_the_threads(tree):
    """A filter of the agent can cause that. What is logged after it can have been read by the old program."""
    tree.exec(10, 1, 100, b"/bin/player")
    tree.thread(10)
    tree.exec(10, 1, 200, b"/bin/bash", over=False)
    tree.touch(10, 1, 300)
    assert [tree.program_of(10, ms) for ms in (199, 200, 5_000)] == [b"/bin/player", None, None]
    tree.exec(10, 1, 400, b"/bin/wc")
    tree.touch(10, 1, 500)
    assert [tree.program_of(10, ms) for ms in (450, 502)] == [None, b"/bin/wc"]
    tree.exec(10, 1, 600, b"/bin/sh", over=False)  # by now it has no others
    assert tree.program_of(10, 602) == b"/bin/sh"


def test_a_process_that_was_forgotten_may_have_threads(tree, monkeypatch):
    monkeypatch.setattr("eval_sandbox.hostlog.proctree._MAX_PROCS", 2)
    tree.exec(10, 1, 100, b"/bin/player")
    tree.thread(10)
    for n in range(3):
        tree.fork(1, 100 + n, 100, b"/bin/sh")
    tree.exec(10, 1, 200, b"/bin/bash")
    assert tree.program_of(10, 250) is None
    tree.touch(10, 1, 300)
    assert tree.program_of(10, 302) == b"/bin/bash"


def test_only_the_latest_programs_are_remembered(tree):
    for n in range(100):
        tree.exec(10, 1, 100 * n, b"/bin/%d" % n)
    tree.exec(10, 1, 20_000, b"/" + b"x" * 5_000)
    assert [tree.program_of(10, ms) for ms in (150, 9_950, 20_010)] == [None, b"/bin/99", None]
    assert len(tree.touch(10, 1, 20_000).programs) <= 5

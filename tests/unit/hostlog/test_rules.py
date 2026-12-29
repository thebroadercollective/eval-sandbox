# SPDX-License-Identifier: Apache-2.0

import re
from pathlib import Path

import pytest

from eval_sandbox.hostlog.rules import SYSCALLS, render_rules, rule_lines, syscall_name

FIXTURES = Path(__file__).parent / "fixtures"  # from the test VM


def test_the_loaded_rules_can_be_compared_as_text():
    assert rule_lines(6100) == (FIXTURES / "auditctl-list.txt").read_text().splitlines()


def test_rules_file():
    control = ["-D", "-b 16384", "-f 1", "--backlog_wait_time 60000"]
    assert render_rules(6100) == "\n".join(control + rule_lines(6100)) + "\n"
    # The next logs that `capture.py` makes are recorded with this file.
    assert render_rules(6100) == (FIXTURES / "audit.rules").read_text()


def test_every_call_that_opens_a_file_is_recorded_also_when_it_fails():
    """It may have created the file all the same. The others are the calls whose failures say something themselves."""
    asks = [line for line in rule_lines(6100) if "arch=b64" in line and "success" not in line]
    calls = {name for line in asks for name in re.search(r"-S (\S+)", line)[1].split(",")}
    assert calls == {"open", "openat", "openat2", "creat"} | {"exit_group", "connect", "io_uring_setup"}


def test_uid_is_used_in_every_rule():
    assert all("-F uid=7 " in line and "6100" not in line for line in rule_lines(7))


def test_system_calls_are_known_and_in_the_order_of_auditctl():
    calls = [re.search(r"-S (\S+)", line)[1].split(",") for line in rule_lines(6100) if "arch=b64" in line]
    for names in calls:
        assert names == sorted(names, key=SYSCALLS.__getitem__)
    assert sorted(sum(calls, [])) == sorted(SYSCALLS)


@pytest.mark.parametrize(
    ("arch", "number", "name"),
    [
        (0xC000003E, 59, "execve"),
        (0xC000003E, 437, "openat2"),
        (0xC000003E, 0, None),
        (0x40000003, 2, None),  # fork on i386, open on x86-64
    ],
)
def test_syscall_name(arch, number, name):
    assert syscall_name(arch, number) == name

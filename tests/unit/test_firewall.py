# SPDX-License-Identifier: Apache-2.0

import hashlib
import json

import pytest

from eval_sandbox import firewall, system

LIST_TABLE = ["nft", "-s", "list", "table", "inet", "eval_sandbox"]
LIST_WINDOW = ["nft", "-j", "list", "set", "inet", "eval_sandbox", "window"]
FLUSH = ["nft", "flush", "set", "inet", "eval_sandbox", "window"]
STOP_SETUPS = ["systemctl", "stop", "eval-setup-*.service"]


def ruleset(body: str) -> str:
    """A small file with the hash rule of the plan, 1.7: SHA-256 over the text with 64 zeros in the comment."""
    text = (
        "add table inet eval_sandbox\ndelete table inet eval_sandbox\n\n"
        f'table inet eval_sandbox {{\n\tcomment "eval-sandbox sha256:{"0" * 64}"\n\t{body}\n}}\n'
    )
    return text.replace("0" * 64, hashlib.sha256(text.encode()).hexdigest())


def hash_in(text: str) -> str:
    return text.partition("sha256:")[2][:64]


@pytest.fixture
def killed(monkeypatch):
    """The uids whose processes were killed."""
    uids: list[int] = []
    monkeypatch.setattr(system, "kill_uid", lambda uid: uids.append(uid) or [])
    return uids


# --- files and the live table -----------------------------------------------------------------------------------------


def test_a_changed_byte_makes_the_file_hash_invalid(tmp_path):
    path, text = tmp_path / "nftables.nft", ruleset("chain input {}")
    path.write_text(text)
    assert firewall.file_hash(path) == hash_in(text)

    path.write_text(text.replace("chain input", "chain inpux"))
    assert firewall.file_hash(path) is None
    path.write_text(text.replace(hash_in(text), "1" * 64))
    assert firewall.file_hash(path) is None


def test_no_file_hash_without_a_file_or_a_comment(tmp_path):
    assert firewall.file_hash(tmp_path / "missing.nft") is None
    (tmp_path / "other.nft").write_text("table inet filter {\n}\n")
    assert firewall.file_hash(tmp_path / "other.nft") is None


@pytest.mark.parametrize(
    ("stdout", "code", "expected"),
    [
        (f'table inet eval_sandbox {{\n\tcomment "eval-sandbox sha256:{"ab" * 32}"\n}}\n', 0, "ab" * 32),
        ("table inet eval_sandbox {\n\tchain input {\n\t}\n}\n", 0, None),
        ("", 1, None),
    ],
    ids=["ours", "no comment", "no table"],
)
def test_live_hash(runner, stdout, code, expected):
    runner.answers = [(LIST_TABLE, stdout, code)]
    assert firewall.live_hash() == expected


def test_check_only_checks_and_both_report_what_nft_says(runner):
    runner.answers = [(["nft"], "", 0)]
    firewall.check("/x.nft")
    firewall.load("/x.nft")
    assert runner.calls == [["nft", "-c", "-f", "/x.nft"], ["nft", "-f", "/x.nft"]]

    runner.answers = [(["nft"], "/x.nft:3:1: syntax error", 1)]
    for function in (firewall.check, firewall.load):
        with pytest.raises(system.CommandError, match="syntax error"):
            function("/x.nft")


def test_foreign_tables_leaves_ours_out(runner):
    runner.answers = [(["nft", "list", "tables"], "table inet eval_sandbox\ntable ip filter\ntable inet fw4\n", 0)]
    assert firewall.foreign_tables() == ["ip filter", "inet fw4"]


def test_counters_are_packets_by_name(runner):
    def counter(name, packets):
        return {"counter": {"family": "inet", "name": name, "table": "eval_sandbox", "packets": packets, "bytes": 9999}}

    listing = {"nftables": [{"metainfo": {"version": "1.0.9"}}, counter("agent_denied", 7), counter("window_cut", 0)]}
    runner.answers = [(["nft", "-j", "list", "counters", "table", "inet", "eval_sandbox"], json.dumps(listing), 0)]
    assert firewall.counters() == {"agent_denied": 7, "window_cut": 0}


# --- the rules to go back to ------------------------------------------------------------------------------------------

RESET = "add table inet eval_sandbox\ndelete table inet eval_sandbox\n"


def test_saved_rules_are_the_boot_file_if_that_is_what_is_live(runner, tmp_path):
    text = ruleset("chain input {}")
    (tmp_path / "boot.nft").write_text(text)
    runner.answers = [(LIST_TABLE, text, 0)]
    assert firewall.saved_rules(tmp_path / "boot.nft") == text


@pytest.mark.parametrize("boot", [None, ruleset("chain old {}")], ids=["no boot file", "another boot file"])
def test_saved_rules_are_a_listing_if_something_else_is_live(runner, tmp_path, boot):
    if boot:
        (tmp_path / "boot.nft").write_text(boot)
    live = "table inet eval_sandbox {\n\tchain changed_by_hand {\n\t}\n}\n"
    runner.answers = [(LIST_TABLE, live, 0), (["nft", "list", "tables"], "table inet eval_sandbox\n", 0)]
    assert firewall.saved_rules(tmp_path / "boot.nft") == RESET + live


def test_saved_rules_remove_the_table_if_there_was_none(runner, tmp_path):
    (tmp_path / "boot.nft").write_text(ruleset("chain old {}"))
    runner.answers = [(LIST_TABLE, "", 1), (["nft", "list", "tables"], "", 0)]
    assert firewall.saved_rules(tmp_path / "boot.nft") == RESET


def test_saved_rules_fail_rather_than_take_an_nft_error_for_no_table(runner, tmp_path):
    runner.answers = [(["nft"], "Operation not permitted", 1)]
    with pytest.raises(system.CommandError):
        firewall.saved_rules(tmp_path / "boot.nft")


# --- online window ----------------------------------------------------------------------------------------------------


def window(**elem) -> str:
    entry = {"family": "inet", "name": "window", "table": "eval_sandbox", "type": "mark", "flags": ["timeout"], **elem}
    return json.dumps({"nftables": [{"metainfo": {"version": "1.0.9"}}, {"set": entry}]})


@pytest.mark.parametrize(
    ("stdout", "code", "expected"),
    [
        (window(elem=[{"elem": {"val": 1515, "timeout": 3600, "expires": 3590}}]), 0, True),
        (window(), 0, False),
        ("", 1, False),
    ],
    ids=["open", "closed", "no table"],
)
def test_window_open(runner, stdout, code, expected):
    runner.answers = [(LIST_WINDOW, stdout, code)]
    assert firewall.window_open() is expected


def test_opening_flushes_first_in_the_same_transaction(runner):
    runner.answers = [(["nft", "-f", "-"], "", 0)]
    firewall.open_window(60)
    assert runner.calls == [["nft", "-f", "-"]]
    assert runner.inputs == [
        "flush set inet eval_sandbox window\nadd element inet eval_sandbox window { 0x5eb timeout 60s }\n"
    ]


def test_closing_cuts_the_network_before_it_ends_the_processes(runner, killed):
    runner.answers = [(["nft"], "", 0), (["systemctl"], "", 0)]
    firewall.close_window()
    assert runner.calls == [FLUSH, STOP_SETUPS]
    assert killed == [6105]


@pytest.mark.parametrize("failing", [FLUSH, STOP_SETUPS], ids=["flush", "stop"])
def test_closing_does_every_step_even_if_one_fails(runner, killed, failing):
    runner.answers = [(["nft"], "", 0), (["systemctl"], "", 0), (failing, "no", 1)]
    with pytest.raises(system.CommandError):
        firewall.close_window()
    assert runner.calls == [FLUSH, STOP_SETUPS]
    assert killed == [6105]


@pytest.mark.parametrize("error", [None, RuntimeError, KeyboardInterrupt, SystemExit])
def test_online_window_is_always_closed(runner, killed, error):
    runner.answers = [(["nft"], "", 0), (["systemctl"], "", 0), (["systemctl", "show"], "inactive\n", 0)]
    inside = []

    def work():
        with firewall.online_window():
            inside.append(runner.calls[-1])
            if error:
                raise error

    if error:
        with pytest.raises(error):
            work()
    else:
        work()
    assert inside == [["nft", "-f", "-"]]
    assert runner.calls[-2:] == [FLUSH, STOP_SETUPS]
    assert killed == [6105]


def test_online_window_is_closed_if_opening_was_interrupted(runner, killed, monkeypatch):
    runner.answers = [(["nft"], "", 0), (["systemctl"], "", 0), (["systemctl", "show"], "inactive\n", 0)]
    monkeypatch.setattr(firewall, "open_window", lambda: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt), firewall.online_window():
        pass
    assert runner.calls[-2:] == [FLUSH, STOP_SETUPS]


def test_no_online_window_during_a_run(runner, killed):
    runner.answers = [(["systemctl", "show"], "active\n", 0)]
    with pytest.raises(system.SandboxError, match="a run is active"), firewall.online_window():
        pytest.fail("the window was opened")
    assert not any(call[0] == "nft" for call in runner.calls)

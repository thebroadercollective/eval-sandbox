# SPDX-License-Identifier: Apache-2.0
"""The converter against captured logs, each with what the program that made it really did, and against the cases that
the captures do not have."""

import base64
import gc
import json
import os
import stat
import tracemalloc
from pathlib import Path

import pytest

from eval_sandbox.events import _encode_bytes
from eval_sandbox.hostlog.converter import ERRNO, Converter, Out
from eval_sandbox.hostlog.dirindex import DirIndex
from eval_sandbox.hostlog.records import Assembler, fields, parse_line
from tests.unit.hostlog.raw_log import convert

FIXTURES = Path(__file__).parent / "fixtures"
RELATIVE = (355, 358, 359)  # `truncate`, or `open` without O_CREAT
RELATIVE = (355, 358, 359)  # `truncate`, or `open` without O_CREAT
CAPTURES = ["files", "renames", "processes", "connect", "parallel", "nofilter"]
# Directories that were made or moved with a slash at the end of their name: what a look at them would have shown.
NAMES = {53: b"slash", 25: b"empty"}

T0 = 1798326132_000
HOME, WORK, TMP = (7, 0, 15), (7, 0, 16), (7, 0, 13)
TREE = [[*HOME, None, "/home/agent"], [*WORK, 15, "work"], [*TMP, None, "/tmp"]]


def plain(out: Out) -> dict:
    """An event as it is read from `host.jsonl`."""
    return json.loads(json.dumps({"event": out.event, "pid": out.pid, **out.data}, default=_encode_bytes))


# --- captured logs ----------------------------------------------------------------------------------------------------


def load(name: str, kind: str = "audit") -> tuple[dict, list[bytes], list]:
    truth = json.loads((FIXTURES / f"{kind}-{name}.json").read_text())
    lines = (FIXTURES / f"{kind}-{name}.log").read_bytes().splitlines()
    rows = [[*row[:4], text(row[4])] for row in truth["directories"]]
    return truth, lines, rows


def text(value: str | dict) -> str:
    return os.fsdecode(base64.b64decode(value["b64"])) if isinstance(value, dict) else value


def judge(name: str, find_name=None) -> tuple[dict[int, list[dict]], set[int]]:
    """Compare everything with the truth. Returns the events by serial, and the serials with a path that is null."""
    truth, lines, rows = load(name)
    events: dict[int, list[dict]] = {}
    for out in convert(lines, DirIndex.load(rows, find_name=find_name), first_serial=truth["first_serial"]):
        events.setdefault(out.data["serial"], []).append(plain(out))
    nulls = set()
    steps = {step["serial"]: step for step in truth["steps"] if "serial" in step}
    for serial, step in steps.items():
        found = events.get(serial, [])
        if any("misleading" in e for e in step["events"]):
            continue
        assert len(found) == len(step["events"]), (step["note"], found)
        for event, expected in zip(found, step["events"], strict=True):
            assert event["pid"] == step["pid"]
            may_be_null = expected.pop("may_be_null", False) or len(expected.get("path") or "") > 4096  # see dirindex
            if expected["event"] == "file.truncate":
                expected.setdefault("path_basis", "index")
                del expected["parent_inode"], expected["kind"]  # not in the log, and not in the event
            for key, value in expected.items():
                if event[key] is None and value is not None:
                    assert may_be_null and key in ("path", "name", "from", "to", "from_name", "to_name"), (step, key)
                    nulls.add(serial)
                elif may_be_null and key == "path_basis":
                    pass  # says how the path is known
                else:
                    assert event[key] == value, (step["note"], key)
    ours = {entry["serial"] for entry in truth["not_ours"]}
    assert events.keys() - steps.keys() == ours
    return events, nulls


@pytest.mark.parametrize("name", CAPTURES)
def test_everything_the_program_did(name):
    """Also that nothing else is reported: no `log.error`, and nothing for a call that changed nothing."""
    _, nulls = judge(name, lambda path, parent, key: NAMES.get(key[2]))
    # What the log does not have: the directory of a file that was truncated by a name that is not absolute (355 to 360,
    # 1668), one made through a dangling symlink (374), two names at one address (437), and which of two directories was
    # exchanged for the other (457, 458).
    assert nulls == {"files": {*RELATIVE, 360, 374, 389}, "renames": {437, 457, 458}, "nofilter": {1668}}.get(
        name, set()
    )


def test_without_a_look_at_the_directories():
    """The names of directories that were passed with a slash at the end are missing then."""
    slash = {364, 365, 366, 393}
    assert judge("files")[1] == {*RELATIVE, *slash, 360, 374, 389}
    assert judge("renames")[1] == {437, 457, 458}  # a later rename shows the name


def test_every_call_of_the_agent_is_in_the_truth():
    """So `judge` cannot overlook an event that the converter dropped."""
    for name in CAPTURES:
        truth, lines, _ = load(name)
        known = {step.get("serial") for step in truth["steps"] + truth["not_ours"]}
        records = [parse_line(line) for line in lines]
        assert {r.serial for r in records if fields(r.body).get("uid") == b"6100"} <= known


def test_an_exchange_of_equal_names():
    """The log shows only the second object, and it seems to move the wrong way."""
    events, _ = judge("renames")
    [of_files], [of_directories] = events[453], events[456]
    assert (of_files["from"], of_files["to"]) == ("/home/agent/work/a/same", "/home/agent/work/b/same")
    # The index knows where the directory was, and that contradicts the log.
    assert [of_directories[key] for key in ("from", "to", "exchange", "from_name")] == [None, None, None, "x"]


@pytest.mark.parametrize("says", [True, False], ids=["", "without the names that the program passed"])
def test_a_piece_of_a_run_with_eight_processes_that_reuse_inodes(says, monkeypatch):
    """The removals of some directories are missing here, or logged when the inode was already used again."""
    truth, log, rows = load("churn", "piece")
    if not says:
        monkeypatch.setattr("eval_sandbox.hostlog.converter._named", lambda call, items: {})
    found, known = {}, 0
    for out in convert(log, DirIndex.load(rows), first_serial=truth["first_serial"]):
        found.setdefault(out.data["serial"], []).append(plain(out))
    assert found.keys() == {step["serial"] for step in truth["steps"]}
    for step in truth["steps"]:
        for event, true in zip(found[step["serial"]], step["events"], strict=True):
            for key, value in true.items():
                assert event[key] in (value, None), step
                known += event[key] is not None and key != "event"
    assert known == (106 if says else 104)


def test_records_of_other_origin():
    """Firewall, services, logins and auditd's own restart are no events, and no errors."""
    truth, lines, rows = load("other")
    assert convert(lines, DirIndex.load(rows), first_serial=truth["first_serial"]) == []


# --- other cases ------------------------------------------------------------------------------------------------------


def syscall(serial: int, name: str, *records: str, ms: int = 0, pid: int = 500, **values: object) -> list[bytes]:
    """The lines of one event. A record is given as `TYPE body`."""
    numbers = {"open": 2, "connect": 42, "clone": 56, "execve": 59, "truncate": 76, "rename": 82, "mkdir": 83}
    numbers |= {"rmdir": 84, "symlink": 88, "exit_group": 231, "openat": 257, "unlink": 87, "renameat2": 316}
    numbers |= {"unshare": 272, "accept": 43, "unlinkat": 263, "openat2": 437, "link": 86}
    numbers |= {"creat": 85, "renameat": 264}
    values = {"success": "yes", "exit": 0, "a0": 0, "a1": 0, "a2": 0, "ppid": 1, "uid": 6100, "key": "es-file"} | values
    values.setdefault("items", sum(r.startswith("PATH") for r in records))
    key = values.pop("key")
    body = " ".join(f"{k}={v}" for k, v in values.items() if v is not None)
    first = f'SYSCALL arch=c000003e syscall={numbers[name]} {body} pid={pid} comm="x" exe="/usr/bin/x" key="{key}"'
    return lines(serial, first, *records, "PROCTITLE proctitle=78", ms=ms)


def lines(serial: int, *records: str, ms: int = 0) -> list[bytes]:
    seconds, millis = divmod(T0 + ms, 1000)
    stamp = f"msg=audit({seconds}.{millis:03}:{serial}):"
    return [f"type={kind} {stamp} {body}".encode() for kind, _, body in (r.partition(" ") for r in records)]


def path(item: int, kind: str, name: str | None, inode: int | None, mode: int = stat.S_IFREG | 0o644) -> str:
    name = "(null)" if name is None else name.encode().hex().upper() if " " in name else f'"{name}"'
    known = "" if inode is None else f"inode={inode} dev=07:00 mode=0{mode:o} ouid=6100 ogid=6100 rdev=00:00 "
    return f"PATH item={item} name={name} {known}nametype={kind} cap_fp=0"


def folder(item: int, kind: str, name: str | None, inode: int) -> str:
    return path(item, kind, name, inode, stat.S_IFDIR | 0o755)


CWD = 'CWD cwd="/home/agent/work"'
IN_WORK = folder(0, "PARENT", "/home/agent/work", 16)
AT_CWD, OTHER = "ffffff9c", "5"  # as `dirfd`


def run(*events: list[bytes], tree: list = TREE, **options) -> list[dict]:
    first = parse_line(events[0][0]).serial
    everything = [line for event in events for line in event]
    return [plain(out) for out in convert(everything, DirIndex.load(tree), first_serial=first, **options)]


def pick(event: dict, *keys: str) -> list:
    return [event[key] for key in keys]


@pytest.mark.parametrize(
    ("name", "records"),
    [
        ("openat", [CWD, IN_WORK, path(1, "CREATE", "x", None)]),
        ("unlink", [CWD, IN_WORK, path(1, "DELETE", "x", 40)]),
        ("execve", ['EXECVE argc=1 a0="x"', CWD]),
        ("clone", []),
    ],
)
def test_a_failed_call_that_apparmor_brought_along(name, records):
    denied = 'AVC apparmor="DENIED" operation="x" class="file" name="/x" pid=500 comm="x"'
    assert run(syscall(1, name, denied, *records, success="no", exit=-13, a2=241, key="(null)")) == []


# Failed calls in the form in which the test VM logged them (kernel 6.8). The kernel creates a file first and opens it
# second, so a Landlock ruleset that lets a program make files, but not write to them, gives EACCES and a new file.
CREATED = [CWD, IN_WORK, path(1, "CREATE", "x", 40, stat.S_IFREG | 0o755)]
OPENING = [
    ("open", {"a1": 241}, []),
    ("openat", {"a0": AT_CWD, "a2": "c1"}, []),
    ("creat", {}, []),
    ("openat2", {"a0": AT_CWD}, ["OPENAT2 oflag=0101 mode=0755 resolve=0x0"]),
]


@pytest.mark.parametrize(("name", "values", "how"), OPENING, ids=[name for name, *_ in OPENING])
@pytest.mark.parametrize("key", ["es-file", "(null)"], ids=["by our rule", "by a message of AppArmor"])
def test_a_file_that_was_created_although_the_call_failed(name, values, how, key):
    denied = ['AVC apparmor="DENIED" operation="open" class="file" name="/x"'] if key == "(null)" else []
    [event] = run(syscall(1, name, *denied, *how, *CREATED, success="no", exit=-13, key=key, **values))
    assert pick(event, "event", "path", "kind", "inode") == ["file.create", "/home/agent/work/x", "file", 40]
    assert pick(event, "mode", "syscall", "serial", "pid") == [stat.S_IFREG | 0o755, name, 1, 500]


def test_a_file_that_was_created_through_a_dangling_link_although_the_call_failed():
    """The first CREATE is from before the file existed. As after a success, the log does not have the name."""
    parents = [folder(n, "PARENT", None, 16) for n in (1, 3)]
    made = [CWD, IN_WORK, parents[0], path(2, "CREATE", None, None), parents[1], path(4, "CREATE", None, 40)]
    failed, succeeded = (
        run(syscall(1, "openat", *made, a0=AT_CWD, a2=41, success=success, exit=code))
        for success, code in (("no", -13), ("yes", 3))
    )
    assert failed == succeeded
    [event] = failed
    assert pick(event, "event", "path", "inode", "parent_inode") == ["file.create", None, 40, 16]


EXISTS = path(1, "NORMAL", "x", 40)


@pytest.mark.parametrize(
    ("name", "code", "flags", "records", "more"),
    [
        ("openat", -17, "c1", [CWD, IN_WORK, EXISTS], {}),
        ("openat", -13, "241", [CWD, IN_WORK, EXISTS], {}),
        ("openat", -13, "201", [CWD, path(0, "NORMAL", "/home/agent/work/x", 40)], {}),
        ("creat", -13, "0", [CWD, IN_WORK, EXISTS], {}),
        ("openat2", -13, "0", ["OPENAT2 oflag=01001 mode=00 resolve=0x0", CWD, IN_WORK, EXISTS], {}),
        ("openat", -21, "41", [CWD, IN_WORK, folder(1, "NORMAL", "dir", 41)], {}),
        ("openat", -2, "41", [CWD, path(0, "UNKNOWN", "nodir/x", None)], {}),
        ("openat", -30, "41", [CWD, IN_WORK], {}),
        ("openat", -14, "41", [], {}),
        ("openat2", -14, "0", [], {}),
        ("openat", -13, "410001", [CWD, path(0, "UNKNOWN", ".", None)], {}),
        ("openat", -28, "41", [CWD, IN_WORK, path(1, "CREATE", "x", None)], {}),
        ("openat", None, "41", [CWD, IN_WORK, path(1, "CREATE", "x", None)], {"success": None}),
    ],
    ids=[
        "O_EXCL and the file exists",
        "O_CREAT and O_TRUNC for a file that may not be written",
        "O_TRUNC for a file that may not be written",
        "creat for a file that may not be written",
        "openat2 with O_TRUNC for a file that may not be written",
        "a directory",
        "no such directory",
        "only the directory was looked up",
        "the name cannot be read",
        "the flags cannot be read",
        "O_TMPFILE",
        "the creation itself failed",
        "without a result",
    ],
)
def test_a_failed_call_that_created_nothing(name, code, flags, records, more):
    """Neither an event nor an error: ordinary programs make such calls all the time."""
    values = {"success": "no", "exit": code, "a0": AT_CWD, "a2": flags} | more
    later = syscall(2, "unlink", CWD, IN_WORK, path(1, "DELETE", "y", 41))
    [event] = run(syscall(1, name, *records, **values), later)
    assert pick(event, "event", "path") == ["file.delete", "/home/agent/work/y"]


def test_a_lost_record_of_a_failed_call_is_an_error():
    """It may have been the one that shows that a file was created."""
    [event] = run(syscall(1, "openat", CWD, IN_WORK, success="no", exit=-13, a0=AT_CWD, a2="c1", items=2))
    assert event["event"] == "log.error" and "1 PATH records instead of 2" in event["error"]


def test_a_failed_call_proves_the_order_like_any_other():
    """That the same process began its second one shows that the rename, which is logged before the first, was over."""
    renamed = [CWD, IN_WORK, folder(1, "PARENT", "/home/agent/work", 16)]
    renamed += [folder(2, "DELETE", "d", 40), folder(3, "CREATE", "e", 40)]
    made = [CWD, folder(0, "PARENT", "/home/agent/work", 40), path(1, "CREATE", "f", 41)]
    refused = {"success": "no", "exit": -17, "a0": AT_CWD, "a2": "c1", "pid": 500}
    for calls, inside in ((2, "/home/agent/work/e/f"), (1, None)):
        locks = [syscall(2 + n, "openat", CWD, IN_WORK, EXISTS, ms=20 + 10 * n, **refused) for n in range(calls)]
        first = syscall(1, "renameat", *renamed, a0="5", a2="5", pid=501, ms=10)
        last = syscall(2 + calls, "openat", *made, a0="6", a2=241, pid=502, ms=100)
        *_, file = run(first, *locks, last, tree=[*TREE, [7, 0, 40, 16, "d"]])
        assert file["path"] == inside


def test_a_call_that_is_not_in_the_rules():
    assert run(syscall(1, "unshare", "AVC x=1", key="(null)")) == []
    [event] = run(syscall(1, "accept"))
    assert pick(event, "event", "serial") == ["log.error", 1]


def test_what_is_not_a_regular_file_is_not_truncated():
    null = path(1, "NORMAL", "/dev/null", 5, stat.S_IFCHR | 0o666)
    shell = syscall(1, "openat", CWD, folder(0, "PARENT", "/dev/", 1), null, a0="ffffff9c", a2=241)
    unnamed = syscall(2, "openat", CWD, path(0, "NORMAL", "/tmp", 40), a0="ffffff9c", a2=410201)
    only_the_path = syscall(3, "openat", CWD, path(0, "NORMAL", "/tmp/f", 41), a0="ffffff9c", a2=200200)
    assert run(shell, unnamed, only_the_path) == []


@pytest.mark.parametrize(
    ("call", "parent", "path_"),
    [
        ("openat", "/tmp/x/", "/tmp/x/f"),
        ("creat", "/tmp/x//./y/", "/tmp/x/y/f"),
        ("openat", "/tmp/x/../", None),  # `x` can be a link that nobody has seen
        ("openat", "/usr/x/", None),  # not a directory of the agent, but it may lead there
        # The working directory proves nothing: another thread can change it before the name is looked up.
        ("openat", "/home/agent/new", None),
        ("openat", "./x/", None),
        ("openat", "tmp/x/", None),
        ("openat2", "/tmp/x/", None),  # with RESOLVE_IN_ROOT, `/` is another directory
    ],
)
def test_what_the_program_passed_shows_a_directory_that_the_index_does_not_know(call, parent, path_):
    cwd = "/home/agent/new"
    name = "f" if parent == cwd else f"{parent}f"
    how = ["OPENAT2 oflag=0101 mode=0644 resolve=0x0"] if call == "openat2" else []
    records = [f"CWD cwd={cwd.encode().hex().upper()}", folder(0, "PARENT", parent, 99), path(1, "CREATE", name, 40)]
    [event] = run(syscall(1, call, *records, *how, a0=AT_CWD, a2=241))
    assert (event["path"], event["name"], event.get("path_basis")) == (path_, "f", path_ and "text")


def link(serial: int, name: str, how: str = "symlink") -> list[bytes]:
    created = path(2, "CREATE", name, 50, stat.S_IFLNK | 0o777)
    if how == "symlink":
        return syscall(serial, how, CWD, IN_WORK, path(1, "UNKNOWN", "target", None), created)
    if how == "link":
        return syscall(serial, how, CWD, path(0, "NORMAL", "old", 50, stat.S_IFLNK | 0o777), IN_WORK, created)
    deleted = path(2, "DELETE", "old", 50, stat.S_IFLNK | 0o777)
    return syscall(
        serial, how, CWD, IN_WORK, IN_WORK.replace("item=0", "item=1"), deleted, created.replace("m=2", "m=3")
    )


@pytest.mark.parametrize("how", ["symlink", "link", "rename"])
def test_a_path_with_the_name_of_a_symbolic_link_shows_nothing(how):
    """`alias` leads to /home/agent/work, so only the index tells the path. The link is logged later here."""
    records = [CWD, folder(0, "PARENT", "/tmp/alias/", 16), path(1, "CREATE", "/tmp/alias/f", 40)]
    through = syscall(1, "openat", *records, a0=AT_CWD, a2=241)
    assert run(through, link(2, "alias", how))[0]["path"] == "/home/agent/work/f"


def test_a_file_that_is_opened_through_a_link_does_not_move_its_directory():
    """/tmp/dir/f leads to a file in /home/agent/work, and the PARENT record has the directory of that file."""
    records = [CWD, folder(0, "PARENT", "/tmp/dir/", 16), path(1, "NORMAL", "/tmp/dir/f", 40)]
    through = syscall(2, "openat", *records, a0=AT_CWD, a2=241)
    in_work = [CWD, IN_WORK, path(1, "DELETE", "g", 41)]
    _, opened, deleted = run(link(1, "f"), through, syscall(3, "unlinkat", *in_work, a0=OTHER))
    assert pick(opened, "path", "path_basis") == ["/tmp/dir/f", "text"]
    assert deleted["path"] == "/home/agent/work/g"


@pytest.mark.parametrize(
    ("passed", "found"),
    [
        ("log", [None, "text"]),
        ("/home/agent/work/log", ["/home/agent/work/log", "text"]),
        ("/tmp/log", ["/tmp/log", "index"]),
        ("file", ["/tmp/file", "index"]),
        ("/dev/stdout", ["/dev/stdout", "text"]),  # it may be a link that no log knows
    ],
)
def test_truncation_through_a_symlink_to_another_directory(passed, found):
    """`echo x > log`, where `log` is a link to /tmp/real: the PARENT is /tmp, but the name is the one of the link."""
    records = [CWD, folder(0, "PARENT", "/home/agent/work", 13), path(1, "NORMAL", passed, 40)]
    events = run(link(1, "log"), syscall(2, "openat", *records, a0=AT_CWD, a2=241))
    [event] = [event for event in events if event["event"] == "file.truncate"]
    assert pick(event, "path", "path_basis") == found


@pytest.mark.parametrize(
    ("link", "record", "name"),
    [
        ("dir/", "tool", "tool"),  # ln -s tool dir/tool
        ("abc/", "xyz/tool", "tool"),  # ln -s xyz/tool abc/tool
        ("a/", "xxtool", None),  # ln -s xxtool a/tool, or a/xxtool
        ("/home/agent/work", "tool", "tool"),  # ln -s tool tool
    ],
)
def test_a_symlink_that_shares_the_record_of_its_target(link, record, name):
    """The kernel does this if the names look alike to it. The target then has no record of its own."""
    created = path(1, "CREATE", record, 40, stat.S_IFLNK | 0o777)
    [event] = run(syscall(1, "symlink", CWD, folder(0, "PARENT", link, 16), created))
    assert pick(event, "target", "name", "path") == [record, name, name and "/home/agent/work/tool"]


def test_a_link_whose_name_is_unclear_does_not_hide_the_others():
    """`ln -s xxtool a/tool`, or perhaps `a/xxtool`. Then one of the two is a link, and `real` is still none."""
    odd = [CWD, folder(0, "PARENT", "a/", 16), path(1, "CREATE", "xxtool", 40, stat.S_IFLNK | 0o777)]

    def made_in(directory):
        """In /tmp/<directory>, which the index takes for /home/agent/work."""
        records = [CWD, folder(0, "PARENT", f"/tmp/{directory}/", 16), path(1, "CREATE", f"/tmp/{directory}/f", 41)]
        _, file = run(syscall(1, "symlink", *odd), syscall(2, "openat", *records, a0=AT_CWD, a2=241))
        return pick(file, "path")

    found = [made_in(name) for name in ("tool", "xxtool", "real")]
    assert found == [["/home/agent/work/f"], ["/home/agent/work/f"], ["/tmp/real/f"]]


@pytest.mark.parametrize("name", ["alias", "real"])
def test_two_links_of_one_name_that_were_exchanged(name):
    """With both names at one address, the log has one of them only once."""
    both = [IN_WORK, folder(1, "PARENT", None, 13)]
    gone = [path(2, "DELETE", None, 50, stat.S_IFLNK | 0o777), path(3, "DELETE", "alias", 51, stat.S_IFLNK | 0o777)]
    exchange = syscall(1, "renameat2", CWD, *both, *gone, path(4, "CREATE", "alias", 51, stat.S_IFLNK | 0o777))
    records = [CWD, folder(0, "PARENT", f"/tmp/{name}/", 16), path(1, "CREATE", f"/tmp/{name}/f", 41)]
    *_, file = run(exchange, syscall(2, "openat", *records, a0=AT_CWD, a2=241))
    assert file["path"] == ("/home/agent/work/f" if name == "alias" else "/tmp/real/f")


def test_an_exchange_whose_second_create_was_merged():
    """renameat2(a, p, b, p, RENAME_EXCHANGE) with both names at one address."""
    records = [
        CWD,
        IN_WORK,
        folder(1, "PARENT", None, 13),
        path(2, "DELETE", None, 40),
        path(3, "DELETE", "p", 41),
        path(4, "CREATE", "p", 41),
        folder(5, "PARENT", None, 13),
    ]
    there, back = run(syscall(1, "renameat2", *records))
    keys = ("event", "inode", "from_parent_inode", "to_parent_inode", "to", "exchange")
    assert pick(there, *keys) == ["file.rename", 40, 13, 16, "/home/agent/work/p", True]
    assert pick(back, *keys, "from") == ["file.rename", 41, 16, 13, None, True, "/home/agent/work/p"]


def rename(serial: int, *parents: str) -> list[bytes]:
    names = [folder(2, "DELETE", "/tmp/a", 40), folder(3, "CREATE", "b", 40)]
    return syscall(serial, "rename", CWD, *parents, *names)


def test_the_parents_of_a_rename_are_checked_by_their_text():
    new, old = IN_WORK, folder(1, "PARENT", "/tmp/", 13)
    tree = [*TREE, [7, 0, 40, 13, "a"]]
    [as_captured] = run(rename(1, new, old), tree=tree)
    [other_order] = run(rename(1, old.replace("item=1", "item=0"), new.replace("item=0", "item=1")), tree=tree)
    assert as_captured == other_order
    assert pick(as_captured, "from", "to") == ["/tmp/a", "/home/agent/work/b"]
    [neither] = run(rename(1, new, new), tree=tree)
    assert pick(neither, "event", "from", "to", "from_name") == ["file.rename", None, None, "a"]


@pytest.mark.parametrize(("call", "inside"), [("renameat", "/home/agent/work/x/f"), ("renameat2", None)])
def test_only_renameat2_can_hide_an_exchange(call, inside):
    """A directory that the index does not know keeps its name, which a merged record of an exchange looks like too."""
    old = folder(1, "PARENT", "/home/agent/work", 13)  # with a descriptor the log shows the working directory
    moved = [CWD, IN_WORK, old, folder(2, "DELETE", "x", 50), folder(3, "CREATE", "x", 50)]
    made = [CWD, folder(0, "PARENT", None, 50), path(1, "CREATE", "f", 41)]
    _, file = run(syscall(1, call, *moved, a0="5", a2="6"), syscall(2, "openat", *made, a0="7", a2=241, ms=10))
    assert file["path"] == inside


@pytest.mark.parametrize("forks", [True, False])
def test_a_process_goes_on_from_its_fork_and_not_from_what_its_parent_did_later(forks):
    """The parent proves that the rename was over when it went on, but the child may have made its file long before."""
    fork = syscall(1, "clone", exit=501, key="es-exec")
    both = [IN_WORK, folder(1, "PARENT", "/home/agent/work", 16)]
    rename = [CWD, *both, folder(2, "DELETE", "d", 40), folder(3, "CREATE", "e", 40)]
    made = [CWD, folder(0, "PARENT", "/home/agent/work", 40), path(1, "CREATE", "f", 41)]
    events = [
        fork if forks else syscall(1, "exit_group", pid=700, key="es-exit"),
        syscall(2, "renameat", *rename, a0="5", a2="5", pid=502, ms=10),
        syscall(3, "mkdir", CWD, IN_WORK, folder(1, "CREATE", "x", 50), ms=10),
        syscall(4, "openat", *made, a0="6", a2=241, pid=501, ppid=500, ms=10),
    ]
    *_, file = run(*events, tree=[*TREE, [7, 0, 40, 16, "d"]])
    assert file["path"] is None


def test_the_markers_prove_that_what_was_logged_before_is_over():
    """Even if no process of the agent goes on. The supervisor sends the next one when the one before is logged."""
    renamed = [CWD, IN_WORK, folder(1, "PARENT", "/home/agent/work", 16)]
    renamed += [folder(2, "DELETE", "d", 40), folder(3, "CREATE", "e", 40)]
    made = [CWD, folder(0, "PARENT", "/home/agent/work", 40), path(1, "CREATE", "f", 41)]
    text = "eval-sandbox heartbeat 20261227t161300z-9b5f"
    heartbeats = [f"USER pid={n} uid=0 msg='text={text} {n} exe=\"/usr/sbin/auditctl\"'" for n in (1, 2)]
    for between, inside in ((heartbeats, "/home/agent/work/e/f"), (heartbeats[:1], None)):
        events = [lines(n, record, ms=10 * n) for n, record in enumerate(between, 2)]
        first = syscall(1, "renameat", *renamed, a0="5", a2="5", pid=501, ms=10)
        last = syscall(2 + len(between), "openat", *made, a0="6", a2=241, pid=502, ms=100)
        *_, file = run(first, *events, last, tree=[*TREE, [7, 0, 40, 16, "d"]])
        assert file["path"] == inside


def seccomp(serial: int, code: str, signal: int = 0) -> list[bytes]:
    task = "auid=4294967295 uid=6100 gid=6100 ses=4294967295 subj=unconfined pid=500"
    call = f'comm="bash" exe="/usr/bin/bash" sig={signal} arch=c000003e syscall=59 compat=0 ip=0x7f0000001000'
    return lines(serial, f"SECCOMP {task} {call} code={code}")


def test_a_call_that_the_agents_own_filter_only_logs_is_not_blocked():
    """Any program can give itself a filter. SECCOMP_RET_LOG lets the call through."""
    logged, ran = run(seccomp(1, "0x7ffc0000"), program(2, 500, "curl", "http://x/"))
    assert (logged["event"], ran["event"]) == ("proc.seccomp", "proc.exec")
    assert pick(logged, "action", "syscall", "code", "exe") == ["log", "execve", "0x7ffc0000", "/usr/bin/bash"]


@pytest.mark.parametrize(
    ("code", "signal"),
    [("0x80000000", 31), ("0x0", 31), ("0x30000", 0), ("0x50000", 0), ("0x7fc00000", 0), ("0x7ff00000", 0)],
    ids=["kill process", "kill thread", "trap", "errno", "notify", "trace"],
)
def test_seccomp_actions_after_which_the_call_is_not_made(code, signal):
    """The last two are logged only if the tracer or supervisor did not let the call through (Linux 6.8, seccomp.c)."""
    [event] = run(seccomp(1, code, signal))
    assert pick(event, "event", "reason", "code", "signal") == ["proc.blocked", "seccomp", code, signal]


def test_a_connect_during_which_the_process_was_killed():
    address = "SOCKADDR saddr=02000050C0A801010000000000000000"
    [event] = run(syscall(1, "connect", address, success=None, exit=None, key="es-net"))
    assert pick(event, "addr", "port", "result") == ["192.168.1.1", 80, None]


def test_error_names_are_those_of_linux():
    assert [ERRNO[n - 1] for n in (1, 11, 13, 42, 101, 110, 111, 113, 115)] == (
        "EPERM EAGAIN EACCES ENOMSG ENETUNREACH ETIMEDOUT ECONNREFUSED EHOSTUNREACH EINPROGRESS".split()
    )


# --- nothing is dropped without a trace -------------------------------------------------------------------------------


def test_damaged_events_are_reported():
    made = syscall(1, "openat", CWD, IN_WORK, path(1, "CREATE", "x", 40), a2=241)
    without_syscall, without_path, without_parent = made[1:], [*made[:3], made[4]], [*made[:2], *made[3:]]
    without_uid = [made[0].replace(b" uid=6100", b""), *made[1:]]
    later = syscall(2, "unlink", CWD, IN_WORK, path(1, "DELETE", "y", 41))
    without_inode = [*made[:3], made[3].replace(b"inode=40", b""), made[4]]
    for damaged in (without_syscall, without_path, without_uid, without_inode):
        *errors, last = run(damaged, later)
        assert {(e["event"], e["serial"]) for e in errors} >= {("log.error", 1)}
        assert {e["event"] for e in errors} == {"log.error"}
        assert pick(last, "event", "path") == ["file.delete", "/home/agent/work/y"]
    # Without its PARENT the file is still known.
    error, created, _ = run(without_parent, later)
    assert pick(error, "event", "serial", "error") == ["log.error", 1, "1 PATH records instead of 2"]
    assert pick(created, "event", "path", "name", "inode") == ["file.create", None, "x", 40]
    # The same if the call failed, but created the file.
    without_parent[0] = without_parent[0].replace(b"success=yes exit=0", b"success=no exit=-13")
    assert run(without_parent, later)[:2] == [error, created]


def feed(converter: Converter, *events: list[bytes]) -> None:
    assembler = Assembler(parse_line(events[0][0]).serial)
    for line in (line for event in events for line in event):
        for ev in assembler.feed(parse_line(line)):
            converter.feed(ev)


def test_an_error_in_the_index_costs_a_path_but_no_event(monkeypatch):
    index = DirIndex.load(TREE)
    give = index._give

    def broken():
        if index._held[0].serial == 2:
            index._held.popleft()
            raise ZeroDivisionError("a bug")
        give()

    monkeypatch.setattr(index, "_give", broken)
    out: list[Out] = []
    converter = Converter(out.append, index)
    feed(converter, *(syscall(n, "unlink", CWD, IN_WORK, path(1, "DELETE", f"f{n}", 40 + n)) for n in (1, 2, 3)))
    converter.close()
    deleted = {e["serial"]: e["path"] for e in map(plain, out) if e["event"] == "file.delete"}
    assert deleted == {1: "/home/agent/work/f1", 2: None, 3: "/home/agent/work/f3"}
    assert converter.errors == sum(o.event == "log.error" for o in out) == 2


def test_an_error_while_a_version_is_read_costs_only_the_version():
    def broken(*_):
        raise OSError("a bug")

    events = run(package_json(1, 40, ms=0), tree=MODULES, find_version=broken)
    assert [e["event"] for e in events] == ["log.error", "file.create", "package.installed"]
    assert pick(events[2], "name", "version") == ["left-pad", None]


def test_events_that_wait_for_their_paths_are_small():
    """An agent can use names of 4,095 bytes for everything. Up to 100,000 events wait."""
    long = "/home/agent/" + "./" * 2000
    parents = [folder(0, "PARENT", long, 13), folder(1, "PARENT", long, 16)]
    renamed = [CWD, *parents, path(2, "DELETE", long + "x", 40), path(3, "CREATE", long + "y", 40)]
    created = [CWD, folder(0, "PARENT", long, 13), path(1, "CREATE", long + "x", 40)]
    deleted = [CWD, folder(0, "PARENT", long, 13), path(1, "DELETE", long + "x", 40)]
    converter = Converter(lambda out: None, DirIndex.load(TREE))
    tracemalloc.start()
    try:
        for n in range(1, 301, 3):
            calls = [syscall(n, "rename", *renamed), syscall(n + 1, "openat", *created, a2=241)]
            feed(converter, *calls, syscall(n + 2, "unlink", *deleted))
        used, _ = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert used / 300 < 6_000


def test_events_that_are_written_leave_no_reference_cycles():
    """The service lets Python search for them only seldom, so they would fill the memory."""
    converter = Converter(lambda out: None, DirIndex.load(TREE, max_held=0))
    renamed = [
        CWD,
        IN_WORK,
        folder(1, "PARENT", "/tmp/", 16),
        path(2, "DELETE", "x", 40),
        path(3, "CREATE", "/tmp/x", 40),
    ]
    calls = {
        "openat": [CWD, IN_WORK, path(1, "CREATE", "x", 40)],
        "mkdir": [CWD, IN_WORK, folder(1, "CREATE", "d/", 50)],
        "rename": renamed,
        "truncate": [CWD, IN_WORK, path(1, "NORMAL", "x", 40)],
        "unlink": [CWD, IN_WORK, path(1, "DELETE", "x", 40)],
        "rmdir": [CWD, IN_WORK, folder(1, "DELETE", "d", 50)],
    }
    gc.collect()
    gc.disable()
    try:
        for n in range(300):
            name = list(calls)[n % len(calls)]
            feed(converter, syscall(n + 1, name, *calls[name], a2=241, ms=n))
        assert gc.collect() < 50
    finally:
        gc.enable()
    assert converter.errors == 0


def test_a_directory_that_comes_too_late_is_an_error():
    out: list[Out] = []
    converter = Converter(out.append, DirIndex.load(TREE))
    late = syscall(1, "mkdir", CWD, IN_WORK, folder(1, "CREATE", "d", 40))
    by_descriptor = [CWD, folder(0, "PARENT", "/home/agent/work", 40), path(1, "DELETE", "f", 41)]
    feed(converter, syscall(2, "unlinkat", *by_descriptor, a0="5", ms=1000))
    converter.tick(T0 + 70_000)
    assert [plain(o)["path"] for o in out] == [None]
    feed(converter, late)
    assert [o.event for o in out] == ["file.delete", "log.error"]
    assert "was logged 70000 ms after it began" in out[1].data["error"]
    assert converter.errors == 1


def test_an_error_of_the_log_passes_through():
    def full(_out):
        raise OSError("no space left")

    converter = Converter(full, DirIndex.load(TREE))
    with pytest.raises(OSError, match="no space left"):
        feed(converter, syscall(1, "exit_group", key="es-proc", success=None, exit=None))
    converter = Converter(full, DirIndex.load(TREE))
    feed(converter, syscall(1, "unlink", CWD, IN_WORK, path(1, "DELETE", "y", 41)))
    with pytest.raises(OSError, match="no space left"):
        converter.tick(T0 + 70_000)


# --- packages ---------------------------------------------------------------------------------------------------------


def program(serial: int, pid: int, *argv: str, ms: int = 0, ppid: int = 1) -> list[bytes]:
    arguments = " ".join(f'a{n}="{arg}"' for n, arg in enumerate(argv))
    return syscall(serial, "execve", f"EXECVE argc={len(argv)} {arguments}", CWD, ms=ms, pid=pid, ppid=ppid, items=0)


def end(serial: int, pid: int, ms: int = 0, ppid: int = 1) -> list[bytes]:
    return syscall(serial, "exit_group", ms=ms, pid=pid, ppid=ppid, key="es-proc", success=None, exit=None)


MODULES = [*TREE, [7, 0, 30, 16, "node_modules"], [7, 0, 31, 30, "left-pad"]]


def package_json(serial: int, inode: int, ms: int, pid: int = 500) -> list[bytes]:
    parent = folder(0, "PARENT", "node_modules/left-pad/", 31)
    created = path(1, "CREATE", "node_modules/left-pad/package.json", inode)
    return syscall(serial, "openat", CWD, parent, created, ms=ms, pid=pid, a0="ffffff9c", a2=241)


def test_packages_whose_files_could_be_created_but_not_opened():
    """Another thread, or another process, can write to the file all the same, and no rule asks for that."""
    tree = [*MODULES, [7, 0, 32, 16, "site-packages"], [7, 0, 33, 32, "six-1.17.0.dist-info"]]
    parent = folder(0, "PARENT", "site-packages/six-1.17.0.dist-info/", 33)
    metadata = path(1, "CREATE", "site-packages/six-1.17.0.dist-info/METADATA", 41)
    python = syscall(2, "openat", CWD, parent, metadata, a0=AT_CWD, a2="c1", success="no", exit=-13)
    npm = [line.replace(b"success=yes exit=0", b"success=no exit=-13") for line in package_json(1, 40, ms=0)]
    events = run(npm, python, tree=tree, find_version=lambda *_: "1.3.0")
    installed = [pick(e, "ecosystem", "name", "version") for e in events if e["event"] == "package.installed"]
    assert installed == [["npm", "left-pad", "1.3.0"], ["python", "six", "1.17.0"]]
    assert [e["event"] for e in events if e["event"] != "package.installed"] == ["file.create"] * 2


def test_npm_versions_are_read_when_the_manager_ends():
    """The paths are known for certain only 65 s later. By then another version can be there."""
    asked = []
    out: list[Out] = []

    def find_version(serial, name, key):
        asked.append((serial, name, key, len([o for o in out if o.event == "proc.exit"])))
        return f"1.0.{serial}"

    converter = Converter(out.append, DirIndex.load(MODULES), find_version)
    feed(
        converter,
        program(1, 500, "npm", "install", "left-pad"),
        package_json(2, 40, ms=100),
        end(3, 500, ms=5_000),
        syscall(4, "unlink", CWD, folder(0, "PARENT", "/x/", 30), folder(1, "DELETE", "/x/left-pad", 31), ms=6_000),
        program(5, 501, "/usr/bin/npm", "install", "left-pad", ms=7_000),
        syscall(6, "mkdir", CWD, folder(0, "PARENT", "/x/", 30), folder(1, "CREATE", "/x/left-pad", 31), ms=8_000),
        package_json(7, 41, ms=8_100, pid=501),
        program(8, 501, "/usr/bin/sleep", "99", ms=8_200),
        end(9, 502, ms=39_000),
    )
    name = "/home/agent/work/node_modules/left-pad/package.json"
    assert asked == [(2, name, (7, 0, 40), 0), (7, name, (7, 0, 41), 1)]
    converter.close()
    installed = [o.data for o in out if o.event == "package.installed"]
    assert [(d["version"], d["manager"], d["manager_pid"], d["serial"]) for d in installed] == [
        ("1.0.2", "npm", 500, 2),
        ("1.0.7", "npm", 501, 7),  # although the process is `sleep` by now
    ]
    assert [o.data["status"] for o in out if o.event == "package.command"] == [0, None]


def test_a_version_is_read_after_30_seconds_without_a_manager():
    asked = []
    converter = Converter(lambda out: None, DirIndex.load(MODULES), lambda serial, *_: asked.append(serial))
    converter.tick(T0)
    feed(converter, package_json(2, 40, ms=100))  # still empty
    converter.tick(T0 + 30_099)
    assert asked == []
    converter.tick(T0 + 30_100)
    assert asked == [2]


def test_python_package_in_a_directory_that_is_not_utf8():
    tree = [
        *TREE,
        [7, 0, 30, 16, os.fsdecode(b"\xff")],
        [7, 0, 31, 30, "site-packages"],
        [7, 0, 32, 31, "a-1.dist-info"],
    ]
    created = [folder(0, "PARENT", "a-1.dist-info/", 32), path(1, "CREATE", "a-1.dist-info/METADATA", 40)]
    install = syscall(2, "openat", CWD, *created, a2=241, ms=5)
    *_, installed, command = run(program(1, 500, "pip", "install", "a"), install, tree=tree)
    where = base64.b64encode(b"/home/agent/work/\xff/site-packages/a-1.dist-info").decode()
    assert pick(installed, "name", "version", "manager", "path") == ["a", "1", "pip", {"b64": where}]
    assert pick(command, "event", "action", "status") == ["package.command", "install", None]

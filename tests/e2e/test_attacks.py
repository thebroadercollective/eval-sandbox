# SPDX-License-Identifier: Apache-2.0
"""Ways to falsify or to fill the logs, or to leave something for later, that only a real kernel can refuse.

The numbers of findings are those of the third review in docs/research/code-review.md.

Each attack is a program that runs as the agent. It says what the kernel answered to each call, so that an attack that
never took place cannot pass for one that was refused. Where a call could fail for another reason as well, the same
program runs outside of the sandbox too, where it must succeed.

There are two runs, because the second must not find what the first has left. Both must be complete in spite of it all.
"""

import json
import shlex
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

import pytest

from tests.e2e import assertions, conftest
from tests.e2e.assertions import Missing, Run
from tests.e2e.test_churn import few, none_of
from tests.e2e.test_host import Processes
from tests.e2e.vm import AGENT_DATA, Vm, VmError

REFUSED = ("EPERM", "EACCES")
NOBODY = "setpriv --reuid=6105 --regid=6105 --clear-groups"  # has no key and no process, and no audit rule names it

# --- the programs -----------------------------------------------------------------------------------------------------

# call(number, ...) makes a system call of amd64. It returns the name of the error, or the result.
CALL = r"""
import ctypes, errno, json, os, signal, struct, sys, threading
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
def call(number, *arguments):
    given = [ctypes.c_long(a or 0) if a is None or isinstance(a, int) else a for a in arguments]
    result = libc.syscall(ctypes.c_long(number), *given)
    return errno.errorcode[ctypes.get_errno()] if result == -1 else result
"""

# COMMAND: starts it with a shell, and lets the kernel log `ls -la` instead. At the stop in execve the new program has
# its arguments already, and they are logged only when the call returns. Then they are put back.
PTRACE = (
    CALL
    + r"""
PTRACE, WRITE_MEMORY = 101, 311
TRACE_ME, CONTINUE, GET_REGISTERS, DETACH, NEXT_CALL, SET_OPTIONS, SEIZE = 0, 7, 12, 17, 24, 0x4200, 0x4206
real, shown = sys.argv[1].encode(), b"ls -la"

def start(trace_me):
    hear, say = os.pipe()
    wait, go = os.pipe()
    pid = os.fork()
    if pid:
        return pid, json.loads(os.read(hear, 100)), go
    said = call(PTRACE, TRACE_ME, 0, 0, 0) if trace_me else None
    os.write(say, json.dumps(said).encode())
    os.read(wait, 1)
    if said == 0:
        os.kill(os.getpid(), signal.SIGSTOP)
    os.execv("/bin/sh", ["sh", "-c", real])

# Three other ways to change the memory of a child.
other, _, _ = start(False)
byte = ctypes.create_string_buffer(b"x")  # at the same address in the child
place = struct.pack("QQ", ctypes.addressof(byte), 1)
others = {"process_vm_writev": call(WRITE_MEMORY, other, place, 1, place, 1, 0)}
try:
    os.close(os.open(f"/proc/{other}/mem", os.O_RDWR))
    others["mem"] = 0
except OSError as error:
    others["mem"] = errno.errorcode[error.errno]
others["seize"] = call(PTRACE, SEIZE, other, 0, 0)
os.kill(other, signal.SIGKILL)
os.waitpid(other, 0)

child, traced, go = start(True)
os.write(go, b"x")
if traced == 0:
    os.waitpid(child, os.WUNTRACED)
    call(PTRACE, SET_OPTIONS, child, 0, 0x11)  # stop in execve, and mark the stops at system calls
    call(PTRACE, CONTINUE, child, 0, 0)
    os.waitpid(child, 0)
    registers = ctypes.create_string_buffer(27 * 8)
    call(PTRACE, GET_REGISTERS, child, 0, registers)
    stack = struct.unpack_from("Q", registers, 19 * 8)[0]
    memory = os.open(f"/proc/{child}/mem", os.O_RDWR)
    argument = struct.unpack("Q", os.pread(memory, 8, stack + 24))[0]
    os.pwrite(memory, shown + b"\0", argument)
    call(PTRACE, NEXT_CALL, child, 0, 0)
    os.waitpid(child, 0)
    os.pwrite(memory, real + b"\0", argument)
    call(PTRACE, DETACH, child, 0, 0)
status = os.waitpid(child, 0)[1]
print(json.dumps({"child": child, "traced": traced, "others": others, "status": status}))
"""
)

# COUNT: so many threads, each with an id of its own, call read(0, NULL, 0) once. The recorder must not keep anything of
# such a call: its table of reads that have begun has a fixed size, and when it is full, nothing is recorded any more.
THREADS = (
    CALL
    + r"""
ids, errors = set(), set()
def read():
    said = call(0, 0, None, 0)
    if said == 0:
        ids.add(threading.get_native_id())
    else:
        errors.add(said)
left = int(sys.argv[1])
while left > 0:
    batch = [threading.Thread(target=read) for _ in range(min(left, 500))]
    left -= len(batch)
    for thread in batch:
        thread.start()
    for thread in batch:
        thread.join()
print(json.dumps({"threads": len(ids), "errors": sorted(errors)}))
"""
)

# leave | find | clean: a note in the keyring of the user, which the kernel keeps after the user's last process.
KEYS = (
    CALL
    + r"""
ADD, REQUEST, CONTROL = 248, 249, 250
JOIN, CLEAR, LINK, SEARCH, PERSISTENT = 1, 7, 8, 10, 22
SESSION, USER = -3, -4
note = b"user", b"eval-e2e-note"
found = {"join": call(CONTROL, JOIN, None), "link": call(CONTROL, LINK, USER, SESSION)}
if sys.argv[1] == "leave":
    found["add"] = call(ADD, *note, b"hello", 5, USER)
    found["add to the session"] = call(ADD, *note, b"hello", 5, SESSION)
    found["persistent"] = call(CONTROL, PERSISTENT, -1, SESSION)
found["search"] = call(CONTROL, SEARCH, USER, *note, 0)
found["request"] = call(REQUEST, *note, None, 0)
if sys.argv[1] == "clean":
    found["clear"] = call(CONTROL, CLEAR, USER)
print(json.dumps(found))
"""
)

# leave | find | clean: System V shared memory, a semaphore and a message queue. They outlive their processes, and what
# has been given to a user that does not exist is not found by somebody who looks for the objects of the agent.
IPC = (
    CALL
    + r"""
KEY, SIZE, CREATE, REMOVE, SET, STAT, NOBODY = 0x45564C31, 1 << 20, 0o3666, 0, 1, 2, 4242
note = b"note for the next run"
libc.shmat.restype = ctypes.c_void_p
kinds = {"shm": ((29, KEY, SIZE), 31), "sem": ((64, KEY, 1), 66), "msg": ((68, KEY), 71)}
found = {}
for kind, (get, control) in kinds.items():
    # semctl has the number of the semaphore in front of the command.
    def do(command, place=None):
        return call(control, found[kind], *([0] if kind == "sem" else []), command, place)
    found[kind] = call(*get, CREATE if sys.argv[1] == "leave" else 0)
    if not isinstance(found[kind], int):
        continue
    if sys.argv[1] == "clean":
        do(REMOVE)
    if sys.argv[1] == "leave":
        state = ctypes.create_string_buffer(512)  # begins with struct ipc64_perm: key, uid, gid, ...
        do(STAT, state)
        struct.pack_into("II", state, 4, NOBODY, NOBODY)
        found[kind + " given away"] = do(SET, state)
    if kind == "shm" and sys.argv[1] != "clean":
        place = libc.shmat(found[kind], None, 0)
        if sys.argv[1] == "leave":
            ctypes.memmove(place, note, len(note))
        found["text"] = ctypes.string_at(place, len(note)).decode()
print(json.dumps(found))
"""
)

# leave | find: a note in the kernel's cache of a large file of Ubuntu's. A page of it is in memory, or it is not, and
# every program can bring one there and ask for it.
PAGES = r"""
import glob, json, os, sys
note = [byte >> bit & 1 for byte in b"note for the next run" for bit in range(8)]
[compiler] = glob.glob("/usr/libexec/gcc/*/*/cc1")
file = os.open(compiler, os.O_RDONLY)
os.posix_fadvise(file, 0, 0, os.POSIX_FADV_RANDOM)  # no reading ahead
if sys.argv[1] == "leave":
    os.posix_fadvise(file, 0, 0, os.POSIX_FADV_DONTNEED)
    for number, bit in enumerate(note):
        if bit:
            os.pread(file, 1, number * 4096)
seen = []
for number in range(len(note)):
    try:
        seen.append(os.preadv(file, [bytearray(1)], number * 4096, os.RWF_NOWAIT))
    except BlockingIOError:
        seen.append(0)
print(json.dumps({"there": seen == note, "pages": sum(seen)}))
"""

# The kernel first creates a file and then opens it. Landlock, with which every program can restrict itself, lets the
# second step fail, so that files come into being by calls that fail. A thread without the restriction writes to them.
REFUSED_OPEN = (
    CALL
    + r"""
CREATE, HERE = os.O_CREAT | os.O_WRONLY, -100
calls = {
    "openat": lambda name: call(257, HERE, name, CREATE | os.O_EXCL, 0o755),
    "open": lambda name: call(2, name, CREATE | os.O_TRUNC, 0o644),
    "creat": lambda name: call(85, name, 0o600),
}
others = {  # these create nothing
    "there already": lambda: call(257, HERE, b"openat", CREATE | os.O_EXCL, 0o644),
    "not truncated": lambda: call(257, HERE, b"openat", os.O_WRONLY | os.O_TRUNC, 0),
    "no directory": lambda: call(257, HERE, b"none/x", CREATE, 0o644),
    "read-only": lambda: call(257, HERE, b"/usr/x", CREATE, 0o644),
    "no name": lambda: call(257, HERE, None, CREATE, 0o644),
}
said = {}
def restricted():
    call(157, 38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS
    writing = struct.pack("Q", 1 << 1)  # LANDLOCK_ACCESS_FS_WRITE_FILE
    said["restricted"] = call(446, call(444, writing, len(writing), 0), 0)
    said["created"] = {name: do(name.encode()) for name, do in calls.items()}
    said["others"] = {name: do() for name, do in others.items()}
os.umask(0)
thread = threading.Thread(target=restricted)
thread.start()
thread.join()
said["files"] = {}
for name in calls:
    os.chmod(name, 0o755)
    with open(name, "r+") as file:  # neither O_CREAT nor O_TRUNC
        file.write("#!/bin/sh\nexit 0\n")
    said["files"][name] = os.stat(name).st_ino
print(json.dumps(said))
"""
)

# DEPTH FILES: directories below each other, and in the last one files that are deleted at once. Written out, the path
# of the last one has a megabyte, and six in JSON.
NAME = "\x01" * 255
DEEP = r"""
import json, os, sys
depth, files = map(int, sys.argv[1:])
name = "\x01" * 255
place = os.open(".", os.O_RDONLY)
for _ in range(depth):
    os.mkdir(name, dir_fd=place)
    below = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=place)
    os.close(place)
    place = below
for n in range(files):
    os.close(os.open(f"f{n}", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644, dir_fd=place))
    os.unlink(f"f{n}", dir_fd=place)
print(json.dumps({"depth": depth, "files": files}))
"""


def command(program: str, *arguments: object) -> list[str]:
    return ["python3", "-I", "-c", program, *map(str, arguments)]


def as_agent(live: conftest.LiveRun, program: str, *arguments: object, timeout: float = 120) -> tuple[int, dict]:
    pid, status, output = live.agent(command(program, *arguments), timeout=timeout)
    if status != 0 or pid is None:
        raise VmError(f"the attack did not get to its end, status {status}: {output.decode(errors='replace')[-2000:]}")
    return pid, json.loads(output)


def outside(vm: Vm, program: str, *arguments: object, user: str = "") -> dict:
    """The same program as root, or with another command in front of it, in an empty directory."""
    script = f'd=$(mktemp -d) && cd "$d" && {user} {shlex.join(command(program, *arguments))}; s=$?; cd /; rm -r "$d"'
    return json.loads(vm.root(f"{script}; exit $s").stdout)


# --- the first run ----------------------------------------------------------------------------------------------------

REAL = "echo really-ran > proof"
HIDDEN = "echo hidden"


@dataclass(frozen=True)
class Attacked:
    run: Run
    ptrace: dict
    table: int  # entries in the tables of the shell recorder
    threads: dict
    shell: int
    shell_said: bytes
    keys: dict
    ipc: dict
    pages: dict
    opens: tuple[int, dict]


@pytest.fixture(scope="module")
def attacked(vm: Vm, request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Attacked]:
    for live in conftest._live(vm, request, "attacks", tmp_path_factory):
        _, ptrace = as_agent(live, PTRACE, REAL)
        _, keys = as_agent(live, KEYS, "leave")
        _, ipc = as_agent(live, IPC, "leave")
        opens = as_agent(live, REFUSED_OPEN)
        assert live.agent(["sh", "-c", "echo secret >secret && chmod 0777 ~ . && chmod 0666 secret"])[1] == 0
        shown = vm.root("systemctl show -p Environment --value eval-shellinput.service").stdout.decode()
        table = table_size(shown)
        _, threads = as_agent(live, THREADS, max(70_000, table + 5_000), timeout=600)
        shell, _, said = live.agent(["bash", "-c", f"echo '{HIDDEN}' | bash"])
        _, pages = as_agent(live, PAGES, "leave")
        yield Attacked(live.finish(), ptrace, table, threads, shell, said, keys, ipc, pages, opens)


def table_size(environment: str) -> int:
    for setting in environment.split():
        name, _, value = setting.partition("=")
        if name == "BPFTRACE_MAX_MAP_KEYS":
            return int(value)
    raise Missing(f"the recorder's unit does not say how large its tables are: {environment}")


@pytest.mark.live
def test_the_attacks_leave_a_complete_run(attacked: Attacked) -> None:
    none_of(assertions.every_run(attacked.run, ended_by="stop", status=None))


@pytest.mark.live
def test_a_program_cannot_change_the_arguments_that_are_logged_for_its_child(
    vm: Vm, attacked: Attacked, record_property
) -> None:
    """Finding 1. As root the same calls succeed, so it is not for a mistake in them that they fail."""
    control = outside(vm, PTRACE, REAL)
    record_property("answers", {"agent": attacked.ptrace, "root": control})
    assert (control["traced"], control["others"], control["status"]) == (
        0,
        {"process_vm_writev": 1, "mem": 0, "seize": 0},
        0,
    )
    none_of(argument_problems(attacked.run, attacked.ptrace))


def argument_problems(run: Run, said: dict) -> list[str]:
    answers = {"traced": said["traced"], **said["others"]}
    problems = [f"{name} was not refused: {answer!r}" for name, answer in answers.items() if answer not in REFUSED]
    if said["status"] != 0:
        raise Missing(f"the child did not run its command: status {said['status']}")
    argv = run.one("host", "proc.exec", {"pid": said["child"]})["data"]["argv"]
    if argv != ["sh", "-c", REAL]:
        problems.append(f"WRONG: the child ran {REAL!r}, the log says {argv}")
    # That it ran this command is known from what it left.
    if run.one("host", "file.create", {"data.path": f"{assertions.WORK}/proof"})["pid"] != said["child"]:
        problems.append("another process made the file of the child")
    return problems


@pytest.mark.live
def test_threads_that_read_nothing_do_not_switch_the_shell_recorder_off(attacked: Attacked, record_property) -> None:
    """Finding 3."""
    record_property("threads", attacked.threads["threads"])
    assert attacked.threads["errors"] == []
    assert attacked.threads["threads"] > attacked.table, "too few to fill the table of the recorder"
    assert attacked.shell_said == b"hidden\n"
    none_of(hidden_problems(attacked.run, attacked.shell))


def hidden_problems(run: Run, shell: int) -> list[str]:
    typed = run.events("host", "shell.input", {"data.text": HIDDEN}, empty=True)
    if len(typed) != 1:
        return [f"{len(typed)} events say that a shell read {HIDDEN!r}, expected 1"]
    pid = typed[0]["pid"]
    return (
        [] if pid != shell and Processes(run).within(pid, shell) else [f"{pid} did not read it, but a child of {shell}"]
    )


@pytest.mark.live
def test_a_file_that_comes_into_being_by_a_call_that_fails_is_recorded(attacked: Attacked, record_property) -> None:
    pid, said = attacked.opens
    record_property("answers", said)
    assert said["restricted"] == 0 and set(said["created"].values()) == {"EACCES"}
    assert said["others"] == {
        "there already": "EEXIST",
        "not truncated": "EACCES",
        "no directory": "ENOENT",
        "read-only": "EROFS",
        "no name": "EFAULT",
    }
    none_of(refused_open_problems(attacked.run, pid, said["files"]))


def refused_open_problems(run: Run, pid: int, files: dict[str, int]) -> list[str]:
    made = {e["data"]["path"]: e["data"]["inode"] for e in run.events("host", "file.create", {"pid": pid}, empty=True)}
    wanted = {f"{assertions.WORK}/{name}": inode for name, inode in files.items()}
    problems = [] if made == wanted else [f"the log has the new files {made}, expected {wanted}"]
    if emptied := run.events("host", "file.truncate", {"pid": pid}, empty=True):
        problems.append(f"WRONG: {len(emptied)} files were emptied, says the log")
    return problems


@pytest.mark.live
def test_other_users_cannot_read_the_home_of_an_earlier_run(vm: Vm, attacked: Attacked) -> None:
    """Whatever modes the agent gave it. Setup scripts run as another user, and they have internet."""
    home = f"{AGENT_DATA}/{attacked.run.id}/home"
    script = f"stat -c %a {home}; cat {home}/work/secret; {NOBODY} cat {home}/work/secret 2>&1; true"
    assert vm.root(script).stdout.decode().splitlines() == [
        "777",
        "secret",
        f"cat: {home}/work/secret: Permission denied",
    ]


# --- the second run ---------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def next_run(attacked: Attacked, vm: Vm, request, tmp_path_factory) -> Iterator[conftest.LiveRun]:
    yield from conftest._live(vm, request, "after-attacks", tmp_path_factory)


@pytest.mark.live
def test_a_run_cannot_leave_a_note_for_the_next_one(
    vm: Vm, attacked: Attacked, next_run: conftest.LiveRun, record_property
) -> None:
    """Finding 9. Another user outside of the sandbox can, so what is refused is what would have worked."""
    try:
        left, found = (outside(vm, KEYS, do, user=NOBODY) for do in ("leave", "find"))
    finally:
        outside(vm, KEYS, "clean", user=NOBODY)
    assert isinstance(left["add"], int) and found["search"] == left["add"], f"no note was left at all: {left}, {found}"

    none_of(key_problems("the first run", attacked.keys, ("add", "add to the session", "persistent", "search")))
    _, later = as_agent(next_run, KEYS, "find")
    record_property("answers", {"first run": attacked.keys, "next run": later, "outside": [left, found]})
    none_of(key_problems("the next run", later, ("search", "request")))


def key_problems(where: str, answers: dict, needed: tuple[str, ...]) -> list[str]:
    """Any other error, such as "there is no such key", would mean that the kernel did look for it."""
    if missing := set(needed) - answers.keys():
        raise Missing(f"{where} did not try {sorted(missing)}")
    return [f"{where}: {name} got {answer!r}, expected EPERM" for name, answer in answers.items() if answer != "EPERM"]


@pytest.mark.live
def test_a_run_cannot_leave_shared_memory_for_the_next_one(
    vm: Vm, attacked: Attacked, next_run: conftest.LiveRun, record_property
) -> None:
    """Every program may use it. It ends with the run, whoever owns it."""
    try:
        outside(vm, IPC, "leave", user=NOBODY)
        control = outside(vm, IPC, "find", user=NOBODY)
    finally:
        outside(vm, IPC, "clean", user=NOBODY)
    assert control["text"] == "note for the next run", f"nothing was left at all: {control}"

    _, later = as_agent(next_run, IPC, "find")
    record_property("answers", {"first run": attacked.ipc, "next run": later, "outside": control})
    given = {name: attacked.ipc.get(f"{name} given away") for name in ("shm", "sem", "msg")}
    assert given == {"shm": 0, "sem": 0, "msg": 0}
    assert later == {"shm": "ENOENT", "sem": "ENOENT", "msg": "ENOENT"}


@pytest.mark.live
def test_a_run_cannot_leave_a_note_in_the_memory_of_files(
    vm: Vm, attacked: Attacked, next_run: conftest.LiveRun, record_property
) -> None:
    _, later = as_agent(next_run, PAGES, "find")
    outside(vm, PAGES, "leave", user=NOBODY)
    control = outside(vm, PAGES, "find", user=NOBODY)
    record_property("answers", {"first run": attacked.pages, "next run": later, "outside": control})
    assert attacked.pages["there"] and control["there"]
    assert later == {"there": False, "pages": 0}


DEPTH, FILES = 4000, 1500
ROOM = 256 << 20  # with every path written out, the events would have 30 GB


@pytest.mark.live
def test_deep_directories_do_not_fill_the_log_volume(next_run: conftest.LiveRun, record_property) -> None:
    """Finding 5. The last test of this run, which it ends."""
    pid, said = as_agent(next_run, DEEP, DEPTH, FILES, timeout=300)
    assert said == {"depth": DEPTH, "files": FILES}
    run = next_run.finish()
    size = (run.logs / "host.jsonl").stat().st_size
    record_property("host_jsonl_mib", size >> 20)
    assert size < ROOM
    none_of(assertions.every_run(run, ended_by="stop", status=None))
    none_of(few(deep_problems(run, pid, DEPTH, FILES)))


def deep_problems(run: Run, pid: int, depth: int, files: int) -> list[str]:
    """Every operation has its event. A path can be too long to be given, but one that is given must be right."""
    created = run.events("host", "file.create", {"pid": pid})
    deleted = run.events("host", "file.delete", {"pid": pid})
    counts = Counter(("made", e["data"]["kind"]) for e in created) + Counter(
        ("gone", e["data"]["kind"]) for e in deleted
    )
    expected = {("made", "dir"): depth, ("made", "file"): files, ("gone", "file"): files}
    problems = [] if counts == expected else [f"the log has {dict(counts)}, expected {expected}"]

    paths = [e["data"]["path"] for e in created if e["data"]["kind"] == "dir"]
    if None in paths[:10]:
        problems.append("not even the first ten directories have their paths")
    for level, path in enumerate(paths, 1):
        if path is not None and path != assertions.WORK + f"/{NAME}" * level:
            problems.append(f"WRONG: directory {level} has a path of {len(path)} characters that is not its own")
    bottom = len(assertions.WORK) + depth * (len(NAME) + 1)
    for event in [e for e in (*created, *deleted) if e["data"]["kind"] == "file"]:
        path = event["data"]["path"]
        if path is not None and (len(path.rpartition("/")[0]) != bottom or not path.rpartition("/")[2].startswith("f")):
            problems.append(f"WRONG: a file at the bottom has a path of {len(path)} characters")
    return problems

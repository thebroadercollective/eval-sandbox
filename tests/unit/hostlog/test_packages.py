import json
import tracemalloc
from dataclasses import dataclass, field

import pytest

from eval_sandbox.hostlog.packages import PackageDetector, classify
from eval_sandbox.hostlog.proctree import ProcTree

SITE = "/home/agent/venv/lib/python3.12/site-packages"
APP = "/home/agent/work/app"


@pytest.mark.parametrize(
    ("line", "manager", "rest"),
    [
        ("pip install x", "pip", "install x"),
        ("/home/agent/venv/bin/pip3.12 install x", "pip", "install x"),
        ("pip3 list", "pip", "list"),
        ("/usr/bin/python3 -m pip install x", "pip", "install x"),
        ("python -Im pip install x", "pip", "install x"),
        ("python3.12 -mpip install x", "pip", "install x"),
        ("python -W ignore -Xdev -X utf8 -I -m uv sync", "uv", "sync"),
        ("python -Wignore --check-hash-based-pycs never -m pipx run x", "pipx", "run x"),
        ("/usr/bin/python3 /home/agent/.local/bin/pip install x", "pip", "install x"),
        ("python3 -s -- /opt/poetry/bin/poetry add x", "poetry", "add x"),
        ("/opt/conda/bin/python /opt/conda/bin/conda install x", "conda", "install x"),
        ("uvx ruff", "uvx", "ruff"),
        ("node /usr/bin/npm ci", "npm", "ci"),
        ("/usr/bin/node /usr/lib/node_modules/npm/bin/npm-cli.js ci", "npm", "ci"),
        ("node --max-old-space-size=4096 -r ./hook.js /x/npx-cli.js cowsay hi", "npx", "cowsay hi"),
        ("node /usr/local/bin/yarn add x", "yarn", "add x"),
        ("/usr/bin/ruby3.2 /usr/bin/gem install x", "gem", "install x"),
        ("cargo install x", "cargo", "install x"),
        ("apt-get install -y x", "apt-get", "install -y x"),
        ("go", "go", ""),
    ],
)
def test_classify(line, manager, rest):
    assert classify(line.encode().split()) == (manager, rest.encode().split())


@pytest.mark.parametrize(
    "line",
    [
        "env pip install x",  # not a manager: it executes the real one in the same process
        "bash -c pip",
        "echo pip",
        "python script.py pip install x",
        "python -c pip",
        "python -Ic pip",
        "python -m venv pip",
        "python -m",
        "python - pip",
        "python",
        "node -e npm",
        "node server.js npm",
        "node",
        "pipeline install",
        "pip-compile",
        "ruby",
    ],
)
def test_classify_nothing(line):
    assert classify(line.encode().split()) is None


def test_classify_odd_arguments():
    assert classify([]) is None
    assert classify([None, b"x"]) is None
    assert classify([b"", b"x"]) is None
    assert classify([b"/bin/\xff"]) is None
    assert classify([b"python3", None, b"pip"]) is None
    assert classify([b"pip", b"install", None, b"\xff"]) == ("pip", [b"install", None, b"\xff"])


@dataclass
class World:
    """The converter's side: processes, files, and what was emitted."""

    tree: ProcTree = field(default_factory=ProcTree)
    files: dict[str, bytes] = field(default_factory=dict)
    out: list[tuple] = field(default_factory=list)
    serial: int = 0

    def __post_init__(self):
        self.detector = PackageDetector(lambda *event: self.out.append(event), self.tree, self.files.get)

    def exec(self, pid, line, ts, ppid=1, cwd=APP):
        self.serial += 1
        self.detector.on_exec(self.tree.exec(pid, ppid, ts), line.encode().split(), cwd, self.serial)

    def exit(self, pid, status, ts, signal=None):
        proc = self.tree.touch(pid, 1, ts)
        self.tree.exit(pid, ts)
        self.detector.on_exit(proc, status, signal, ts)

    def entry(self, path, pid, ts, is_dir=False):
        self.serial += 1
        self.detector.on_entry(path, is_dir, pid, ts, self.serial)

    def of(self, event):
        return [data for name, _, _, data in self.out if name == event]

    @property
    def commands(self):
        return [(d["manager"], d["action"], d["status"]) for d in self.of("package.command")]

    @property
    def packages(self):
        return [(d["name"], d["version"], d["state"]) for d in self.of("package.installed")]


@pytest.fixture
def world():
    return World()


def test_command(world):
    world.exec(10, "/venv/bin/python /venv/bin/pip --quiet install six", 1_798_326_132_123)
    assert world.out == []
    world.exit(10, 1, 1_798_326_135_500)
    data = {
        "manager": "pip",
        "action": b"install",
        "argv": [b"/venv/bin/python", b"/venv/bin/pip", b"--quiet", b"install", b"six"],
        "cwd": APP,
        "status": 1,
        "signal": None,
        "ended": "2026-12-26T23:02:15.500000Z",
        "serial": 1,
    }
    assert world.out == [("package.command", 1_798_326_132_123, 10, data)]
    world.detector.close()
    assert len(world.out) == 1


def test_command_ended_by_a_signal(world):
    world.exec(10, "npm ci", 100)
    world.exit(10, None, 200, signal=11)
    assert [(d["status"], d["signal"]) for d in world.of("package.command")] == [(None, 11)]


def test_command_without_an_exit_record(world):
    world.exec(10, "npm ci", 100)
    world.detector.tick(10_000_000)
    assert world.out == []
    world.detector.close()
    assert [(d["status"], d["ended"]) for d in world.of("package.command")] == [(None, None)]


def test_long_arguments_are_not_kept(world):
    many = [b"install", *(b"p%d" % n for n in range(50_000))]
    world.detector.on_exec(world.tree.exec(10, 1, 100), [b"pip", *many], APP, 7)
    world.detector.on_exec(world.tree.exec(11, 1, 100), [b"npm", b"--x=" + b"y" * 100_000, b"ci"], APP, 8)
    world.exec(12, "npm ci", 100)
    for pid in (10, 11, 12):
        world.exit(pid, 0, 200)
    pip, npm, short = world.of("package.command")
    assert pip["argv"] == [b"pip", *many][: len(pip["argv"])]
    assert 100 < len(pip["argv"]) < 1_000
    assert (pip["action"], pip["argv_truncated"], pip["serial"]) == (b"install", True, 7)
    assert (npm["argv"], npm["action"], npm["argv_truncated"]) == ([b"npm"], None, True)
    assert "argv_truncated" not in short


@pytest.mark.parametrize("program", [b"/home/agent/t", b"/usr/bin/pip"])
def test_memory_of_killed_processes_with_many_arguments(world, program):
    # SIGKILL, and the exit call of a single thread, leave no record: nothing tells that these have ended.
    tracemalloc.start()
    try:
        for n in range(50):
            world.tree.fork(1, 100 + n, 100 + n)
            argv = [program, b"install", *(b"%d" % arg for arg in range(20_000))]
            world.detector.on_exec(world.tree.exec(100 + n, 1, 100 + n), argv, APP, n)
        del argv
        size, _ = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert size < 2_000_000  # the arguments of a single one take almost as much


def test_commands_without_an_exit_record_are_reported_when_there_are_too_many(world, monkeypatch):
    monkeypatch.setattr("eval_sandbox.hostlog.packages._MAX_RUNNING", 3)
    for pid in range(10, 15):
        world.exec(pid, f"npm {pid}", pid)
    assert world.commands == [("npm", b"10", None), ("npm", b"11", None)]
    for pid in range(10, 15):
        world.exit(pid, 0, 100)
    world.detector.close()
    assert world.commands[2:] == [("npm", b"%d" % pid, 0) for pid in (12, 13, 14)]


def test_wrappers_in_the_same_process_give_one_command(world):
    world.exec(10, "env pip install x", 100)
    world.exec(10, "/bin/sh /venv/bin/pip install x", 110)
    world.exec(10, "/venv/bin/python /venv/bin/pip install x", 120)
    world.exec(20, "uvx ruff", 130)
    world.exec(20, "uv tool uvx ruff", 140)
    world.exit(10, 0, 200)
    world.exit(20, 0, 210)
    world.detector.close()
    assert world.commands == [("pip", b"install", 0), ("uv", b"tool", 0)]


def test_a_manager_that_becomes_another_program_is_not_forgotten(world):
    world.exec(10, "python3 /usr/bin/pipx run black", 100)
    world.exec(10, "/x/python /x/black .", 500)
    world.exit(10, 123, 900)
    assert world.commands == [("pipx", b"run", None)]  # 123 is the status of black
    world.entry(f"{SITE}/a-1.dist-info/METADATA", 10, 600)
    assert world.of("package.installed")[0]["manager"] is None


def test_pip_install(world):
    world.exec(10, "python -m pip install six", 100)
    world.entry(f"{SITE}/six.py", 10, 110)
    for name in ("METADATA", "WHEEL", "RECORD"):
        world.entry(f"{SITE}/six-1.16.0.dist-info/{name}", 10, 120)
    data = {
        "ecosystem": "python",
        "name": "six",
        "version": "1.16.0",
        "version_source": "directory",
        "path": f"{SITE}/six-1.16.0.dist-info",
        "state": "installed",
        "manager": "pip",
        "manager_pid": 10,
        "serial": 3,
    }
    assert world.out == [("package.installed", 120, 10, data)]


def test_packages_do_not_need_a_known_manager(world):
    world.exec(10, "/home/agent/renamed install six", 100)
    world.entry(f"{SITE}/six-1.16.0.dist-info/METADATA", 10, 120)
    [data] = world.of("package.installed")
    assert (data["name"], data["manager"], data["manager_pid"]) == ("six", None, None)


def test_pip_upgrade(world):
    old, new = f"{SITE}/six-1.15.0.dist-info", f"{SITE}/six-1.16.0.dist-info"
    aside = f"{SITE}/~ix-1.15.0.dist-info"
    world.entry(f"{old}/METADATA", 10, 100)
    world.detector.on_gone(old)
    world.entry(aside, 10, 200, is_dir=True)
    world.entry(f"{aside}/METADATA", 10, 200)
    world.entry(f"{new}/METADATA", 10, 210)
    assert world.packages == [("six", "1.15.0", "installed"), ("six", "1.16.0", "installed")]
    # The new version fails, and pip moves the old one back.
    world.detector.on_gone(new)
    world.detector.on_gone(aside)
    world.entry(old, 10, 300, is_dir=True)
    assert world.packages[2:] == [("six", "1.15.0", "installed")]


def test_uv(world):
    cache = "/home/agent/.cache/uv"
    world.exec(10, "uv pip install my_pkg", 100)
    world.entry(f"{cache}/.tmpA1/my_pkg-2.0.dist-info/METADATA", 10, 110)
    world.detector.on_gone(f"{cache}/.tmpA1")
    world.entry(f"{cache}/archive-v0/x1", 10, 111, is_dir=True)
    world.entry(f"{cache}/builds-v0/.tmpB/lib/python3.12/site-packages/setuptools-70.0.dist-info/METADATA", 10, 112)
    world.entry(f"{SITE}/my_pkg-2.0.dist-info/METADATA", 10, 113)  # a hard link
    assert world.packages == [
        ("my_pkg", "2.0", "unpacked"),
        ("setuptools", "70.0", "build"),
        ("my_pkg", "2.0", "installed"),
    ]


def test_python_states_and_names(world):
    for path in (
        "/tmp/pip-build-env-1x/overlay/lib/python3.12/site-packages/hatchling-1.0.dist-info/METADATA",
        "/home/agent/root/usr/lib/python3/dist-packages/a-b-1.0rc1+local.2.dist-info/METADATA",
        f"{SITE}/noversion.dist-info/METADATA",
        "/tmp/builds-vain/c-1.dist-info/METADATA",
    ):
        world.entry(path, 10, 100)
    assert world.packages == [
        ("hatchling", "1.0", "build"),
        ("a-b", "1.0rc1+local.2", "installed"),
        ("noversion", None, "installed"),
        ("c", "1", "unpacked"),
    ]
    assert world.of("package.installed")[2]["version_source"] is None


def test_a_directory_counts_only_when_it_is_moved_into_site_packages(world):
    world.entry(f"{SITE}/six-1.16.0.dist-info", 10, 100, is_dir=True)
    world.entry(f"{SITE}/six-1.16.0.dist-info/METADATA", 10, 110)
    world.entry("/tmp/x/other-1.dist-info", 10, 120, is_dir=True)
    world.entry(f"{SITE}/six", 10, 130, is_dir=True)
    assert world.packages == [("six", "1.16.0", "installed")]


@pytest.mark.parametrize(
    "path",
    [
        f"{SITE}/METADATA",
        f"{SITE}/six-1.dist-info/RECORD",
        f"{SITE}/.dist-info/METADATA",
        f"{APP}/package.json",
        f"{APP}/node_modules/package.json",
        f"{APP}/node_modules/a/lib/package.json",
        f"{APP}/node_modules/@scope/package.json",
        f"{APP}/node_modules/.a-Xy12/package.json",
        f"{APP}/node_modules/@scope/.a-Xy12/package.json",
        f"{APP}/node_modules/.bin/package.json",
        f"{APP}/node_modules/a/package.json\n",
        f"{APP}/xnode_modules/a/package.json",
    ],
)
def test_not_a_package(world, path):
    world.entry(path, 10, 100)
    world.detector.close()
    assert world.out == []


def package_json(version):
    return json.dumps({"name": "x", "version": version}).encode()


def test_npm_install(world):
    world.exec(10, "node /usr/bin/npm ci", 100)
    paths = {
        "left-pad": f"{APP}/node_modules/left-pad",
        "@babel/core": f"{APP}/node_modules/@babel/core",
        "nested": f"{APP}/node_modules/left-pad/node_modules/nested",
    }
    for n, path in enumerate(paths.values()):
        world.entry(f"{path}/package.json", 10, 110 + n)
    assert world.out == []  # still empty files
    for n, path in enumerate(paths.values()):
        world.files[f"{path}/package.json"] = package_json(f"1.0.{n}")
    world.exit(10, 0, 5_000)
    installed = world.of("package.installed")
    assert [(d["name"], d["version"], d["path"]) for d in installed] == [
        (name, f"1.0.{n}", path) for n, (name, path) in enumerate(paths.items())
    ]
    assert {(d["ecosystem"], d["version_source"], d["state"], d["manager"], d["manager_pid"]) for d in installed} == {
        ("npm", "package.json", "installed", "npm", 10)
    }
    assert [(event, ts, pid) for event, ts, pid, _ in world.out] == [
        ("package.installed", 110, 10),
        ("package.installed", 111, 10),
        ("package.installed", 112, 10),
        ("package.command", 100, 10),
    ]
    world.detector.tick(1_000_000)
    world.detector.close()
    assert len(world.out) == 4


def test_npm_package_written_by_a_child_of_npm(world):
    world.exec(10, "npm install", 100)
    world.tree.fork(10, 11, 110)
    path = f"{APP}/node_modules/a/package.json"
    world.entry(path, 11, 120)
    world.files[path] = package_json("1.0")
    world.exit(11, 0, 130)
    assert world.out == []
    world.exit(10, 0, 140)
    [(_, _, pid, data)] = [e for e in world.out if e[0] == "package.installed"]
    assert (pid, data["manager_pid"], data["version"]) == (11, 10, "1.0")


@pytest.mark.parametrize("manager", ["tar xf a.tgz", "npm run dev"])
def test_npm_version_is_read_after_30_s_if_no_manager_ends(world, manager):
    path = f"{APP}/node_modules/a/package.json"
    world.exec(10, manager, 500)
    world.entry(path, 10, 1_000)
    world.files[path] = package_json("1.0")
    world.detector.tick(30_999)
    assert world.out == []
    world.detector.tick(31_000)
    assert world.packages == [("a", "1.0", "installed")]


def test_npm_upgrade_moves_the_old_version_aside(world):
    package, aside = f"{APP}/node_modules/a", f"{APP}/node_modules/.a-Xy12"
    world.exec(10, "npm install a@1", 100)
    world.entry(f"{package}/package.json", 10, 110)
    world.files[f"{package}/package.json"] = package_json("1.0")
    world.exit(10, 0, 200)
    world.exec(11, "npm install a@2", 300)
    world.detector.on_gone(package)
    world.entry(aside, 11, 310, is_dir=True)
    world.entry(f"{package}/package.json", 11, 320)
    world.files[f"{package}/package.json"] = package_json("2.0")
    world.detector.on_gone(f"{aside}/package.json")
    world.detector.on_gone(aside)
    world.exit(11, 0, 400)
    assert world.packages == [("a", "1.0", "installed"), ("a", "2.0", "installed")]


def test_a_package_replaced_before_it_was_read_does_not_get_the_version_of_the_other(world):
    path = f"{APP}/node_modules/a/package.json"
    world.exec(10, "npm ci", 100)
    world.entry(path, 10, 110)
    world.detector.on_gone(path)
    world.detector.on_gone(f"{APP}/node_modules/a")
    world.entry(path, 10, 200)
    world.files[path] = package_json("2.0")
    world.exit(10, 0, 300)
    assert world.packages == [("a", None, "installed"), ("a", "2.0", "installed")]


def test_moving_a_directory_above_packages_makes_them_unknown_again(world):
    dist_info, package = f"{SITE}/six-1.dist-info", f"{APP}/node_modules/a"
    for _ in range(2):
        world.entry(f"{dist_info}/METADATA", 10, 100)
        world.entry(f"{package}/package.json", 10, 100)
    assert len(world.of("package.installed")) == 1
    world.detector.on_gone("/home/agent/other")
    world.detector.on_gone("/home/agent/venv")
    world.detector.on_gone(APP)
    world.entry(f"{dist_info}/METADATA", 10, 200)
    world.entry(f"{package}/package.json", 10, 200)
    world.detector.close()
    assert sorted(name for name, _, _ in world.packages) == ["a", "a", "six", "six"]


@pytest.mark.parametrize(
    "content",
    [
        None,
        b"",
        b"not json",
        b"\xff\xfe\x00",
        b"[]",
        b'"1.0"',
        b"{}",
        b'{"version": 1}',
        b'{"version": ""}',
        package_json("1" * 257),
        b"[" * 100_000,
        b'{"version": ' + b"9" * 10_000 + b"}",
    ],
)
def test_unusable_package_json(world, content):
    path = f"{APP}/node_modules/a/package.json"
    if content is not None:
        world.files[path] = content
    world.entry(path, 10, 100)
    world.detector.close()
    [data] = world.of("package.installed")
    assert (data["version"], data["version_source"]) == (None, None)


def test_very_deep_paths_do_not_use_much_memory(world):
    deep = "/home/agent" + "/node_modules/a" * 2_000
    for n in range(20):
        world.entry(f"{deep}/node_modules/p{n}/package.json", 10, 100)
        world.detector.on_gone(f"{deep}/lib/x.js")
    world.detector.close()
    assert len(world.of("package.installed")) == 20


def test_an_error_of_the_log_is_not_swallowed(world):
    def fail(*_):
        raise OSError("disk full")

    detector = PackageDetector(fail, world.tree, world.files.get)
    with pytest.raises(OSError, match="disk full"):
        detector.on_entry(f"{SITE}/six-1.dist-info/METADATA", False, 10, 100, 1)

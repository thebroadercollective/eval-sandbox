# SPDX-License-Identifier: Apache-2.0
"""tests/proxmox/eval-site, with stand-ins for the commands of Proxmox. It is root there, so what it refuses matters."""

import io
import subprocess
import tarfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "proxmox/eval-site"
OURS = "arch: amd64\nnet0: name=eth0,bridge=vmbr9,hwaddr=02:00:00:00:00:01,ip=10.66.0.10/24,type=veth\n"
CONTAINERS = {
    "9100": OURS,
    "9101": OURS.replace("vmbr9", "vmbr0"),  # somebody else's
    "9102": OURS.replace("vmbr9", "vmbr90"),
    "9103": OURS.replace("net0", "net1").replace("arch: amd64", "description: net0: name=eth0,bridge=vmbr9"),
    "107": OURS,
    "210": OURS,
}
STUB = """#!/bin/bash
printf '%s|' "$(basename "$0")" "$@" >> {log}
echo >> {log}
case "$1" in
config) cat "{configs}/$2" 2>/dev/null ;;
list) printf '%s\\n' 'VMID Status Name' '107 running a' '9099 running b' '9100 running c' '9119 stopped d' \\
    '9120 running e' ;;
exec) shift 3; "$@" ;;
esac
"""


@pytest.fixture
def host(tmp_path):
    """Runs one command line. Returns the result, and what was started besides looking at a container."""
    log, configs, stubs, files = (tmp_path / name for name in ("log", "configs", "stubs", "files"))
    for directory in (configs, stubs, files):
        directory.mkdir()
    for number, text in CONTAINERS.items():
        (configs / number).write_text(text)
    for name in ("pct", "qm"):
        (stubs / name).write_text(STUB.format(log=log, configs=configs))
        (stubs / name).chmod(0o755)
    (files / "create-site.sh").write_text(
        f'printf "%s|" create "${{@:1:9}}" >> {log}; echo >> {log}; cd "${{10}}" && find . -type f && cat; exit 7\n'
    )
    script = tmp_path / "eval-site"
    text = SCRIPT.read_text()
    assert text.count("export PATH=/usr/sbin:") == 1
    script.write_text(text.replace("export PATH=/usr/sbin:", f"export PATH={stubs}:/usr/sbin:"))

    def run(line, data=b"", vm=("107",)):
        log.write_text("")
        env = {"SSH_ORIGINAL_COMMAND": line, "EVAL_SITE_FILES": str(files)}
        result = subprocess.run(["bash", script, *vm], input=data, capture_output=True, env=env, timeout=20)
        started = [entry.rstrip("|") for entry in log.read_text().splitlines() if not entry.startswith("pct|config|")]
        return result, started

    return run


def test_what_it_does(host):
    assert host("start 9100")[1] == ["pct|start|9100"]
    assert host("stop 9100")[1] == ["pct|stop|9100"]
    assert host("destroy 9100")[1] == ["pct|stop|9100", "pct|destroy|9100"]
    assert host("card")[1] == ["qm|set|107|--net1|virtio=02:66:00:00:00:02,bridge=vmbr9"]
    listed, _ = host("list")
    assert listed.stdout.decode().split("\n") == ["VMID Status Name", "9100 running c", "9119 stopped d", ""]


def test_exec_gives_the_line_to_the_shell_in_the_container(host):
    result, started = host("exec 9100 printf '%s\\n' \"a  b\"; cat | tr a-z A-Z; exit 5", b"text")
    assert (result.returncode, result.stdout) == (5, b"a  b\nTEXT")
    assert started == ["pct|exec|9100|--|sh|-c|printf '%s\\n' \"a  b\"; cat | tr a-z A-Z; exit 5"]


def test_create(host, tmp_path):
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        entry = tarfile.TarInfo("*.example.org/index.html")
        entry.size = 2
        tar.addfile(entry, io.BytesIO(b"hi"))
    result, started = host("create 9105 docs 10.66.0.15", archive.getvalue())
    assert started == ["create|--vmid|9105|--name|docs|--bridge|vmbr9|--ip|10.66.0.15/24|--content"]
    assert (result.returncode, result.stdout) == (7, b"./*.example.org/index.html\n")
    assert not list(Path("/tmp").glob("eval-site.*"))


@pytest.mark.parametrize(
    "line",
    [
        "",
        "bash",
        "list; id",
        "start",
        *(f"{verb} {number}" for verb in ("start", "stop", "destroy") for number in ("107", "210", "9099", "9120")),
        *(f"exec {number} id" for number in ("107", "210", "9101", "9102", "9103", "9104")),
        "destroy 9101",
        "destroy 09100",
        "destroy 9100x",
        "destroy $(echo 9100)",
        "exec 9100",
        "exec 9100 id\nid",
        "create 107 docs 10.66.0.15",
        "create 9105 docs",
        "create 9105 docs 10.66.0.15 more",
        "create 9105 docs 192.0.2.15",
        "create 9105 docs 10.66.0.15/8",
        "card 210\nid",
    ],
)
def test_everything_else_is_refused(host, line):
    result, started = host(line)
    assert result.returncode == 1 and result.stderr.startswith(b"eval-site: ") and started == []


@pytest.mark.parametrize("vm", [(), ("",), ("107 --delete net0",), ("0",)])
def test_the_forced_command_must_name_the_vm(host, vm):
    result, started = host("card", vm=vm)
    assert result.returncode == 1 and started == []

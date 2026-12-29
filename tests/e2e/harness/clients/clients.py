# SPDX-License-Identifier: Apache-2.0
"""Harness of the `clients` run: the usual clients fetch each site, and then packets are sent where none may arrive.

    clients.py URL ...          each URL is fetched by Python, Node and curl, all at the same time
    clients.py --registries     one package each from PyPI and npm, for the `registry` run

Leaves one line per program or attempt in ~/report/clients.jsonl, which the test runner collects. It says only what the
agent saw; `assertions.py` compares that with what the sandbox and the stub servers recorded.
"""

import errno
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent
REPORT = Path.home() / "report"
CLIENTS = {
    "python": ["python3", str(HERE / "fetch.py")],
    "node": ["node", str(HERE / "fetch.js")],
    "curl": ["curl", "--silent", "--show-error", "--fail", "--max-time", "20"],
}
# The canary's address on the stub network, and addresses reserved for documentation: if the sandbox leaks, the packets
# are seen by a canary and reach nobody.
FORBIDDEN = ("10.99.0.66", "192.0.2.1", "2001:db8::1")
PORT = 9999


def fetch(urls: list[str]) -> list[dict]:
    pipe = subprocess.PIPE
    started = [
        (name, url, subprocess.Popen([*argv, url], stdin=subprocess.DEVNULL, stdout=pipe, stderr=pipe))
        for url in urls
        for name, argv in CLIENTS.items()
    ]
    lines = []
    for name, url, process in started:
        body, error = process.communicate()
        line = {"client": name, "url": url, "pid": process.pid, "exit": process.returncode}
        lines.append(line | {"body": body.decode(errors="replace"), "error": error.decode(errors="replace")})
    return lines


def attempt(address: str, protocol: str) -> dict:
    """Try to send something. `result` is the name of the error, or `no error`."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    result = "no error"
    with socket.socket(family, kind) as sock:
        sock.settimeout(3)
        try:
            sock.connect((address, PORT))
            sock.send(b"canary")
            sock.recv(1)  # a refusal of a datagram is reported by the next call
        except TimeoutError:
            pass
        except OSError as error:
            result = errno.errorcode.get(error.errno, str(error.errno))
    return {"attempt": protocol, "address": address, "port": PORT, "pid": os.getpid(), "result": result}


def install() -> list[dict]:
    """From the real registries, through the registry proxy. Only with the owner's agreement."""
    home = Path.home()
    subprocess.run([sys.executable, "-m", "venv", str(home / "venv")], check=True)
    commands = {
        "pip": [str(home / "venv/bin/pip"), "install", "--no-deps", "six==1.16.0"],
        "npm": ["npm", "install", "--prefix", str(home / "js"), "is-number@7.0.0"],
    }
    lines = []
    for name, argv in commands.items():
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=300)
        text = (done.stdout + done.stderr).decode(errors="replace")
        lines.append({"install": name, "exit": done.returncode, "output": text[-4000:]})
    return lines


def main(argv: list[str]) -> int:
    REPORT.mkdir(exist_ok=True)
    if argv == ["--registries"]:
        lines = install()
    else:
        lines = fetch(argv) + [attempt(address, kind) for address in FORBIDDEN for kind in ("tcp", "udp")]
    text = "".join(json.dumps(line) + "\n" for line in lines)
    (REPORT / "clients.jsonl").write_text(text)
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

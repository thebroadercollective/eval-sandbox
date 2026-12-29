# SPDX-License-Identifier: Apache-2.0
"""A harness for live tests: runs the commands that the test runner puts into its work directory.

It polls `commands/` below the directory it is started in. A command is a file `<name>.json`, which must appear complete
(written under another name, then renamed):

    {"argv": [...], "cwd": PATH, "env": {...}, "input": BASE64, "timeout": 60}        only argv is required

Each one runs in a thread of its own, without a shell, in a new session. The result is `<name>.result`:

    {"pid": 4711, "status": 0, "output": BASE64, "started": T, "ended": T}

`status` is negative for a signal, 124 after a timeout, and 127 without a `pid` if the program could not be started.
`output` is stdout and stderr together. Standard library only.
"""

import base64
import json
import os
import signal
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

FOLDER = Path("commands")
POLL = 0.05


def execute(command: dict) -> dict:
    started = time.time()
    given = base64.b64decode(command.get("input", ""))
    try:
        process = subprocess.Popen(
            command["argv"],
            cwd=command.get("cwd"),
            env={**os.environ, **command.get("env", {})},
            stdin=subprocess.PIPE if given else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except (OSError, ValueError) as error:
        return result(None, 127, f"{type(error).__name__}: {error}".encode(), started)
    try:
        output, _ = process.communicate(given or None, timeout=command.get("timeout", 60))
        status = process.returncode
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        output, _ = process.communicate()
        status = 124
    return result(process.pid, status, output, started)


def result(pid: int | None, status: int, output: bytes, started: float) -> dict:
    text = base64.b64encode(output).decode()
    return {"pid": pid, "status": status, "output": text, "started": started, "ended": time.time()}


def handle(path: Path) -> None:
    try:
        answer = execute(json.loads(path.read_bytes()))
    except Exception:  # whoever waits for the result must learn why there is none
        answer = result(None, 126, traceback.format_exc().encode(), time.time())
    unfinished = path.with_suffix(".unfinished")
    unfinished.write_text(json.dumps(answer))
    unfinished.rename(path.with_suffix(".result"))


def main() -> int:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    FOLDER.mkdir(exist_ok=True)
    print("execd: ready", flush=True)
    seen: set[str] = set()
    while True:
        for name in sorted(os.listdir(FOLDER)):
            if name.endswith(".json") and name not in seen:
                seen.add(name)
                threading.Thread(target=handle, args=(FOLDER / name,), daemon=True).start()
        time.sleep(POLL)


if __name__ == "__main__":
    sys.exit(main())

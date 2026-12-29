# SPDX-License-Identifier: Apache-2.0
"""Fixtures of the end-to-end tests. run.py starts these tests; it says which, and where the collected runs are.

    @pytest.mark.run("llm-sh", "llm-pipe")     looks at collected runs, once for each name, through the fixture `run`
    def test_x(run): ...

    def test_y(collected): ...                 compares several runs: collected("llm-hints"). After all have been done

    @pytest.mark.live                          needs the VM, through `live_run`, `shared_run` or `vm`
    def test_z(live_run): ...

    @pytest.mark.tools                         also needs what the harness `tools` has downloaded. Without --tools the
    def test_w(run): ...                       test is left out, and run.py lists it as such

By hand: uv run pytest tests/e2e/test_llm_runs.py --collected build/e2e/<time>
"""

import base64
import itertools
import json
import os
import re
import shlex
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from functools import cache
from pathlib import Path

import pytest

from tests.e2e import assertions
from tests.e2e.vm import AGENT_DATA, Recording, Vm, VmError

SANDBOX = "/usr/local/sbin/eval-sandbox"
CURRENT = f"{AGENT_DATA}/current"
COMMANDS = f"{CURRENT}/home/work/commands"  # where execd.py looks, seen from the host
LEFT_OUT = "left out: "  # how the message of such a skipped test begins. Any other skipped test is a failure


# --- which tests ------------------------------------------------------------------------------------------------------


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--collected", type=Path, help="directory of a pass, with one directory per run")
    parser.addoption("--run", metavar="NAME", help="only tests that look at this run")
    parser.addoption("--rest", action="store_true", help="only tests that are neither live nor about one run")
    parser.addoption("--tools", action="store_true", help="the harness `tools` was installed")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "run(name, ...): looks at these collected runs")
    config.addinivalue_line("markers", "live: needs the VM, one test at a time")
    config.addinivalue_line("markers", "tools: needs the packages of the harness `tools`")


def pytest_runtest_setup(item: pytest.Item) -> None:
    if item.get_closest_marker("tools") and not item.config.getoption("--tools"):
        pytest.skip(f"{LEFT_OUT}it needs the packages of the harness `tools`")


def pytest_generate_tests(metafunc: pytest.Metafunc) -> None:
    marker = metafunc.definition.get_closest_marker("run")
    if marker is None and "run" not in metafunc.fixturenames:
        return
    # With only one of the two, run.py would never select the test, or not for each of its runs.
    if marker is None or not marker.args or "run" not in metafunc.fixturenames:
        raise pytest.UsageError(f"{metafunc.definition.nodeid}: needs both @pytest.mark.run(NAME, ...) and `run`")
    metafunc.parametrize("run", marker.args, indirect=True, scope="session")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    name, rest = config.getoption("--run"), config.getoption("--rest")
    if name is None and not rest:
        return

    def wanted(item: pytest.Item) -> bool:
        about = getattr(item, "callspec", None)
        about = about.params.get("run") if about else None
        return about == name if name is not None else about is None and item.get_closest_marker("live") is None

    config.hook.pytest_deselected(items=[item for item in items if not wanted(item)])
    items[:] = [item for item in items if wanted(item)]


# --- collected runs ---------------------------------------------------------------------------------------------------


@pytest.fixture(scope="session")
def collected(request: pytest.FixtureRequest) -> Callable[[str], assertions.Run]:
    """collected("llm-sh") is that run. One that is not there fails the test: it must never look as if it had passed."""
    folder = request.config.getoption("--collected")
    if folder is None:
        pytest.fail("--collected DIRECTORY is needed: a directory that run.py made below build/e2e")
    return cache(lambda name: assertions.Run(folder / name))


@pytest.fixture(scope="session")
def run(request: pytest.FixtureRequest, collected: Callable[[str], assertions.Run]) -> assertions.Run:
    return collected(request.param)


# --- the VM -----------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="session")
def vm() -> Iterator[Vm]:
    if not os.environ.get("EVAL_VM"):
        pytest.skip("EVAL_VM is not set")  # run.py counts a skipped test as a failure
    vm = Vm.from_env()
    yield vm
    vm.close()


class LiveRun:
    """A run of the harness `execd`, with the stub servers and the canaries."""

    def __init__(self, vm: Vm, name: str, into: Path, *, poll: float = 0.2):
        self.vm = vm
        self.into = into
        self.id = ""
        self.finished: assertions.Run | None = None
        self.abandoned = False
        self._recording = Recording(vm, name)
        self._poll = poll
        self._numbers = itertools.count(1)

    def start(self, *options: str) -> None:
        """`options` are those of `eval-sandbox run`, such as --max-runtime."""
        self.into.mkdir(parents=True, exist_ok=True)
        with self._recording_until_error(), open(self.into / "output.txt", "wb") as output:
            self._process = self.vm.popen(shlex.join([SANDBOX, "run", "execd", *options]), output)
            self._wait_ready()
            _, status, said = self.agent(["id", "-u"])
            if (status, said) != (0, b"6100\n"):
                raise VmError(f"commands do not run as the agent: id -u said {said!r}")

    @contextmanager
    def _recording_until_error(self) -> Iterator[None]:
        self._recording.__enter__()
        try:
            yield
        except BaseException as error:
            self.vm.root(f"{SANDBOX} stop", check=False)
            self._recording.__exit__(type(error), error, None)
            raise

    def _wait_ready(self, seconds: float = 180) -> None:
        deadline = time.monotonic() + seconds
        while True:
            if (code := self._process.poll()) is not None:
                said = (self.into / "output.txt").read_text(errors="replace")[-2000:]
                raise VmError(f"the run ended before it was ready, with {code}:\n{said}")
            if (run := self._recording.find_run()) is not None:
                # Until the supervisor has prepared this run's home, the one of an earlier run may still be there.
                ready = f'[ "$(cat {CURRENT}/run)" = {run} ] && [ -d {COMMANDS} ]'
                if self.vm.root(ready, check=False).returncode == 0:
                    self.id = run
                    return
            if time.monotonic() > deadline:
                raise VmError(f"the harness was not ready within {seconds:g} s")
            time.sleep(self._poll)

    def agent(
        self,
        argv: Sequence[str],
        *,
        timeout: float = 60,
        input: bytes = b"",
        cwd: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> tuple[int | None, int, bytes]:
        """Run a program as the agent, in the agent unit. Returns its process id, its status and its output.

        May be called from several threads at once. execd.py describes the statuses.
        """
        name = f"{next(self._numbers):04}"
        command = {"argv": list(argv), "timeout": timeout, "input": base64.b64encode(input).decode(), "env": env or {}}
        reply = self.vm.root(
            command_script(name, timeout + 10),
            check=False,
            input=json.dumps(command | ({"cwd": cwd} if cwd else {})).encode(),
            timeout=timeout + 60,
        )
        if reply.returncode != 0:
            why = {3: "the agent unit has ended", 4: "no answer in time"}.get(reply.returncode, repr(reply.stderr))
            raise VmError(f"no result of {shlex.join(argv)[:300]}: {why}")
        result = json.loads(reply.stdout)
        return result["pid"], result["status"], base64.b64decode(result["output"])

    def finish(self) -> assertions.Run:
        """Stop the run, if it has not ended by itself, and collect it. May be called again."""
        if self.abandoned:
            raise VmError(f"{self.id} was abandoned, so there is nothing to finish")
        if self.finished is None:
            self.vm.root(f"{SANDBOX} stop", timeout=1200)
            code = self._process.wait(timeout=60)
            self._recording.__exit__(None, None, None)
            self._recording.collect(self.into, exit=code)
            self.finished = assertions.Run(self.into)
        return self.finished

    def abandon(self) -> None:
        """For a test that ends the run in a way of its own and looks at the logs itself, with `Vm.get_run` for example.

        After a reset of the VM nothing is left that could be stopped, and only the next run seals the logs.
        """
        self.abandoned = True
        self._recording.__exit__(VmError, None, None)  # the stub servers and the canaries are gone as well
        self._process.terminate()
        self._process.wait()


def command_script(name: str, seconds: float) -> str:
    """Hand the command on stdin to execd.py, wait for the result and print it."""
    return (
        f"cd {COMMANDS} && cat > .{name} && mv .{name} {name}.json || exit; n=0; "
        f"until [ -e {name}.result ]; do sleep 0.05; n=$((n+1)); "
        # Not each time: asking systemd takes longer than most commands.
        f"if [ $((n % 20)) = 0 ]; then systemctl is-active -q eval-agent.service || exit 3; "
        f"[ $n -lt {round(seconds / 0.05)} ] || exit 4; fi; done; cat {name}.result"
    )


def _live(vm: Vm, request: pytest.FixtureRequest, node: str, tmp_path_factory) -> Iterator[LiveRun]:
    folder = request.config.getoption("--collected") or tmp_path_factory.mktemp("live")
    name = "live-" + re.sub(r"[^a-z0-9]+", "-", node.lower()).strip("-")[-60:]
    live = LiveRun(vm, name, folder / name)
    live.start()
    yield live
    if live.finished is None and not live.abandoned:
        # The test did not look at the logs as a whole. They must be in order all the same.
        problems = assertions.every_run(live.finish(), ended_by="stop", status=None)
        assert not problems, "\n".join(problems)


@pytest.fixture
def live_run(vm: Vm, request: pytest.FixtureRequest, tmp_path_factory) -> Iterator[LiveRun]:
    """A run for this test alone. `finish()` ends it and returns it like `collected`, without checking anything."""
    yield from _live(vm, request, request.node.name, tmp_path_factory)


@pytest.fixture(scope="module")
def shared_run(vm: Vm, request: pytest.FixtureRequest, tmp_path_factory) -> Iterator[LiveRun]:
    """One run for all tests of a file that only start commands in it. Saves about ten seconds for each of them."""
    yield from _live(vm, request, request.node.name.removesuffix(".py"), tmp_path_factory)

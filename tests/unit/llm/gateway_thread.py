# SPDX-License-Identifier: Apache-2.0
"""A `Gateway` with its own event loop in a thread, so that tests are plain synchronous code.

with StubServer([scenario]) as stub, GatewayThread(tmp_path, endpoint(stub.url)) as gateway:
    ...  # talk to 127.0.0.1:gateway.port
    gateway.events("llm.request")
"""

import asyncio
import json
import threading
import time
from collections.abc import Sequence
from pathlib import Path

from eval_sandbox.events import EventWriter
from eval_sandbox.gateway.bodies import BodyStore
from eval_sandbox.gateway.config import Endpoint, GatewayConfig
from eval_sandbox.gateway.server import Gateway
from eval_sandbox.portowner import Owner

PID = 4242


def endpoint(url: str, *models: str, name: str = "stub", thinking_budget: bool = True, max_effort: str = "max"):
    return Endpoint(name, url, url.partition("://")[2], models or ("m",), thinking_budget, max_effort)


class GatewayThread:
    """The first model of the first endpoint is the default model. `limits` are fields of `GatewayConfig`.

    The port owner answers every lookup with `owner`, or with one of `owners` after the other, repeating the last.
    """

    def __init__(
        self,
        run_dir: Path,
        *endpoints: Endpoint,
        log: EventWriter | None = None,
        store: BodyStore | None = None,
        owner: Owner = Owner(PID, (PID,)),  # noqa: B008
        owners: Sequence[Owner] = (),
        **limits,
    ):
        self.run_dir = Path(run_dir)
        self.bodies = self.run_dir / "llm-bodies"
        self.bodies.mkdir(parents=True, exist_ok=True)
        self.lookups: list[tuple] = []
        self.fatal: list[BaseException] = []
        self._owners = owners or (owner,)
        self._gateway = Gateway(
            GatewayConfig("127.0.0.1", 0, endpoints, **limits),
            endpoints[0].models[0],
            log or EventWriter(self.run_dir / "llm.jsonl", "llm", "test-run"),
            store or BodyStore(self.bodies),
            lookup=self._lookup,
            on_fatal=self.fatal.append,
        )
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)

    async def _lookup(self, proto: str, src: tuple, dst: tuple) -> Owner:
        self.lookups.append((proto, src, dst))
        return self._owners[min(len(self.lookups), len(self._owners)) - 1]

    def _run(self, coroutine, timeout: float = 15):
        return asyncio.run_coroutine_threadsafe(coroutine, self._loop).result(timeout)

    def start(self) -> None:
        self._thread.start()
        self._run(self._gateway.start())
        self.port = self._gateway.port

    def stop(self) -> None:
        """May be called twice."""
        if self._loop.is_running():
            self._run(self._gateway.stop())
            self._loop.call_soon_threadsafe(self._loop.stop)
            self._thread.join()
            self._loop.close()

    def __enter__(self) -> "GatewayThread":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def events(self, name: str | None = None) -> list[dict]:
        lines = (self.run_dir / "llm.jsonl").read_text(encoding="ascii").splitlines()
        return [event for event in map(json.loads, lines) if name in (None, event["event"])]

    def wait_for(self, condition, timeout: float = 5):
        """The first true result of `condition()`."""
        deadline = time.monotonic() + timeout
        while not (result := condition()):
            assert time.monotonic() < deadline, "waited in vain"
            time.sleep(0.01)
        return result

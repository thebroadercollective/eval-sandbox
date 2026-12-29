# SPDX-License-Identifier: Apache-2.0
"""Reads the generated ``gateway.json``."""

import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from eval_sandbox.constants import EFFORTS

_DEFAULT_PORTS = {"http": 80, "https": 443}
_TOP_KEYS = {"listen", "endpoints"}
_ENDPOINT_KEYS = {"name", "url", "models", "thinking_budget", "max_effort"}


@dataclass(frozen=True)
class Endpoint:
    name: str
    url: str  # scheme://ip:port, no trailing slash
    address: str  # "ip:port", for the log
    models: tuple[str, ...]
    thinking_budget: bool
    max_effort: str  # low | medium | high | xhigh | max


@dataclass(frozen=True)
class GatewayConfig:
    host: str
    port: int
    endpoints: tuple[Endpoint, ...]
    # The unit may use 2 GiB of memory and 65,536 descriptors. What these add up to: docs/plan/3-llm.md, section 3.4.
    max_body: int = 16 * 1024 * 1024
    max_held: int = 256 * 1024 * 1024  # all request bodies in memory. Each one leaves it once the model server has it
    max_held_headers: int = 8 * 1024 * 1024  # the same for headers. In memory they take up to 8 times as much
    max_connections: int = 1024  # from the harness. The firewall counts too, but not connections that were reset
    max_headers: int = 64  # per request
    max_header_size: int = 4096  # of one header, and of the request line
    body_timeout: float = 300  # for the harness to finish sending a request body
    connect_timeout: float = 10
    idle_timeout: float = 1800  # silence from vLLM
    version_timeout: float = 5

    def endpoint_for(self, model: str) -> Endpoint | None:
        return next((e for e in self.endpoints if model in e.models), None)


def load(path: Path) -> GatewayConfig:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, RecursionError) as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc
    _keys(data, _TOP_KEYS, "gateway.json")
    host, port = _listen(data["listen"])
    if not isinstance(data["endpoints"], list) or not data["endpoints"]:
        raise ValueError("endpoints must be a non-empty list")
    endpoints = tuple(_endpoint(item, f"endpoints[{i}]") for i, item in enumerate(data["endpoints"]))
    models = [m for e in endpoints for m in e.models]
    twice = sorted({m for m in models if models.count(m) > 1})
    if twice:
        raise ValueError(f"models listed twice: {', '.join(twice)}")
    return GatewayConfig(host, port, endpoints)


def _keys(value: object, wanted: set[str], where: str) -> None:
    if not isinstance(value, dict):
        raise ValueError(f"{where} must be an object")
    if missing := sorted(wanted - value.keys()):
        raise ValueError(f"{where}: missing keys: {', '.join(missing)}")
    if unknown := sorted(value.keys() - wanted):
        raise ValueError(f"{where}: unknown keys: {', '.join(unknown)}")


def _string(value: object, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{where} must be a non-empty string")
    return value


def _listen(value: object) -> tuple[str, int]:
    host, _, port = _string(value, "listen").rpartition(":")
    ip = ipaddress.ip_address(host.removeprefix("[").removesuffix("]"))
    if not (port.isascii() and port.isdigit()) or int(port) > 65535:
        raise ValueError(f"listen: bad port {port!r}")
    return str(ip), int(port)


def _endpoint(item: object, where: str) -> Endpoint:
    _keys(item, _ENDPOINT_KEYS, where)
    name = _string(item["name"], f"{where}.name")
    url, address = _url(_string(item["url"], f"{where}.url"), f"{where}.url")
    if not isinstance(item["models"], list) or not item["models"]:
        raise ValueError(f"{where}.models must be a non-empty list")
    models = tuple(_string(m, f"{where}.models") for m in item["models"])
    if not isinstance(item["thinking_budget"], bool):
        raise ValueError(f"{where}.thinking_budget must be true or false")
    if item["max_effort"] not in EFFORTS:
        raise ValueError(f"{where}.max_effort must be one of {', '.join(EFFORTS)}")
    return Endpoint(name, url, address, models, item["thinking_budget"], item["max_effort"])


def _url(url: str, where: str) -> tuple[str, str]:
    parts = urlsplit(url)
    if parts.scheme not in _DEFAULT_PORTS:
        raise ValueError(f"{where}: scheme must be http or https")
    # The characters themselves are looked for, because urlsplit reports an empty query or fragment as none.
    if parts.path or "?" in url or "#" in url or "@" in parts.netloc:
        raise ValueError(f"{where}: only scheme://ip:port is allowed")
    # An IP literal: nothing resolves names during a run.
    ip = ipaddress.ip_address(parts.hostname or "")
    port = _DEFAULT_PORTS[parts.scheme] if parts.port is None else parts.port
    if port == 0:
        raise ValueError(f"{where}: port 0")
    host = f"[{ip}]" if ip.version == 6 else str(ip)
    return f"{parts.scheme}://{host}:{port}", f"{host}:{port}"

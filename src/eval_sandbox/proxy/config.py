# SPDX-License-Identifier: Apache-2.0
"""The generated `proxy.json` or `registry.json` of one proxy process."""

import json
from dataclasses import dataclass
from pathlib import Path

MODES = ("sites", "registry")
POLICIES = ("pypi-index", "pypi-files", "npm")


@dataclass(frozen=True)
class Target:
    name: str
    addr: str  # what the agent connects to
    port: int
    connect: tuple[str, int]  # where the proxy connects
    policy: str | None


@dataclass(frozen=True)
class ProxyConfig:
    mode: str
    listen: tuple[str, int]
    refuse: tuple[tuple[str, int], ...]
    targets: tuple[Target, ...]

    @classmethod
    def load(cls, path: str | Path) -> "ProxyConfig":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        _keys(data, ("mode", "listen", "refuse", "targets"), "configuration")
        mode = data["mode"]
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r}")
        refuse = tuple(_endpoint(item, "refuse") for item in _list(data["refuse"], "refuse"))
        targets = []
        seen = set()
        for item in _list(data["targets"], "targets"):
            target = _target(item, mode)
            if (target.addr, target.port) in seen:
                raise ValueError(f"two targets for {target.addr}:{target.port}")
            seen.add((target.addr, target.port))
            if target.connect in refuse:
                raise ValueError(f"target {target.name!r} connects to a refused address")
            targets.append(target)
        return cls(mode, _endpoint(data["listen"], "listen"), refuse, tuple(targets))


def _target(item: object, mode: str) -> Target:
    _keys(item, ("name", "addr", "port", "connect", "policy"), "target")
    policy = item["policy"]
    if mode == "sites" and policy is not None:
        raise ValueError("a site target has no policy")
    if mode == "registry" and policy not in POLICIES:
        raise ValueError(f"unknown or missing registry policy {policy!r}")
    addr, port = _endpoint([item["addr"], item["port"]], "target")
    return Target(_string(item["name"], "name"), addr, port, _endpoint(item["connect"], "connect"), policy)


def _keys(value: object, keys: tuple[str, ...], what: str) -> None:
    if not isinstance(value, dict):
        raise ValueError(f"{what} must be an object")
    if value.keys() != set(keys):
        missing, unknown = sorted(set(keys) - value.keys()), sorted(value.keys() - set(keys))
        raise ValueError(f"{what}: missing keys {missing}, unknown keys {unknown}")


def _list(value: object, what: str) -> list:
    if not isinstance(value, list):
        raise ValueError(f"{what} must be a list")
    return value


def _string(value: object, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{what} must be a non-empty string")
    return value


def _endpoint(value: object, what: str) -> tuple[str, int]:
    if not isinstance(value, list) or len(value) != 2:
        raise ValueError(f"{what} must be [address, port]")
    host, port = value
    if type(port) is not int or not 0 < port < 65536:
        raise ValueError(f"{what}: bad port {port!r}")
    return _string(host, what), port

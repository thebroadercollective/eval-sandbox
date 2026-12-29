# SPDX-License-Identifier: Apache-2.0
"""The configuration file: parsing, and every rule that can refuse it.

`load` and `parse` look only at the text, so they give the same answer on any machine.
Rules that need the VM are in `check_host`.
"""

import os
import posixpath
import re
import sys
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network
from pathlib import Path
from urllib.parse import urlsplit

from eval_sandbox import constants

# Packages that hardening purges; asking for one of them in `agent.packages` is refused.
REMOVED_PACKAGES = (
    "snapd",
    "packagekit",
    "packagekit-tools",
    "lxd-installer",
    "apport",
    "apport-core-dump-handler",
    "python3-apport",
)

_UNITS = {"K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}
_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_GIB = 1024**3
_FREE_RESERVE = 4 * _GIB

_NAME = re.compile(r"[a-z0-9-]{1,32}")
# apt reads "name-" as "remove name", so a trailing "-" is refused.
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]*[a-z0-9+.]")
_MODEL = re.compile(r"[A-Za-z0-9._/:@+-]{1,200}")
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_LABEL = re.compile(r"[a-z0-9_-]{1,63}")

_PRIVATE = tuple(IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_AGENT_NET = IPv4Network(constants.AGENT_NET)
_NOT_A_MODEL_SERVER = (IPv4Network("127.0.0.0/8"), IPv4Network("0.0.0.0/8"), IPv4Network("224.0.0.0/4"), _AGENT_NET)
_NOT_AN_APPEARANCE = tuple(
    IPv4Network(n) for n in (constants.AGENT_NET, constants.REGISTRY_NET, "127.0.0.0/8", "0.0.0.0/8", "224.0.0.0/3")
)


@dataclass(frozen=True)
class Admin:
    ssh_from: tuple[IPv4Network | IPv6Network, ...]
    resolver: tuple[IPv4Address, ...]
    ntp_server: IPv4Address | None


@dataclass(frozen=True)
class Agent:
    memory_max: str
    max_runtime: int
    disk: int
    packages: tuple[str, ...]


@dataclass(frozen=True)
class Llm:
    name: str
    url: str
    address: IPv4Address
    port: int
    models: tuple[str, ...]
    thinking_budget: bool
    max_effort: str


@dataclass(frozen=True)
class Harness:
    name: str
    source: str
    setup: str | None
    command: tuple[str, ...]
    model: str
    env: Mapping[str, str]
    tty: bool


@dataclass(frozen=True)
class Site:
    name: str
    hosts: tuple[str, ...]
    address: IPv4Address
    ports: tuple[int, ...]
    appears_as: IPv4Address | None

    @property
    def seen_as(self) -> IPv4Address:
        return self.appears_as or self.address


@dataclass(frozen=True)
class Registries:
    allow: tuple[str, ...]


@dataclass(frozen=True)
class Logging:
    volume_size: int
    stop_run_free: int


@dataclass(frozen=True)
class Config:
    version: int
    admin: Admin
    agent: Agent
    llm: tuple[Llm, ...]
    harness: Mapping[str, Harness]
    site: tuple[Site, ...]
    registries: Registries
    logging: Logging


@dataclass(frozen=True)
class Facts:
    """What the VM says about itself. Gathered by `provision.gather_facts`."""

    resolvers: tuple[IPv4Address, ...]
    apt_uid: int
    resolve_uid: int
    own_addresses: tuple[IPv4Address | IPv6Address, ...]
    ssh_ports: tuple[int, ...]
    ssh_clients: tuple[tuple[str, int], ...]
    admin_user: str
    admin_has_key: bool
    free_bytes: int
    detected_resolvers: tuple[IPv4Address, ...] = ()  # what the VM uses if the configuration names none


class ConfigError(Exception):
    def __init__(self, problems: list[str]):
        super().__init__("\n".join(problems))
        self.problems = list(problems)


def parse_size(text: str) -> int:
    if not re.fullmatch(r"[1-9][0-9]*[KMGT]", text):
        raise ValueError(f"not a size: {text!r}")
    return int(text[:-1]) * _UNITS[text[-1]]


def parse_duration(text: str) -> int:
    if not re.fullmatch(r"[1-9][0-9]*[smhd]", text):
        raise ValueError(f"not a duration: {text!r}")
    return int(text[:-1]) * _SECONDS[text[-1]]


def load(path) -> Config:
    try:
        data = Path(path).read_bytes()
    except FileNotFoundError:
        raise ConfigError([f"config file not found: {path}"]) from None
    except OSError as e:
        raise ConfigError([f"cannot read {path}: {e.strerror}"]) from None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ConfigError([f"{path} is not valid TOML: {e}"]) from None
    return _parse(text, str(path))


def parse(text: str) -> Config:
    return _parse(text, "config")


def _parse(text: str, source: str) -> Config:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError([f"{source} is not valid TOML: {e}"]) from None
    return _Parser().config(data)


class _Table:
    """One TOML table. A getter notes a missing or wrong-typed value and returns None."""

    def __init__(self, parser: "_Parser", data: dict, prefix: str, known: tuple[str, ...]):
        self.parser, self.data, self.prefix = parser, data, prefix
        for name in data:
            if name not in known:
                parser.problem(self.key(name), "unknown key")

    def key(self, name: str) -> str:
        return f"{self.prefix}.{name}" if self.prefix else name

    def _get(self, name: str, kind: str, ok, default):
        if name not in self.data:
            if default is ...:
                self.parser.problem(self.key(name), "required")
                return None
            return default
        value = self.data[name]
        if not ok(value):
            self.parser.problem(self.key(name), f"must be {'an' if kind[0] in 'aeiou' else 'a'} {kind}")
            return None
        return value

    def string(self, name: str, default=...) -> str | None:
        return self._get(name, "string", lambda v: isinstance(v, str), default)

    def boolean(self, name: str, default=...) -> bool | None:
        return self._get(name, "boolean", lambda v: isinstance(v, bool), default)

    def strings(self, name: str, default=...) -> list[str] | None:
        ok = lambda v: isinstance(v, list) and all(isinstance(x, str) for x in v)  # noqa: E731
        return self._get(name, "list of strings", ok, default)


class _Parser:
    def __init__(self):
        self.problems: list[str] = []

    def problem(self, key: str, message: str) -> None:
        self.problems.append(f"{key}: {message}")

    def config(self, data: dict) -> Config:
        top = _Table(self, data, "", ("version", "admin", "agent", "llm", "harness", "site", "registries", "logging"))
        version = top._get("version", "integer", lambda v: type(v) is int, ...)
        if version is not None and version != 1:
            self.problem("version", "must be 1")
        admin = self.admin(top)
        agent = self.agent(top)
        llm, models = self.llm(top)
        registries = self.registries(top)
        harness = self.harness(top, models)
        site = self.sites(top, llm, admin, registries)
        logging = self.logging(top)
        if self.problems:
            raise ConfigError(self.problems)
        endpoints = tuple(Llm(**fields) for fields in llm)
        return Config(version, admin, agent, endpoints, harness, site, registries, logging)

    def section(self, top: _Table, name: str, known: tuple[str, ...]) -> _Table | None:
        """A missing section reads as an empty one, so that its required keys are reported by their full names."""
        data = top.data.get(name, {})
        if not isinstance(data, dict):
            self.problem(name, "must be a table")
            return None
        return _Table(self, data, name, known)

    def tables(self, top: _Table, name: str, known: tuple[str, ...]) -> list[_Table]:
        data = top.data.get(name, [])
        if not isinstance(data, list):
            self.problem(name, "must be a list of tables")
            return []
        out = []
        for i, item in enumerate(data):
            if isinstance(item, dict):
                out.append(_Table(self, item, f"{name}[{i}]", known))
            else:
                self.problem(f"{name}[{i}]", "must be a table")
        return out

    def name(self, key: str, name: str | None, seen: set[str]) -> None:
        if name is None:
            return
        if not _NAME.fullmatch(name):
            self.problem(key, "must match [a-z0-9-]{1,32}")
        elif name in seen:
            self.problem(key, f'"{name}" is used twice')
        seen.add(name)

    def ipv4(self, key: str, text: str) -> IPv4Address | None:
        try:
            return IPv4Address(text)
        except ValueError:
            self.problem(key, f'not an IPv4 address: "{text}"')
            return None

    def size(self, table: _Table, name: str, default: str, minimum: str | None = None) -> int | None:
        text = table.string(name, default)
        if text is None:
            return None
        try:
            value = parse_size(text)
        except ValueError:
            self.problem(table.key(name), 'must be a size such as "20G"')
            return None
        if minimum and value < parse_size(minimum):
            self.problem(table.key(name), f"must be at least {minimum}")
            return None
        return value

    def admin(self, top: _Table) -> Admin | None:
        t = self.section(top, "admin", ("ssh_from", "resolver", "ntp_server"))
        if t is None:
            return None

        networks = []
        ssh_from = t.strings("ssh_from")
        if ssh_from == []:
            self.problem("admin.ssh_from", "must list at least one network")
        for i, text in enumerate(ssh_from or []):
            key = f"admin.ssh_from[{i}]"
            try:
                # ipaddress takes an IPv6 zone ("%eth0"), which the firewall cannot match.
                if "%" in text:
                    raise ValueError
                network = ip_network(text, strict=False)
            except ValueError:
                self.problem(key, f'not an IP address or network: "{text}"')
                continue
            try:
                ip_network(text)
            except ValueError:
                self.problem(key, f'"{text}" has host bits set; did you mean "{network}"?')
                continue
            networks.append(network)

        resolver: tuple[IPv4Address, ...] = ()
        if "resolver" in t.data:
            value = t.data["resolver"]
            items = [value] if isinstance(value, str) else value
            try:
                if (
                    not isinstance(items, list)
                    or not 1 <= len(items) <= 3
                    or not all(isinstance(x, str) for x in items)
                ):
                    raise ValueError
                resolver = tuple(IPv4Address(x) for x in items)
            except ValueError:
                self.problem("admin.resolver", "must be one to three IPv4 addresses")

        ntp = t.string("ntp_server", None)
        return Admin(tuple(networks), resolver, None if ntp is None else self.ipv4("admin.ntp_server", ntp))

    def agent(self, top: _Table) -> Agent | None:
        t = self.section(top, "agent", ("memory_max", "max_runtime", "disk", "packages"))
        if t is None:
            return None

        memory = t.string("memory_max", "75%")
        if memory is not None and not re.fullmatch(r"(100|[1-9][0-9]?)%|[1-9][0-9]*[KMGT]", memory):
            self.problem("agent.memory_max", 'must be a percentage such as "75%" or a size such as "8G"')

        runtime_text = t.string("max_runtime", "4h")
        runtime = None
        if runtime_text is not None:
            try:
                runtime = parse_duration(runtime_text)
            except ValueError:
                self.problem("agent.max_runtime", 'must be a duration such as "90m" or "4h"')

        disk = self.size(t, "disk", "20G", "2G")  # a run needs 1 GiB free, which an ext4 of 1 GiB never has

        packages = t.strings("packages", []) or []
        for i, package in enumerate(packages):
            key = f"agent.packages[{i}]"
            if not _PACKAGE.fullmatch(package):
                self.problem(key, f'not a Debian package name: "{package}"')
            elif package.rstrip("+") in REMOVED_PACKAGES:
                self.problem(key, f'"{package}" is removed by eval-sandbox and cannot be installed')

        return Agent(memory, runtime, disk, tuple(packages))

    def llm(self, top: _Table) -> tuple[list[dict], set[str] | None]:
        """Returns the endpoints as field dicts, and the served models, or None if that list is not known."""
        known = ("name", "url", "models", "thinking_budget", "max_effort")
        data = top.data.get("llm")
        if data is None or data == []:
            self.problem("llm", "required")
            return [], None

        tables = self.tables(top, "llm", known)
        complete = isinstance(data, list) and len(tables) == len(data)
        endpoints: list[dict] = []
        names: set[str] = set()
        served: dict[str, str] = {}
        used: dict[tuple[IPv4Address, int], str] = {}
        for t in tables:
            name = t.string("name")
            self.name(t.key("name"), name, names)
            label = name if name is not None else t.prefix

            url = t.string("url")
            address, port, url = self.url(t.key("url"), url) if url is not None else (None, None, None)
            if address is not None:
                if (address, port) in used:
                    self.problem(t.key("url"), f'{address}:{port} is already used by llm "{used[address, port]}"')
                used.setdefault((address, port), label)

            models = t.strings("models")
            if models is None:
                complete = False
            elif not models:
                self.problem(t.key("models"), "must list at least one model")
            for i, model in enumerate(models or []):
                key = f"{t.key('models')}[{i}]"
                if not _MODEL.fullmatch(model):
                    self.problem(key, f'not a valid model name: "{model}"')
                if model in served:
                    self.problem(key, f'model "{model}" is already served by llm "{served[model]}"')
                served.setdefault(model, label)

            thinking = t.boolean("thinking_budget", True)
            effort = t.string("max_effort", "max")
            if effort is not None and effort not in constants.EFFORTS:
                self.problem(t.key("max_effort"), f"must be one of {', '.join(constants.EFFORTS)}")

            endpoints.append(
                dict(
                    name=name,
                    url=url,
                    address=address,
                    port=port,
                    models=tuple(models or ()),
                    thinking_budget=thinking,
                    max_effort=effort,
                )
            )
        return endpoints, set(served) if complete else None

    def url(self, key: str, text: str) -> tuple[IPv4Address | None, int | None, str | None]:
        """Returns (address, port, normalised URL); the address is kept even if it is refused, for the site rules."""
        malformed = "must look like http://192.168.1.50:8000"
        try:
            # urlsplit silently drops some of these, and reports an empty query or fragment as none.
            if any(c <= " " or c in "?#@\x7f" for c in text):
                raise ValueError
            parts = urlsplit(text)
            port = parts.port
            if parts.scheme not in ("http", "https") or parts.path not in ("", "/") or not parts.hostname or port == 0:
                raise ValueError
        except ValueError:
            self.problem(key, malformed)
            return None, None, None
        try:
            address = IPv4Address(parts.hostname)
        except ValueError:
            self.problem(
                key,
                f'"{parts.hostname}" is not an IPv4 address: use the server\'s address, '
                "because nothing resolves names during a run",
            )
            return None, None, None
        if any(address in net for net in _NOT_A_MODEL_SERVER):
            self.problem(key, f"{address} cannot be a model server address")
        port = port or (80 if parts.scheme == "http" else 443)
        return address, port, f"{parts.scheme}://{address}:{port}"

    def registries(self, top: _Table) -> Registries | None:
        t = self.section(top, "registries", ("allow",))
        if t is None:
            return None
        allow: list[str] = []
        for i, registry in enumerate(t.strings("allow", []) or []):
            key = f"registries.allow[{i}]"
            if registry not in ("pypi", "npm"):
                self.problem(key, f'unknown registry "{registry}": use "pypi" or "npm"')
            elif registry in allow:
                self.problem(key, f'"{registry}" is used twice')
            else:
                allow.append(registry)
        return Registries(tuple(allow))

    def harness(self, top: _Table, models: set[str] | None) -> dict[str, Harness]:
        data = top.data.get("harness", {})
        if not isinstance(data, dict):
            self.problem("harness", "must be a table")
            return {}
        out = {}
        for name, value in data.items():
            prefix = f"harness.{name}"
            self.name(prefix, name, set())
            if not isinstance(value, dict):
                self.problem(prefix, "must be a table")
                continue
            t = _Table(self, value, prefix, ("source", "setup", "command", "model", "env", "tty"))

            source = t.string("source")
            if source is not None and (not source.startswith("/") or ".." in source.split("/") or "\0" in source):
                self.problem(t.key("source"), "must be an absolute path")

            setup = t.string("setup", None)
            if setup is not None:
                normal = posixpath.normpath(setup)
                if not setup or setup.startswith("/") or "\0" in setup or normal in (".", "..") or normal[:3] == "../":
                    self.problem(t.key("setup"), "must be a path inside the harness directory")

            command = self.command(t, name)

            model = t.string("model")
            if model is not None and models is not None and model not in models:
                self.problem(t.key("model"), f'no [[llm]] serves model "{model}"')

            env = self.env(t)
            tty = t.boolean("tty", False)
            out[name] = Harness(name, source, setup, command, model, env, tty)
        return out

    def command(self, t: _Table, name: str) -> tuple[str, ...]:
        command = t.strings("command")
        if command is None:
            return ()
        if not command:
            self.problem(t.key("command"), "must not be empty")
        root = f"{constants.HARNESS_ROOT}/{name}"
        out = []
        for i, item in enumerate(command):
            key = f"{t.key('command')}[{i}]"
            marked = item.startswith("./")
            if "\0" in item:
                self.problem(key, "must not contain a NUL character")
            elif i == 0 and not (marked or item.startswith("/") or (item and "/" not in item)):
                self.problem(key, f'"{item}" must be a program name, an absolute path, or a path beginning with "./"')
            elif i == 0 and "=" in item:
                # The agent unit runs `env NAME=VALUE ... <command>`, which would read it as one more setting.
                self.problem(key, f'"{item}" must not contain "="')
            if marked:
                path = f"{root}/{item[2:]}"
                normal = posixpath.normpath(path)
                if normal != root and not normal.startswith(root + "/"):
                    self.problem(key, f'"{item}" is outside the harness directory')
                item = path
            out.append(item)
        return tuple(out)

    def env(self, t: _Table) -> dict[str, str]:
        env = t._get("env", "table", lambda v: isinstance(v, dict), {}) or {}
        for name, value in env.items():
            if not _ENV_NAME.fullmatch(name):
                self.problem(t.key("env"), f'not a valid variable name: "{name}"')
            elif name in constants.RESERVED_ENV:
                self.problem(t.key("env"), f'"{name}" is set by the sandbox and cannot be changed')
            if not isinstance(value, str):
                self.problem(f"{t.key('env')}.{name}", "must be a string")
            elif "\0" in value:
                self.problem(f"{t.key('env')}.{name}", "must not contain a NUL character")
        return dict(env)

    def sites(
        self, top: _Table, llm: list[dict], admin: Admin | None, registries: Registries | None
    ) -> tuple[Site, ...]:
        registry_hosts: dict[str, str] = {}
        if registries and registries.allow:
            from eval_sandbox.proxy.registries import HOSTS

            registry_hosts = {entry.host: registry for registry in registries.allow for entry in HOSTS[registry]}
        servers = {e["address"]: e["name"] or "?" for e in llm if e["address"] is not None}
        ssh_from = admin.ssh_from if admin else ()

        out = []
        names: set[str] = set()
        owners: dict[str, str] = {}
        endpoints: dict[tuple[IPv4Address, int], str] = {}
        for t in self.tables(top, "site", ("name", "hosts", "address", "ports", "appears_as")):
            name = t.string("name")
            self.name(t.key("name"), name, names)
            label = name if name is not None else t.prefix

            hosts = t.strings("hosts")
            if hosts == []:
                self.problem(t.key("hosts"), "must list at least one host name")
            for i, host in enumerate(hosts or []):
                key = f"{t.key('hosts')}[{i}]"
                if not _valid_host(host):
                    self.problem(key, f'not a valid host name: "{host}"')
                elif host in owners:
                    self.problem(key, f'"{host}" already belongs to site "{owners[host]}"')
                elif host in registry_hosts:
                    self.problem(key, f'"{host}" is served by the enabled registry "{registry_hosts[host]}"')
                owners.setdefault(host, label)

            text = t.string("address")
            address = None if text is None else self.ipv4(t.key("address"), text)
            if address is not None:
                key = t.key("address")
                if not any(address in net for net in _PRIVATE):
                    self.problem(
                        key, f"{address} is not a private address: a site there would be a path to the internet"
                    )
                if address in _AGENT_NET:
                    self.problem(key, f"{address} belongs to the agent's network")
                if address in servers:
                    self.problem(key, f'{address} is the address of llm "{servers[address]}"')
                inside = next((net for net in ssh_from if address in net), None)
                if inside is not None:
                    self.problem(
                        key,
                        f"{address} is inside admin.ssh_from ({inside}): "
                        "put sites on their own network, or make ssh_from narrower",
                    )

            ports = self.ports(t)

            text = t.string("appears_as", None)
            appears_as = None if text is None else self.ipv4(t.key("appears_as"), text)
            if appears_as is not None and (
                appears_as in servers or any(appears_as in net for net in _NOT_AN_APPEARANCE)
            ):
                self.problem(t.key("appears_as"), f"{appears_as} cannot be used here")

            site = Site(name, tuple(hosts or ()), address, ports, appears_as)
            # An appears_as that was given but did not parse leaves the address the agent sees unknown.
            if address is not None and ("appears_as" not in t.data or appears_as is not None):
                for port in ports:
                    other = endpoints.setdefault((site.seen_as, port), label)
                    if other != label:
                        self.problem(
                            t.prefix,
                            f'{site.seen_as}:{port} is already used by site "{other}": '
                            "put the host names into one site",
                        )
            out.append(site)
        return tuple(out)

    def ports(self, t: _Table) -> tuple[int, ...]:
        if "ports" not in t.data:
            self.problem(t.key("ports"), "required")
            return ()
        ports = t.data["ports"]
        if (
            not isinstance(ports, list)
            or not ports
            or not all(type(p) is int and 1 <= p <= 65535 for p in ports)
            or len(set(ports)) != len(ports)
        ):
            self.problem(t.key("ports"), "must be a list of ports from 1 to 65535")
            return ()
        for i, port in enumerate(ports):
            if port == 53:
                self.problem(f"{t.key('ports')}[{i}]", "port 53 always goes to the DNS responder")
        return tuple(ports)

    def logging(self, top: _Table) -> Logging | None:
        t = self.section(top, "logging", ("volume_size", "stop_run_free"))
        if t is None:
            return None
        volume = self.size(t, "volume_size", "20G", "2G")
        stop = self.size(t, "stop_run_free", "1G")
        # A run needs twice stop_run_free and its reserve, and the volume's own structures take some space too.
        small = volume is not None and stop is not None and volume < 2 * stop + parse_size("512M")
        if stop is not None and (stop < parse_size("256M") or small):
            self.problem(
                "logging.stop_run_free",
                "must be at least 256M, and volume_size must be at least twice as much plus 512M",
            )
        return Logging(volume, stop)


def _valid_host(host: str) -> bool:
    labels = host.split(".")
    if labels[0] == "*" and len(labels) > 1:
        labels = labels[1:]
    return len(host) <= 253 and all(_LABEL.fullmatch(label) for label in labels)


def _format_size(size: int) -> str:
    for unit in "TGMK":
        if size % _UNITS[unit] == 0:
            return f"{size // _UNITS[unit]}{unit}"
    return str(size)


def check_host(cfg: Config, facts: Facts) -> list[str]:
    """The rules that need the VM. Reads the harness sources and the volume images; changes nothing."""
    problems: list[str] = []

    addresses = [(f"llm[{i}].url", llm.address) for i, llm in enumerate(cfg.llm)]
    for i, site in enumerate(cfg.site):
        addresses.append((f"site[{i}].address", site.address))
        if site.appears_as is not None:
            addresses.append((f"site[{i}].appears_as", site.appears_as))
    problems += [f"{key}: {ip} is this VM itself" for key, ip in addresses if ip in facts.own_addresses]

    for name, harness in cfg.harness.items():
        if not os.path.isdir(harness.source):
            problems.append(f"harness.{name}.source: no such directory: {harness.source}")
        elif harness.setup is not None:
            setup = os.path.join(harness.source, harness.setup)
            # The mode bits, not os.access: the answer must not depend on who asks.
            if not (os.path.isfile(setup) and os.stat(setup).st_mode & 0o111):
                problems.append(f"harness.{name}.setup: not an executable file: {setup}")

    needed = 0
    volumes = (("agent.disk", "agent.img", cfg.agent.disk), ("logging.volume_size", "log.img", cfg.logging.volume_size))
    for key, image, new in volumes:
        try:
            old = os.stat(os.path.join(constants.STATE, "volumes", image)).st_size
        except FileNotFoundError:
            old = 0
        if new < old:
            problems.append(
                f"{key}: cannot shrink from {_format_size(old)} to {_format_size(new)}: roll back the VM instead"
            )
        needed += max(0, new - old)
    if needed and needed + _FREE_RESERVE > facts.free_bytes:
        more = -(-needed // _GIB)
        free = max(0, facts.free_bytes - _FREE_RESERVE) // _GIB
        problems.append(
            f"logging.volume_size: the two volumes need {more} GiB more, "
            f"but only {free} GiB is free after a reserve of 4 GiB"
        )

    problems += [f"sshd listens on port {p}: only port 22 is supported" for p in facts.ssh_ports if p != 22]
    if not facts.resolvers:
        problems.append("admin.resolver: no IPv4 DNS server found on this VM: set it here")

    if not facts.ssh_clients:
        print(
            "notice: nobody is connected over SSH, so admin.ssh_from was not checked against a client", file=sys.stderr
        )
    for client in dict.fromkeys(ip for ip, _ in facts.ssh_clients):
        address = ip_address(client.partition("%")[0])
        if not any(address in net for net in cfg.admin.ssh_from):
            problems.append(f"admin.ssh_from: you are connected from {client}, which it does not include")
    return problems


def main(argv) -> int:
    if len(argv) != 1:
        print("usage: python -m eval_sandbox.config FILE", file=sys.stderr)
        return 2
    try:
        load(argv[0])
    except ConfigError as e:
        print(e)
        return 2
    print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

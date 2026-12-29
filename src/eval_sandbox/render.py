# SPDX-License-Identifier: Apache-2.0
"""Every generated file, as text. Nothing here looks at the system or changes it; `apply` does both.

Firewall, DNS and proxies must agree on every address: a difference would be a hole. They are therefore built from the
same functions, `site_targets` and `registry_targets`.
"""

import hashlib
import importlib.resources
import json
import re
import string
from collections.abc import Iterable
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Network, collapse_addresses

from eval_sandbox import constants, sshguard
from eval_sandbox.config import Config, Facts
from eval_sandbox.hostlog.rules import render_rules
from eval_sandbox.proxy.registries import HOSTS, RegistryHost

# Must be the only *.rules file in its directory: augenrules joins them all, and the settings of the last one win.
AUDIT_RULES = "/etc/audit/rules.d/50-eval-sandbox.rules"

RESOLVED = "/etc/systemd/resolved.conf.d/eval-sandbox.conf"
TIMESYNCD = "/etc/systemd/timesyncd.conf.d/eval-sandbox.conf"
_SYSTEMD = "/etc/systemd/system"
_DNS_TTL = 60
_NO_HASH = "0" * 64

# Unit and the shared parts that its template contains.
_NETWORK_SERVICE = ("service_common", "service_network")
_UNITS = {
    "eval-netns": (),
    "eval-portowner": ("service_common",),
    "eval-hostlog": (),
    "eval-shellinput": (),
    "eval-dns": _NETWORK_SERVICE,
    "eval-gateway": _NETWORK_SERVICE,
    "eval-proxy": (*_NETWORK_SERVICE, "service_ca"),
    "eval-registry": (*_NETWORK_SERVICE, "service_ca"),
    "eval-supervisor": (),
}

_NO_PASSWORDS = "PasswordAuthentication no\nKbdInteractiveAuthentication no"
_REGISTRY_RULES = """\
meta skuid 6103 ip daddr @resolvers meta l4proto { tcp, udp } th dport 53 accept
meta skuid 6103 ip daddr != @not_public tcp dport 443 accept"""


@dataclass(frozen=True)
class GeneratedFile:
    path: str
    text: str
    mode: int = 0o644
    group: str = "root"  # the owner is always root
    action: str = "none"  # what `apply` has to do when the file has changed


def render_all(cfg: Config, facts: Facts) -> tuple[GeneratedFile, ...]:
    """Every file that this configuration needs. One that an earlier configuration needed and this does not is stale."""
    generated = constants.GENERATED
    resolvers = [str(address) for address in facts.resolvers]
    timesyncd = fill("timesyncd.conf", ntp_server=str(cfg.admin.ntp_server))
    files = [
        GeneratedFile(f"{generated}/nftables.nft", render_nftables(cfg, facts), action="firewall"),
        GeneratedFile(sshguard.SSHD_DROPIN, render_sshd(facts), action="firewall"),
        GeneratedFile(sshguard.NFTABLES_DROPIN, fill("nftables-dropin.conf"), action="firewall"),
        GeneratedFile("/etc/sysctl.d/99-z-eval-sandbox.conf", fill("sysctl.conf"), action="sysctl"),
        GeneratedFile("/etc/tmpfiles.d/eval-sandbox.conf", fill("tmpfiles.conf"), action="tmpfiles"),
        GeneratedFile("/etc/audit/auditd.conf", fill("auditd.conf"), 0o640, action="auditd"),
        GeneratedFile(f"{_SYSTEMD}/auditd.service.d/eval-sandbox.conf", fill("auditd-dropin.conf"), action="auditd"),
        GeneratedFile(AUDIT_RULES, render_rules(constants.UIDS["agent"]), 0o640, action="audit-rules"),
        GeneratedFile(RESOLVED, fill("resolved.conf", resolvers=" ".join(resolvers)), action="resolved"),
        GeneratedFile(TIMESYNCD, timesyncd, action="timesyncd"),
        GeneratedFile("/etc/apt/apt.conf.d/99eval-sandbox", fill("apt.conf")),
        # noinit_itable: after a volume has grown, ext4 would clear its new parts some time later, and the loop driver
        # turns that into holes in the image. With it, that happens at once, and `ensure_volumes` can fill them.
        _volume("log", "log.img", constants.LOG_ROOT, "loop,nosuid,nodev,noexec,noinit_itable"),
        _volume("agent", "agent.img", constants.AGENT_DATA, "loop,nosuid,nodev,noinit_itable"),
        *(_unit(name, parts) for name, parts in _UNITS.items()),
        GeneratedFile(f"{generated}/agent-resolv.conf", _resolv_conf([constants.HOST_IP])),
        GeneratedFile(f"{generated}/registry-resolv.conf", _resolv_conf(resolvers)),
        GeneratedFile(f"{generated}/gateway.json", render_gateway(cfg), 0o640, "es-llm"),
        GeneratedFile(f"{generated}/dns.json", render_dns(cfg), 0o640, "es-dns"),
        GeneratedFile(f"{generated}/proxy.json", render_proxy(cfg), 0o640, "es-sites"),
        GeneratedFile(f"{generated}/registry.json", render_registry(cfg), 0o640, "es-registry"),
        GeneratedFile(f"{generated}/supervisor.json", render_supervisor(cfg), 0o600),
    ]
    unneeded = set() if cfg.admin.ntp_server else {TIMESYNCD}
    if not cfg.registries.allow:
        unneeded |= {
            f"{_SYSTEMD}/eval-registry.service",
            f"{generated}/registry-resolv.conf",
            f"{generated}/registry.json",
        }
    return tuple(file for file in files if file.path not in unneeded)


def _unit(name: str, parts: Iterable[str]) -> GeneratedFile:
    values = {part: fill(f"units/{part}.inc") for part in parts}
    if name == "eval-netns":
        ends = ("HOST_IF", "HOST_IP", "AGENT_IF", "AGENT_IP")
        values = {end.lower(): getattr(constants, end) for end in ends}
    text = fill(f"units/{name}.service", **values)
    return GeneratedFile(f"{_SYSTEMD}/{name}.service", text, action="daemon-reload")


# --- templates --------------------------------------------------------------------------------------------------------


class _Template(string.Template):
    delimiter = "@@"  # nftables uses "$" and "@", systemd "$" and "%"


_WHOLE_LINE = re.compile(r"(\s*)@@\{(\w+)\}")


def fill(template: str, **values: str) -> str:
    """The template with its `@@{name}` replaced. A value that is missing, or not used, is an error.

    A placeholder that is alone on its line takes any number of lines, which get its indentation. If its value is
    empty, the line disappears.
    """
    text = (importlib.resources.files("eval_sandbox") / "templates" / template).read_text(encoding="utf-8")
    if unused := sorted(values.keys() - _Template(text).get_identifiers()):
        raise ValueError(f"{template} has no placeholder for {', '.join(unused)}")
    lines = []
    for line in text.splitlines():
        if alone := _WHOLE_LINE.fullmatch(line):
            lines += [alone[1] + value for value in values[alone[2]].splitlines()]
        else:
            lines.append(_Template(line).substitute(values))
    return "\n".join(lines) + "\n"


def _resolv_conf(servers: Iterable[str]) -> str:
    return fill("resolv.conf", nameservers="\n".join(f"nameserver {server}" for server in servers))


def _volume(what: str, image: str, where: str, options: str) -> GeneratedFile:
    # systemd accepts a mount unit only under this name.
    name = where.strip("/").replace("-", r"\x2d").replace("/", "-") + ".mount"
    text = fill("volume.mount", what=what, image=image, where=where, options=options)
    return GeneratedFile(f"{_SYSTEMD}/{name}", text, action="volume")


# --- firewall and SSH -------------------------------------------------------------------------------------------------


def render_nftables(cfg: Config, facts: Facts) -> str:
    """The complete ruleset, with a hash of itself in its comment. `firewall.file_hash` checks that hash."""
    sites, registries = site_targets(cfg), registry_targets(cfg)
    servers = [(str(llm.address), llm.port) for llm in cfg.llm]
    # A model server with a public address must not be reachable as "the internet" either.
    not_public = [IPv4Network(net) for net in constants.NOT_PUBLIC] + [IPv4Network(llm.address) for llm in cfg.llm]
    ntp = cfg.admin.ntp_server
    text = fill(
        "nftables.nft",
        hash=_NO_HASH,
        host_if=constants.HOST_IF,
        ssh4=_elements(_networks(net for net in cfg.admin.ssh_from if net.version == 4)),
        ssh6=_elements(_networks(net for net in cfg.admin.ssh_from if net.version == 6)),
        resolvers=_elements(str(address) for address in sorted(set(facts.resolvers))),
        not_public=_elements(_networks(not_public)),
        llm_endpoints=_elements(_endpoints(servers)),
        sites=_elements(_endpoints((target["addr"], target["port"]) for target in sites)),
        site_backends=_elements(_endpoints(target["connect"] for target in sites)),
        registries=_elements(_endpoints((target["addr"], target["port"]) for target in registries)),
        registry_rules=_REGISTRY_RULES if registries else "",
        ntp_rule=f"ip daddr {ntp} udp dport 123 accept" if ntp else "",
        online_uids=", ".join(map(str, sorted({0, facts.apt_uid, facts.resolve_uid, constants.UIDS["eval-build"]}))),
    )
    return text.replace(_NO_HASH, hashlib.sha256(text.encode()).hexdigest(), 1)


def _elements(values: Iterable[str]) -> str:
    listed = ", ".join(values)
    return f"elements = {{ {listed} }}" if listed else ""  # nft refuses an empty list


def _networks(networks: Iterable[IPv4Network | IPv6Network]) -> list[str]:
    """Sorted and merged, because nft refuses networks that overlap."""
    return [str(net) if net.num_addresses > 1 else str(net.network_address) for net in collapse_addresses(networks)]


def _endpoints(pairs: Iterable[Iterable]) -> list[str]:
    return [f"{address} . {port}" for address, port in sorted({(IPv4Address(ip), port) for ip, port in pairs})]


def render_sshd(facts: Facts) -> str:
    """Passwords are refused only if the admin has a key; otherwise nobody could log in."""
    return fill("sshd.conf", no_passwords=_NO_PASSWORDS if facts.admin_has_key else "")


# --- services ---------------------------------------------------------------------------------------------------------


def site_targets(cfg: Config) -> list[dict]:
    """What the agent may connect to for a site, and where the site proxy then connects."""
    return [
        {
            "name": site.name,
            "addr": str(site.seen_as),
            "port": port,
            "connect": [str(site.address), port],
            "policy": None,
        }
        for site in cfg.site
        for port in site.ports
    ]


def registry_targets(cfg: Config) -> list[dict]:
    """The same for the registry proxy."""
    return [
        {"name": registry, "addr": host.addr, "port": 443, "connect": [host.host, 443], "policy": host.policy}
        for registry, host in _registry_hosts(cfg)
    ]


def _registry_hosts(cfg: Config) -> list[tuple[str, RegistryHost]]:
    return [(registry, host) for registry in cfg.registries.allow for host in HOSTS[registry]]


def render_gateway(cfg: Config) -> str:
    endpoints = [
        {
            "name": llm.name,
            "url": llm.url,
            "models": llm.models,
            "thinking_budget": llm.thinking_budget,
            "max_effort": llm.max_effort,
        }
        for llm in cfg.llm
    ]
    return _json({"listen": f"{constants.HOST_IP}:{constants.GATEWAY_PORT}", "endpoints": endpoints})


def render_dns(cfg: Config) -> str:
    records = {host: str(site.seen_as) for site in cfg.site for host in site.hosts}
    records |= {host.host: host.addr for _, host in _registry_hosts(cfg)}
    return _json({"listen": [constants.HOST_IP, constants.DNS_PORT], "ttl": _DNS_TTL, "records": records})


def render_proxy(cfg: Config) -> str:
    return _proxy(cfg, "sites", constants.SITE_PROXY_PORT, site_targets(cfg))


def render_registry(cfg: Config) -> str:
    return _proxy(cfg, "registry", constants.REGISTRY_PROXY_PORT, registry_targets(cfg))


def _proxy(cfg: Config, mode: str, port: int, targets: list[dict]) -> str:
    refuse = [[str(llm.address), llm.port] for llm in cfg.llm]
    return _json({"mode": mode, "listen": [constants.HOST_IP, port], "refuse": refuse, "targets": targets})


def render_supervisor(cfg: Config) -> str:
    services = ["eval-dns", "eval-gateway", "eval-proxy"]
    if cfg.registries.allow:
        services.append("eval-registry")
    return _json({"memory_max": cfg.agent.memory_max, "stop_run_free": cfg.logging.stop_run_free, "services": services})


def _json(value: dict) -> str:
    return json.dumps(value, indent=2) + "\n"

# SPDX-License-Identifier: Apache-2.0

import dataclasses
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
from pathlib import Path

import pytest

from eval_sandbox import config, constants
from eval_sandbox.config import (
    Admin,
    Agent,
    Config,
    ConfigError,
    Facts,
    Harness,
    Llm,
    Logging,
    Registries,
    Site,
    check_host,
)

DATA = Path(__file__).parent / "data"
EXAMPLE = Path(__file__).parents[2] / "config.example.toml"
G = 1024**3

BASE = {
    "version": "version = 1",
    "admin": '[admin]\nssh_from = ["192.168.1.0/24"]',
    "llm": '[[llm]]\nname = "coder"\nurl = "http://192.168.1.50:8000"\nmodels = ["m"]',
}
HARNESS = {"source": '"/srv/h"', "command": '["python3"]', "model": '"m"'}
SITE = {"name": '"s"', "hosts": '["a.example.com"]', "address": '"10.66.0.10"', "ports": "[443]"}


def doc(extra: str = "", **sections) -> str:
    return "\n".join([*(BASE | sections).values(), extra])


def table(header: str, fields: dict, changes: dict) -> str:
    merged = fields | changes
    return "\n".join([header, *(f"{k} = {v}" for k, v in merged.items() if v is not None)])


def harness(extra="", **changes) -> str:
    return doc(table("[harness.h]", HARNESS, changes) + "\n" + extra)


def site(extra="", **changes) -> str:
    return doc(table("[[site]]", SITE, changes) + "\n" + extra)


def llm(**changes) -> str:
    fields = {"name": '"coder"', "url": '"http://192.168.1.50:8000"', "models": '["m"]'}
    return doc(llm=table("[[llm]]", fields, changes))


def admin(**changes) -> str:
    return doc(admin=table("[admin]", {"ssh_from": '["192.168.1.0/24"]'}, changes))


def second_llm(name='"b"', url='"http://192.168.1.51:8000"', models='["n"]') -> str:
    return f"[[llm]]\nname = {name}\nurl = {url}\nmodels = {models}"


def second_site(name='"t"', hosts='["b.example.com"]', address='"10.66.0.11"', ports="[443]") -> str:
    return f"[[site]]\nname = {name}\nhosts = {hosts}\naddress = {address}\nports = {ports}"


def problems(text: str) -> list[str]:
    with pytest.raises(ConfigError) as e:
        config.parse(text)
    assert str(e.value) == "\n".join(e.value.problems)
    return e.value.problems


def test_base_documents_are_valid():
    for text in (doc(), harness(), site()):
        config.parse(text)


def test_defaults():
    cfg = config.parse(harness())
    assert cfg.admin == Admin((IPv4Network("192.168.1.0/24"),), (), None)
    assert cfg.agent == Agent("75%", 4 * 3600, 20 * G, ())
    assert (cfg.llm[0].thinking_budget, cfg.llm[0].max_effort) == (True, "max")
    assert (cfg.harness["h"].env, cfg.harness["h"].tty, cfg.harness["h"].setup) == ({}, False, None)
    assert cfg.site == ()
    assert cfg.registries == Registries(())
    assert cfg.logging == Logging(20 * G, G)
    assert config.parse(doc()).harness == {}


def test_example_file():
    assert config.load(EXAMPLE) == Config(
        version=1,
        admin=Admin((IPv4Network("192.168.1.0/24"),), (), None),
        agent=Agent("75%", 4 * 3600, 20 * G, ("build-essential", "git", "python3-venv")),
        llm=(
            Llm(
                "coder",
                "http://192.168.1.50:8000",
                IPv4Address("192.168.1.50"),
                8000,
                ("qwen-coder",),
                True,
                "max",
            ),
        ),
        harness={
            "testagent": Harness(
                "testagent",
                "/opt/eval-sandbox/harness/testagent",
                None,
                ("python3", "/opt/harness/testagent/agent.py"),
                "qwen-coder",
                {},
                False,
            )
        },
        site=(
            Site(
                "example-docs",
                ("docs.example.com", "*.example.org"),
                IPv4Address("10.66.0.10"),
                (80, 443),
                None,
            ),
        ),
        registries=Registries(()),
        logging=Logging(20 * G, G),
    )


def test_full_file():
    cfg = config.load(DATA / "config-full.toml")
    assert cfg.admin.ssh_from == tuple(map(ip_network, ["192.168.1.0/24", "2001:db8::/32", "172.20.0.5/32"]))
    assert cfg.admin.resolver == (IPv4Address("192.168.1.1"), IPv4Address("9.9.9.9"))
    assert cfg.admin.ntp_server == IPv4Address("192.168.1.1")
    assert cfg.agent == Agent("8G", 5400, 2 * G, ("git", "g++"))
    assert [(e.url, e.port, e.thinking_budget, e.max_effort) for e in cfg.llm] == [
        ("http://192.168.1.50:8000", 8000, False, "xhigh"),
        ("https://93.184.215.14:443", 443, True, "max"),
    ]
    a = cfg.harness["a"]
    assert a.command == (
        "/opt/harness/a/bin/run",
        "agent.py",
        "/opt/harness/a/data/",
        "--x=1",
        "../y",
    )
    assert (a.setup, a.tty) == ("sub/setup.sh", True)
    # No LD_ rule: the settings only ever reach the agent's own process.
    assert set(a.env) == {"PATH", "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "LD_LIBRARY_PATH"}
    assert [str(s.seen_as) for s in cfg.site] == ["10.66.0.10", "93.184.215.99"]
    assert cfg.registries.allow == ("pypi", "npm")
    assert cfg.logging == Logging(2 * G, 256 * 1024**2)


def test_config_is_frozen():
    with pytest.raises(dataclasses.FrozenInstanceError):
        config.parse(doc()).version = 2


def test_all_problems_are_reported_at_once():
    with pytest.raises(ConfigError) as e:
        config.load(DATA / "config-ten-errors.toml")
    assert e.value.problems == [
        "version: must be 1",
        'admin.ssh_from[0]: "192.168.1.7/24" has host bits set; did you mean "192.168.1.0/24"?',
        "agent.colour: unknown key",
        'agent.max_runtime: must be a duration such as "90m" or "4h"',
        "agent.disk: must be at least 2G",
        "llm[0].name: must match [a-z0-9-]{1,32}",
        'llm[0].url: "vllm.local" is not an IPv4 address: use the server\'s address, '
        "because nothing resolves names during a run",
        "llm[0].models: must list at least one model",
        "llm[0].max_effort: must be one of low, medium, high, xhigh, max",
        'registries.allow[0]: unknown registry "cargo": use "pypi" or "npm"',
        "logging.volume_size: must be at least 2G",
    ]


URL_FORM = "llm[0].url: must look like http://192.168.1.50:8000"


def url(value: str) -> str:
    return llm(url=f'"{value}"')


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # general
        ("colour = 1\n" + doc(), "colour: unknown key"),
        (admin(colour="1"), "admin.colour: unknown key"),
        (llm(colour="1"), "llm[0].colour: unknown key"),
        (harness(colour="1"), "harness.h.colour: unknown key"),
        (site(colour="1"), "site[0].colour: unknown key"),
        (doc("[logging]\ncolour = 1"), "logging.colour: unknown key"),
        (doc("[registries]\ncolour = 1"), "registries.colour: unknown key"),
        (doc(version=""), "version: required"),
        (doc(admin=""), "admin.ssh_from: required"),
        (doc(llm=""), "llm: required"),
        ("llm = []\n" + doc(llm=""), "llm: required"),
        (llm(name=None), "llm[0].name: required"),
        (llm(url=None), "llm[0].url: required"),
        (llm(models=None), "llm[0].models: required"),
        (harness(source=None), "harness.h.source: required"),
        (harness(command=None), "harness.h.command: required"),
        (harness(model=None), "harness.h.model: required"),
        (site(name=None), "site[0].name: required"),
        (site(hosts=None), "site[0].hosts: required"),
        (site(address=None), "site[0].address: required"),
        (site(ports=None), "site[0].ports: required"),
        (doc(version='version = "1"'), "version: must be an integer"),
        (doc(version="version = true"), "version: must be an integer"),
        (llm(name="1"), "llm[0].name: must be a string"),
        (llm(models='"m"'), "llm[0].models: must be a list of strings"),
        (llm(models="[1]"), "llm[0].models: must be a list of strings"),
        ("admin = 1\n" + doc(admin=""), "admin: must be a table"),
        ("llm = 1\n" + doc(llm=""), "llm: must be a list of tables"),
        ("harness = 1\n" + doc(), "harness: must be a table"),
        ("site = [1]\n" + doc(), "site[0]: must be a table"),
        (harness(env='"A=1"'), "harness.h.env: must be a table"),
        # version and admin
        (doc(version="version = 2"), "version: must be 1"),
        (admin(ssh_from="[]"), "admin.ssh_from: must list at least one network"),
        (admin(ssh_from='["lan"]'), 'admin.ssh_from[0]: not an IP address or network: "lan"'),
        (admin(ssh_from='["fe80::1%eth0"]'), 'admin.ssh_from[0]: not an IP address or network: "fe80::1%eth0"'),
        (
            admin(ssh_from='["2001:db8::1/32"]'),
            'admin.ssh_from[0]: "2001:db8::1/32" has host bits set; did you mean "2001:db8::/32"?',
        ),
        (admin(resolver="[]"), "admin.resolver: must be one to three IPv4 addresses"),
        (admin(resolver='"::1"'), "admin.resolver: must be one to three IPv4 addresses"),
        (admin(resolver="[1]"), "admin.resolver: must be one to three IPv4 addresses"),
        (
            admin(resolver='["1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4"]'),
            "admin.resolver: must be one to three IPv4 addresses",
        ),
        (admin(ntp_server='"pool.ntp.org"'), 'admin.ntp_server: not an IPv4 address: "pool.ntp.org"'),
        # agent
        *[
            (
                doc(f'[agent]\nmemory_max = "{v}"'),
                'agent.memory_max: must be a percentage such as "75%" or a size such as "8G"',
            )
            for v in ("0%", "101%", "8", "8g")
        ],
        (doc('[agent]\nmax_runtime = "0h"'), 'agent.max_runtime: must be a duration such as "90m" or "4h"'),
        (doc('[agent]\ndisk = "20GB"'), 'agent.disk: must be a size such as "20G"'),
        (doc('[agent]\ndisk = "20G\\n"'), 'agent.disk: must be a size such as "20G"'),
        (doc('[agent]\ndisk = "2047M"'), "agent.disk: must be at least 2G"),
        (doc('[agent]\npackages = ["Git"]'), 'agent.packages[0]: not a Debian package name: "Git"'),
        (doc('[agent]\npackages = ["-y"]'), 'agent.packages[0]: not a Debian package name: "-y"'),
        # apt would remove the first and install the second.
        (
            doc('[agent]\npackages = ["openssh-server-"]'),
            'agent.packages[0]: not a Debian package name: "openssh-server-"',
        ),
        (
            doc('[agent]\npackages = ["snapd+"]'),
            'agent.packages[0]: "snapd+" is removed by eval-sandbox and cannot be installed',
        ),
        *[
            (
                doc(f'[agent]\npackages = ["{name}"]'),
                f'agent.packages[0]: "{name}" is removed by eval-sandbox and cannot be installed',
            )
            for name in config.REMOVED_PACKAGES
        ],
        # logging
        (doc('[logging]\nvolume_size = "big"'), 'logging.volume_size: must be a size such as "20G"'),
        (doc('[logging]\nstop_run_free = "1"'), 'logging.stop_run_free: must be a size such as "20G"'),
        (doc('[logging]\nvolume_size = "2047M"'), "logging.volume_size: must be at least 2G"),
        (
            doc('[logging]\nstop_run_free = "255M"'),
            "logging.stop_run_free: must be at least 256M, and volume_size must be at least twice as much plus 512M",
        ),
        (
            doc('[logging]\nvolume_size = "4G"\nstop_run_free = "1793M"'),
            "logging.stop_run_free: must be at least 256M, and volume_size must be at least twice as much plus 512M",
        ),
        # names
        (llm(name='"a_b"'), "llm[0].name: must match [a-z0-9-]{1,32}"),
        (llm(name=f'"{"a" * 33}"'), "llm[0].name: must match [a-z0-9-]{1,32}"),
        (site(name='""'), "site[0].name: must match [a-z0-9-]{1,32}"),
        (
            doc(table('[harness."H"]', HARNESS, {})),
            "harness.H: must match [a-z0-9-]{1,32}",
        ),
        (doc(second_llm(name='"coder"')), 'llm[1].name: "coder" is used twice'),
        (site(second_site(name='"s"')), 'site[1].name: "s" is used twice'),
        # llm
        *[
            (url(v), URL_FORM)
            for v in (
                "ftp://192.168.1.50",
                "192.168.1.50:8000",
                "http://",
                "http://u@192.168.1.50",
                "http://192.168.1.50/v1",
                "http://192.168.1.50/?",
                "http://192.168.1.50/#a",
                "http://192.168.1.50:x",
                "http://192.168.1.50:0",
                "http://192.168.1.50:70000",
                "http://192.168.1.50 ",
                "http://[1",
            )
        ],
        (
            url("http://[fd00::1]:8000"),
            'llm[0].url: "fd00::1" is not an IPv4 address: use the server\'s address, '
            "because nothing resolves names during a run",
        ),
        *[
            (url(f"http://{ip}:8000"), f"llm[0].url: {ip} cannot be a model server address")
            for ip in ("127.0.0.1", "0.0.0.0", "224.0.0.1", "10.200.0.1")
        ],
        (
            doc(second_llm(url='"http://192.168.1.50:8000/"')),
            'llm[1].url: 192.168.1.50:8000 is already used by llm "coder"',
        ),
        (doc(second_llm(models='["m"]')), 'llm[1].models[0]: model "m" is already served by llm "coder"'),
        (llm(models='["m", "a b"]'), 'llm[0].models[1]: not a valid model name: "a b"'),
        (llm(models=f'["{"a" * 201}"]'), f'llm[0].models[0]: not a valid model name: "{"a" * 201}"'),
        (llm(thinking_budget="1"), "llm[0].thinking_budget: must be a boolean"),
        (llm(max_effort='"none"'), "llm[0].max_effort: must be one of low, medium, high, xhigh, max"),
        # harness
        (harness(source='"srv/h"'), "harness.h.source: must be an absolute path"),
        (harness(source='"/srv/../h"'), "harness.h.source: must be an absolute path"),
        *[
            (harness(setup=f'"{v}"'), "harness.h.setup: must be a path inside the harness directory")
            for v in ("/bin/sh", "../x", "a/../../x", ".", "")
        ],
        (harness(command="[]"), "harness.h.command: must not be empty"),
        (harness(command='["a", "./../x"]'), 'harness.h.command[1]: "./../x" is outside the harness directory'),
        (harness(command='["./a/../../h2"]'), 'harness.h.command[0]: "./a/../../h2" is outside the harness directory'),
        *[
            (
                harness(command=f'["{v}"]'),
                f'harness.h.command[0]: "{v}" must be a program name, an absolute path, or a path beginning with "./"',
            )
            for v in ("bin/run", "../run", "")
        ],
        (harness(command='["A=1", "python3"]'), 'harness.h.command[0]: "A=1" must not contain "="'),
        (harness(command='["./a=b"]'), 'harness.h.command[0]: "./a=b" must not contain "="'),
        (harness(command='["a", "\\u0000"]'), "harness.h.command[1]: must not contain a NUL character"),
        (harness(env='{ "1A" = "x" }'), 'harness.h.env: not a valid variable name: "1A"'),
        (harness(env='{ "A=B" = "x" }'), 'harness.h.env: not a valid variable name: "A=B"'),
        *[
            (harness(env=f'{{ {name} = "x" }}'), f'harness.h.env: "{name}" is set by the sandbox and cannot be changed')
            for name in constants.RESERVED_ENV
        ],
        (harness(env='{ A = "\\u0000" }'), "harness.h.env.A: must not contain a NUL character"),
        (harness(env="{ A = 1 }"), "harness.h.env.A: must be a string"),
        (harness(tty='"yes"'), "harness.h.tty: must be a boolean"),
        (harness(model='"other"'), 'harness.h.model: no [[llm]] serves model "other"'),
        # site
        (site(hosts="[]"), "site[0].hosts: must list at least one host name"),
        *[
            (site(hosts=f'["ok", "{h}"]'), f'site[0].hosts[1]: not a valid host name: "{h}"')
            for h in ("*", "a.*.com", "*a.com", "A.com", "a..com", "a.com.", "a b", "a" * 64, ".".join(["a" * 50] * 5))
        ],
        (site(second_site(hosts='["a.example.com"]')), 'site[1].hosts[0]: "a.example.com" already belongs to site "s"'),
        (site(hosts='["x.com", "x.com"]'), 'site[0].hosts[1]: "x.com" already belongs to site "s"'),
        *[
            (site(ports=v), "site[0].ports: must be a list of ports from 1 to 65535")
            for v in ("[]", "[0]", "[65536]", "[80, 80]", "[true]", '["80"]', "80")
        ],
        (site(ports="[80, 53]"), "site[0].ports[1]: port 53 always goes to the DNS responder"),
        (site(address='"site.lan"'), 'site[0].address: not an IPv4 address: "site.lan"'),
        *[
            (
                site(address=f'"{ip}"'),
                f"site[0].address: {ip} is not a private address: a site there would be a path to the internet",
            )
            for ip in ("93.184.215.14", "172.32.0.1", "127.0.0.1", "169.254.169.254", "100.64.0.1")
        ],
        (site(address='"10.200.0.2"'), "site[0].address: 10.200.0.2 belongs to the agent's network"),
        (
            doc(second_llm(url='"http://10.1.1.1:8000"') + "\n" + table("[[site]]", SITE, {"address": '"10.1.1.1"'})),
            'site[0].address: 10.1.1.1 is the address of llm "b"',
        ),
        (
            site(address='"192.168.1.60"'),
            "site[0].address: 192.168.1.60 is inside admin.ssh_from (192.168.1.0/24): "
            "put sites on their own network, or make ssh_from narrower",
        ),
        (site(appears_as='"x"'), 'site[0].appears_as: not an IPv4 address: "x"'),
        *[
            (site(appears_as=f'"{ip}"'), f"site[0].appears_as: {ip} cannot be used here")
            for ip in (
                "10.200.0.1",
                "198.18.0.7",
                "127.0.0.1",
                "0.1.2.3",
                "224.0.0.1",
                "255.255.255.255",
                "192.168.1.50",
            )
        ],
        (
            site(second_site(address='"10.66.0.10"')),
            'site[1]: 10.66.0.10:443 is already used by site "s": put the host names into one site',
        ),
        (
            site(second_site() + '\nappears_as = "10.66.0.10"'),
            'site[1]: 10.66.0.10:443 is already used by site "s": put the host names into one site',
        ),
        # registries
        (doc('[registries]\nallow = ["apt"]'), 'registries.allow[0]: unknown registry "apt": use "pypi" or "npm"'),
        (doc('[registries]\nallow = ["npm", "npm"]'), 'registries.allow[1]: "npm" is used twice'),
    ],
)
def test_refused(text, expected):
    assert problems(text) == [expected]


def test_accepted_at_the_limits():
    config.parse(doc('[logging]\nvolume_size = "4G"\nstop_run_free = "1792M"'))
    config.parse(doc('[logging]\nvolume_size = "2G"\nstop_run_free = "768M"'))
    config.parse(doc('[agent]\nmemory_max = "100%"\ndisk = "2048M"'))
    # Two sites may share an address on different ports.
    config.parse(site(second_site(address='"10.66.0.10"', ports="[80]")))


@pytest.mark.parametrize(
    ("registry", "host"),
    [("pypi", "pypi.org"), ("pypi", "files.pythonhosted.org"), ("npm", "registry.npmjs.org")],
)
def test_site_may_claim_a_registry_host_only_while_the_registry_is_off(registry, host):
    text = site(hosts=f'["{host}"]')
    config.parse(text)
    assert problems(text + f'\n[registries]\nallow = ["{registry}"]') == [
        f'site[0].hosts[0]: "{host}" is served by the enabled registry "{registry}"'
    ]


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError) as e:
        config.load(tmp_path / "none.toml")
    assert e.value.problems == [f"config file not found: {tmp_path / 'none.toml'}"]


@pytest.mark.parametrize("content", [b"version = ", b"\xff"])
def test_not_toml(tmp_path, content):
    path = tmp_path / "c.toml"
    path.write_bytes(content)
    with pytest.raises(ConfigError) as e:
        config.load(path)
    assert len(e.value.problems) == 1
    assert e.value.problems[0].startswith(f"{path} is not valid TOML: ")


def test_sizes_and_durations():
    assert [config.parse_size(v) for v in ("1K", "2M", "3G", "1T")] == [1024, 2 * 1024**2, 3 * G, 1024 * G]
    assert [config.parse_duration(v) for v in ("5s", "90m", "4h", "2d")] == [5, 5400, 14400, 172800]
    for bad in ("", "1", "0G", "01G", "1.5G", "-1G", "1g", "1G "):
        with pytest.raises(ValueError):
            config.parse_size(bad)
    for bad in ("", "1", "0s", "1w", "1h30m", "1 h"):
        with pytest.raises(ValueError):
            config.parse_duration(bad)


def test_main(capsys):
    assert config.main([str(EXAMPLE)]) == 0
    assert capsys.readouterr().out == "ok\n"
    assert config.main([str(DATA / "config-ten-errors.toml")]) == 2
    assert capsys.readouterr().out.startswith("version: must be 1\n")
    assert config.main([]) == 2


# Rules that need the VM


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setattr(constants, "STATE", str(tmp_path / "state"))
    (tmp_path / "state" / "volumes").mkdir(parents=True)
    return tmp_path / "state" / "volumes"


def facts(**changes) -> Facts:
    fields = dict(
        resolvers=(IPv4Address("192.168.1.1"),),
        apt_uid=42,
        resolve_uid=991,
        own_addresses=(ip_address("192.168.1.20"), ip_address("::1")),
        ssh_ports=(22,),
        ssh_clients=(("192.168.1.9", 50000),),
        admin_user="admin",
        admin_has_key=True,
        free_bytes=100 * G,
    )
    return Facts(**(fields | changes))


def image(state: Path, name: str, size: int) -> None:
    with open(state / name, "wb") as f:
        f.truncate(size)


def test_check_host_clean(state, capsys):
    assert check_host(config.parse(doc()), facts()) == []
    assert capsys.readouterr().err == ""


def test_check_host_own_addresses(state):
    cfg = config.parse(site(appears_as='"93.184.215.14"'))
    own = tuple(map(IPv4Address, ["192.168.1.50", "10.66.0.10", "93.184.215.14"]))
    assert check_host(cfg, facts(own_addresses=own)) == [
        "llm[0].url: 192.168.1.50 is this VM itself",
        "site[0].address: 10.66.0.10 is this VM itself",
        "site[0].appears_as: 93.184.215.14 is this VM itself",
    ]


def test_check_host_harness(state, tmp_path):
    source = tmp_path / "src"
    cfg = config.parse(harness(source=f'"{source}"', setup='"./setup.sh"'))
    assert check_host(cfg, facts()) == [f"harness.h.source: no such directory: {source}"]

    source.mkdir()
    expected = [f"harness.h.setup: not an executable file: {source}/./setup.sh"]
    assert check_host(cfg, facts()) == expected
    (source / "setup.sh").write_text("#!/bin/sh\n")
    (source / "setup.sh").chmod(0o644)
    assert check_host(cfg, facts()) == expected
    (source / "setup.sh").chmod(0o755)
    assert check_host(cfg, facts()) == []


def test_check_host_volumes_cannot_shrink(state):
    image(state, "agent.img", 30 * G)
    image(state, "log.img", 40 * G)
    assert check_host(config.parse(doc()), facts(free_bytes=0)) == [
        "agent.disk: cannot shrink from 30G to 20G: roll back the VM instead",
        "logging.volume_size: cannot shrink from 40G to 20G: roll back the VM instead",
    ]


def test_check_host_space(state):
    cfg = config.parse(doc())
    assert check_host(cfg, facts(free_bytes=44 * G)) == []
    assert check_host(cfg, facts(free_bytes=44 * G - 1)) == [
        "logging.volume_size: the two volumes need 40 GiB more, but only 39 GiB is free after a reserve of 4 GiB"
    ]
    # Only what is added counts, and nothing at all when both volumes already have their size.
    image(state, "agent.img", 15 * G)
    image(state, "log.img", 20 * G)
    assert check_host(cfg, facts(free_bytes=9 * G)) == []
    assert check_host(cfg, facts(free_bytes=G)) == [
        "logging.volume_size: the two volumes need 5 GiB more, but only 0 GiB is free after a reserve of 4 GiB"
    ]
    image(state, "agent.img", 20 * G)
    assert check_host(cfg, facts(free_bytes=0)) == []


def test_check_host_sshd_resolver_and_client(state):
    bad = facts(
        ssh_ports=(22, 2222),
        resolvers=(),
        ssh_clients=(("203.0.113.5", 1000), ("203.0.113.5", 1001), ("192.168.1.9", 1002)),
    )
    assert check_host(config.parse(doc()), bad) == [
        "sshd listens on port 2222: only port 22 is supported",
        "admin.resolver: no IPv4 DNS server found on this VM: set it here",
        "admin.ssh_from: you are connected from 203.0.113.5, which it does not include",
    ]


def test_check_host_without_ssh_client_says_so(state, capsys):
    assert check_host(config.parse(doc()), facts(ssh_clients=())) == []
    assert "admin.ssh_from was not checked" in capsys.readouterr().err

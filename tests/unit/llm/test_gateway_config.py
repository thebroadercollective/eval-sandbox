# SPDX-License-Identifier: Apache-2.0

import json

import pytest

from eval_sandbox.gateway.config import Endpoint, GatewayConfig, load

# The example of plan 3, section 1.1.
ENDPOINT = {
    "name": "coder",
    "url": "http://192.168.1.50:8000",
    "models": ["qwen-coder"],
    "thinking_budget": True,
    "max_effort": "max",
}
EXAMPLE = {"listen": "10.200.0.1:8100", "endpoints": [ENDPOINT]}


def write(tmp_path, data):
    path = tmp_path / "gateway.json"
    path.write_text(data if isinstance(data, str) else json.dumps(data))
    return path


def test_example(tmp_path):
    cfg = load(write(tmp_path, EXAMPLE))
    endpoint = Endpoint("coder", "http://192.168.1.50:8000", "192.168.1.50:8000", ("qwen-coder",), True, "max")
    assert cfg == GatewayConfig("10.200.0.1", 8100, (endpoint,))
    assert (cfg.max_body, cfg.body_timeout, cfg.idle_timeout) == (16 * 1024 * 1024, 300, 1800)
    assert cfg.endpoint_for("qwen-coder") == endpoint
    assert cfg.endpoint_for("other") is None


@pytest.mark.parametrize(
    "url, expected, address",
    [
        ("http://10.0.0.1", "http://10.0.0.1:80", "10.0.0.1:80"),
        ("https://10.0.0.1", "https://10.0.0.1:443", "10.0.0.1:443"),
        ("http://[fd00::1]:8000", "http://[fd00::1]:8000", "[fd00::1]:8000"),
    ],
)
def test_urls(tmp_path, url, expected, address):
    endpoint = load(write(tmp_path, {**EXAMPLE, "endpoints": [{**ENDPOINT, "url": url}]})).endpoints[0]
    assert (endpoint.url, endpoint.address) == (expected, address)


def one(**changes):
    return {**EXAMPLE, "endpoints": [{**ENDPOINT, **changes}]}


BAD = [
    "not json",
    "[]",
    "[" * 100_000,
    {"listen": "10.200.0.1:8100"},
    {**EXAMPLE, "max_body": 1},
    {**EXAMPLE, "listen": "10.200.0.1"},
    {**EXAMPLE, "listen": "localhost:8100"},
    {**EXAMPLE, "listen": "10.200.0.1:70000"},
    {**EXAMPLE, "endpoints": []},
    {**EXAMPLE, "endpoints": {}},
    {**EXAMPLE, "endpoints": [1]},
    {**EXAMPLE, "endpoints": [{k: v for k, v in ENDPOINT.items() if k != "max_effort"}]},
    {**EXAMPLE, "endpoints": [ENDPOINT, {**ENDPOINT, "name": "two"}]},
    one(extra=1),
    one(name=""),
    one(url="ftp://10.0.0.1"),
    one(url="10.0.0.1:8000"),
    one(url="http://vllm.local:8000"),
    one(url="http://10.0.0.1:8000/"),
    one(url="http://10.0.0.1:8000/v1"),
    one(url="http://10.0.0.1:8000?"),
    one(url="http://10.0.0.1:8000#a"),
    one(url="http://user@10.0.0.1:8000"),
    one(url="http://10.0.0.1:0"),
    one(url="http://10.0.0.1:x"),
    one(url="http://"),
    one(url=1),
    one(models=[]),
    one(models="m"),
    one(models=[1]),
    one(models=["m", "m"]),
    one(thinking_budget=1),
    one(max_effort="huge"),
    one(max_effort=[]),
]


@pytest.mark.parametrize("data", BAD)
def test_refused(tmp_path, data):
    with pytest.raises(ValueError):
        load(write(tmp_path, data))


def test_missing_file(tmp_path):
    with pytest.raises(ValueError):
        load(tmp_path / "none.json")

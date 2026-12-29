# SPDX-License-Identifier: Apache-2.0
"""Names, addresses and paths shared by all parts of the sandbox."""

VERSION = "0.1.0"  # as in pyproject.toml; the package is copied to the VM without its metadata
AGENT_NETNS = "eval-agent"
HOST_IF = "agt0"
AGENT_IF = "eth0"
HOST_IP = "10.200.0.1"
AGENT_IP = "10.200.0.2"
AGENT_NET = "10.200.0.0/30"
REGISTRY_NET = "198.18.0.0/24"
GATEWAY_PORT = 8100
DNS_PORT = 5300
SITE_PROXY_PORT = 8081
REGISTRY_PROXY_PORT = 8082
UIDS = {"agent": 6100, "es-llm": 6101, "es-sites": 6102, "es-registry": 6103, "es-dns": 6104, "eval-build": 6105}
NFT_TABLE = "eval_sandbox"
WINDOW_MARK = 0x5EB
WINDOW_SECONDS = 3600
AGENT_CONNECTION_CAP = 4096
EFFORTS = ("low", "medium", "high", "xhigh", "max")  # of reasoning, in this order
NOT_PUBLIC = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/3",
)
LOG_DENY = "es-deny "
LOG_DNS_REDIRECT = "es-dns-redirect "
LOG_CAP = "es-cap "
LOG_HOST_AGENT = "es-host-agent "
INSTALL_ROOT = "/opt/eval-sandbox"
VENV_PYTHON = "/opt/eval-sandbox/venv/bin/python"
HARNESS_ROOT = "/opt/harness"
ETC = "/etc/eval-sandbox"
CONFIG_PATH = ETC + "/config.toml"
GENERATED = ETC + "/generated"
CA_DIR = ETC + "/ca"
STATE = "/var/lib/eval-sandbox"
LOG_ROOT = "/var/log/eval-sandbox"
AGENT_DATA = STATE + "/agent"
RUNTIME = "/run/eval-sandbox"
LOCK_FILE = "/run/eval-sandbox.lock"
CA_BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
BASE_PACKAGES = ("python3-venv", "nftables", "auditd", "bpftrace", "ca-certificates")  # the same list as in install.sh
RESERVED_ENV = (
    "EVAL_MODEL",
    "EVAL_RUN_ID",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "PIP_CERT",
    "npm_config_audit",
    "npm_config_update_notifier",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
)

# SPDX-License-Identifier: Apache-2.0
"""`python -I -m eval_sandbox.proxy <proxy.json or registry.json>`: one proxy process.

This starts mitmproxy's engine without `mitmdump`, which would add its own protocol detection, read a configuration file
from the home directory and load many addons.
"""

import asyncio
import contextlib
import gc
import logging
import os
import signal
import sys
from collections.abc import Iterator
from pathlib import Path

from cryptography import x509
from mitmproxy import http
from mitmproxy.addons import core, disable_h2c, errorcheck, proxyserver
from mitmproxy.addons.tlsconfig import TlsConfig, _ip_or_dns_name
from mitmproxy.certs import CertStoreEntry
from mitmproxy.master import Master
from mitmproxy.options import Options
from mitmproxy.proxy.context import Context
from mitmproxy.tls import TlsData

from eval_sandbox.events import EventWriter
from eval_sandbox.proxy.addon import ProxyLog, SandboxAddon, cut
from eval_sandbox.proxy.config import ProxyConfig
from eval_sandbox.proxy.guard import guarded, set_last_words

CA_FILES = ("mitmproxy-ca.pem", "mitmproxy-dhparam.pem")  # mitmproxy would try to create a missing one


@contextlib.contextmanager
def _all_or_nothing(tls_start: TlsData) -> Iterator[None]:
    """OpenSSL refuses some names, for example of one character, only after the session object exists. With the object
    mitmproxy would wait for a handshake that never starts; without it, it closes the connection."""
    try:
        yield
    except Exception:
        tls_start.ssl_conn = None
        raise


class SandboxTlsConfig(TlsConfig):
    """Not guarded: a name no certificate can be made for fails its own connection, not the run."""

    def get_cert(self, conn_context: Context) -> CertStoreEntry:
        # Only what the client asked for. The original adds the address of the backend, which the agent must not learn.
        client = conn_context.client
        name: x509.GeneralName = _ip_or_dns_name(client.sni or client.sockname[0])
        return self.certstore.get_cert(str(name.value), [name])

    def tls_start_client(self, tls_start: TlsData) -> None:
        with _all_or_nothing(tls_start):
            super().tls_start_client(tls_start)

    def tls_start_server(self, tls_start: TlsData) -> None:
        with _all_or_nothing(tls_start):
            super().tls_start_server(tls_start)

    def request(self, flow: http.HTTPFlow) -> None:
        """The original answers one path itself, with a revocation list."""


class SandboxMaster(Master):
    def __init__(self, options: Options, sandbox: SandboxAddon):
        super().__init__(options, with_termlog=False)
        self.addons.add(
            sandbox,
            core.Core(),
            disable_h2c.DisableH2C(),
            proxyserver.Proxyserver(),
            SandboxTlsConfig(),
            errorcheck.ErrorCheck(),
        )


def engine_options(config: ProxyConfig, confdir: str) -> dict[str, object]:
    """Everything containment or the log depends on. The addon checks at the start that all of it is in force."""
    sites = config.mode == "sites"
    host, port = config.listen
    return {
        "mode": [f"transparent@{host}:{port}"],
        "confdir": confdir,
        # Server-first protocols need the backend at once. A registry is contacted only for a request that was allowed.
        "connection_strategy": "eager" if sites else "lazy",
        "ssl_insecure": sites,  # sites have self-signed certificates, registries are verified
        "upstream_cert": False,  # no details of the backend in our certificates
        "rawtcp": sites,
        "websocket": sites,
        "http2": False,  # clients and sites get HTTP/1.1, see ClientTls in engine.py
        "http3": False,
        "tcp_timeout": 3600 if sites else 120,  # seconds without traffic
        "connect_addr": None if sites else "0.0.0.0",  # makes asyncio skip IPv6 results
        "validate_inbound_headers": True,
        "store_streamed_bodies": False,
        "stream_large_bodies": None,
        "body_size_limit": None,
        "ignore_hosts": [],  # these three would pass traffic unlogged or unparsed
        "allow_hosts": [],
        "tcp_hosts": [],
        "emudhra": False,  # these two would sign with a compromised key of a public CA
        "emudhra_old": False,
    }


async def _serve(sandbox: SandboxAddon, options: dict[str, object]) -> None:
    master = SandboxMaster(Options(), sandbox)
    master.options.update(**options)  # raises on a name mitmproxy does not know
    for number in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(number, master.shutdown)
    gc.freeze()  # what is there now stays, and need not be looked at each time `_Garbage` in engine.py collects
    await master.run()
    # Not a normal return: asyncio would end the remaining connections first, and their hooks would write after the end.
    os._exit(0)


def main(argv: list[str]) -> int:
    try:
        if len(argv) != 1:
            raise ValueError("expected one argument, the configuration file")
        config = ProxyConfig.load(argv[0])
        missing = [name for name in ("RUN_ID", "RUN_DIR", "CREDENTIALS_DIRECTORY") if not os.environ.get(name)]
        if missing:
            raise ValueError(f"not set: {', '.join(missing)}")
        run_dir, confdir = Path(os.environ["RUN_DIR"]), Path(os.environ["CREDENTIALS_DIRECTORY"])
        for name in CA_FILES:
            if not (confdir / name).is_file():
                raise ValueError(f"{name} is missing in {confdir}")
        source, bodies = ("net", run_dir / "net-bodies") if config.mode == "sites" else ("registry", None)
        if bodies and not bodies.is_dir():
            raise ValueError(f"{bodies} is missing")
        writer = EventWriter(run_dir / f"{source}.jsonl", source, os.environ["RUN_ID"])
    except (ValueError, OSError) as e:
        print(f"eval-sandbox proxy: {e}", file=sys.stderr)
        return 2

    set_last_words(lambda text: writer.emit("proxy.fatal", cut({"error": text})))
    options = engine_options(config, str(confdir))
    sandbox = SandboxAddon(config, writer, bodies, options)
    stderr = logging.StreamHandler()
    stderr.setLevel(logging.WARNING)
    logging.basicConfig(level=logging.INFO, handlers=[stderr, ProxyLog(sandbox)], force=True)
    asyncio.run(guarded(_serve)(sandbox, options))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

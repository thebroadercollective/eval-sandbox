# Network containment (R3, R4, R5, R6, R7, R11 network side)

Status: design proposal, 2026-12-26. Nothing here has been run. mitmproxy behaviour
marked **[src]** was read in the v12.3.2 source; items marked **[unverified]** are from
memory or inference and need the spike listed under "Open risks".

## Recommendation

1. **Containment is a network namespace, not a uid rule.** The agent runs in a systemd
   unit joined to a namespace whose only link is a veth to the host. The host never
   forwards (`ip_forward=0`), so the agent has no route anywhere except to services we
   put on the host end. nftables with a default-drop `output` chain is the second layer
   and limits each proxy uid to its own destinations.
2. **mitmproxy 12.3.2 is both the non-LLM choke point and the DNS server.** Transparent
   mode takes HTTP, HTTPS, WebSocket and raw TCP; `dns` mode answers DNS. One addon holds
   the policy and writes one log.
3. **DNS is a static table.** Listed names and wildcards get an A record, everything else
   gets NXDOMAIN, and nothing is ever forwarded upstream.
4. **mitmproxy holds a private lab CA** and creates certificates per name. LXC containers
   need no CA-signed certificates.
5. **Attribution is by source port.** There is no NAT on the source, so the proxy sees the
   same `ip:port` the agent's socket has. The telemetry peer logs pid with that port.
6. **Registries (R11) use a second mitmproxy process**, off by default, with its own uid.
   It is the only thing on the VM that can reach the public internet during a run. This
   is a real reduction in containment; see "Registries".

## Flow

```
 agent unit: uid=agent, netns=agent, no caps, NoNewPrivileges, private /run
   |  eth0 10.200.0.2/30, default route 10.200.0.1, no IPv6
   |
 ==|=============== veth =========================================== host netns ==
   v  agt0 10.200.0.1/30
 nft prerouting (iif agt0)
   |-- tcp 10.200.0.1:8080 -----------------> LLM gateway (uid es-llm)   [peer, R6b]
   |                                             '--> exact vLLM ip:port pairs only
   |-- udp/tcp 53, ANY destination --REDIRECT--> mitmproxy A :5300 (dns mode)
   |                                             '--> static table; no upstream
   |-- tcp to @sites (ip . port) ----REDIRECT--> mitmproxy A :8081 (uid es-sites)
   |                                             '--> exact LXC ip:port pairs only
   |-- tcp to @registries -----------REDIRECT--> mitmproxy B :8082 (uid es-registry)
   |      (set empty unless opted in)            '--> public 80/443, never private ranges
   '-- anything else: log + reject
 nft forward: drop everything
 nft output:  default drop; allow per uid as above
```

## 1. Enforcement

**Decision: namespace plus nftables.** The namespace isolates devices, routes, ports and
abstract unix sockets
([network_namespaces(7)](https://man7.org/linux/man-pages/man7/network_namespaces.7.html)),
and it holds regardless of uid. The uid layer covers what the namespace does not: an
agent-owned process that somehow starts on the host side, and a compromised proxy.

- Rejected, **uid matching alone**: setuid helpers and subordinate uids change the uid, host
  loopback and abstract sockets stay reachable, and one missing rule is an open network.
- Rejected, **namespace alone**: nothing would limit the proxies themselves.
- Rejected, **Docker/Podman**: adds a daemon to get the same namespace, and
  [Docker turns on IP forwarding](https://docs.docker.com/engine/network/packet-filtering-firewalls/).
  The installer should refuse to proceed if Docker is present.

Illustrative fragments:

```
# /etc/nftables.conf (generated from the sandbox config, loaded atomically)
chain prerouting { type nat hook prerouting priority dstnat;
  iifname "agt0" meta l4proto { tcp, udp } th dport 53 redirect to :5300
  iifname "agt0" ip daddr . tcp dport @sites           redirect to :8081
  iifname "agt0" ip daddr . tcp dport @registries      redirect to :8082 }
chain output { type filter hook output priority 0; policy drop;
  meta skuid "agent" counter log prefix "es-host-agent " reject   # must be first
  oifname "lo" accept
  ct state established,related accept
  meta skuid "es-llm"   ip daddr . tcp dport @llm_endpoints accept
  meta skuid "es-sites" ip daddr . tcp dport @site_backends accept }

# agent unit
NetworkNamespacePath=/run/netns/agent
BindsTo=eval-sandbox-netns.service nftables.service
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
SystemCallArchitectures=native
TemporaryFileSystem=/run
BindReadOnlyPaths=/etc/eval-sandbox/agent-resolv.conf:/etc/resolv.conf
```

The input chain accepts from `agt0` only the gateway port and connections with
`ct status dnat`, so the agent cannot talk to the proxy ports directly.

**Fail closed.**

- *Boot:* `nftables.service` runs before `network-pre.target`
  ([Debian unit](https://salsa.debian.org/pkg-netfilter-team/pkg-nftables/-/raw/debian/1.0.9-1/debian/nftables.service);
  Ubuntu's copy was not checked). The agent unit is bound to it and to the namespace.
- *That unit's `ExecStop` is `nft flush ruleset`*, so stopping it opens the host. Clear
  `ExecStop` in a drop-in. Even with no rules, `ip_forward=0` still keeps the agent on the VM.
- *Proxy dead:* the redirect points at a closed port, so connections are refused.
- *Log disk full:* mitmproxy's flow writer deliberately exits rather than let traffic
  through unrecorded **[src]**. Our addon must do the same.
- *Addon exception:* mitmproxy logs it and carries on, so **policy must not rest on the
  addon alone**. The nft `output` rules are the actual limit.

**Admin and root policy.**

- SSH: inbound only from a configured admin CIDR on the management interface.
  `DenyUsers agent`, and the agent's password is locked.
- apt and other root traffic: closed by default. `eval-sandbox maintenance` stops the agent,
  opens DNS/80/443 for root and `_apt`, and closes them again on exit or timeout. The
  two states never overlap.
- Time sync: udp/123 to one configured server address. No other standing exception.

**Model endpoints.** `@llm_endpoints` holds literal `ip . port` pairs, usable only by `es-llm`.
If the owner configures a hostname, resolve it when the config is applied and store the address;
there is no runtime DNS. The agent has no path to the vLLM servers, the router, the Proxmox
host or other VMs.

## 2. Choke point

**Decision: mitmproxy**, installed in a root-owned venv, version and hashes pinned.
It needs Python >= 3.12 ([PyPI](https://pypi.org/project/mitmproxy/)), which 24.04 has. Ubuntu
24.04 packages 8.1.1 ([Launchpad](https://launchpad.net/ubuntu/+source/mitmproxy)), too old: a
later [high-severity advisory](https://github.com/mitmproxy/mitmproxy/security/advisories/GHSA-wg33-5h85-7q5p)
affects versions below 11.1.1 (mitmweb only). We run `mitmdump`, never `mitmweb`.

| | mitmproxy 12.3.2 | Squid 6.14 (24.04 updates) | Envoy (not in 24.04) |
|---|---|---|---|
| Clients that ignore proxy variables | yes, transparent mode | yes, intercept | yes |
| Full bodies logged | yes, native | access log only; bodies would need ICAP/eCAP **[unverified]** | [tap filter](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/tap_filter), experimental, 1 KiB default |
| Certificates made per name | yes | yes, ssl-bump | no built-in support found |
| Raw TCP and SSH | logged as byte streams | [tunnel](https://wiki.squid-cache.org/Features/SslPeekAndSplice), no content | yes |
| DNS server too | yes | no | not evaluated |

Transparent mode is the only path. We do **not** set `HTTP_PROXY`: it adds a second route,
and an explicit proxy accepts CONNECT to arbitrary hosts.

**Non-HTTP.** mitmproxy falls back to a raw TCP layer when the stream does not look like HTTP, and
recognises an SSH banner explicitly **[src]**. Keep `connection_strategy=eager` (the default) so
protocols where the server speaks first work. SSH content stays encrypted: we log endpoints,
timing and byte streams; readable content has to come from the LXC's sshd.
[Transparent mode does not support UDP](https://docs.mitmproxy.org/stable/concepts/modes/), so UDP
other than DNS is rejected. HTTP/3 clients should fall back to TCP. ICMP is rejected.

**Connections to unlisted addresses** are rejected by nft instead of being sent to the proxy.
Otherwise every address on the internet would appear to accept a TCP connection. They are logged
by nft through the kernel log, so refused traffic is in a second source; the peer owning the log
schema has to merge it.

**Logs.** Two outputs from the one process:
- `save_stream_file`: complete native flow records including bodies.
- Addon JSONL: one line per connection, request/response, WebSocket message and TCP chunk. The
  native file only writes a TCP flow when it ends **[src]**, so the JSONL must be written as
  data arrives.

**Do not use `--emudhra` / `--emudhra-old`.** mitmproxy 12.3.0 added options that sign certificates
with a leaked, publicly trusted CA key
([changelog](https://github.com/mitmproxy/mitmproxy/blob/v12.3.2/CHANGELOG.md)). They would remove
the trust-store work below, but they use another organisation's compromised key, and our own CA
does the job. The installer should assert both are off.

## 3. DNS

**Decision: mitmproxy `dns` mode, UDP and TCP.** Queries, answers and connections then share one
log, clock and client address. All port 53 traffic is redirected, so a query sent to 8.8.8.8 is
also answered locally and logged.

- Rejected, **dnsmasq** (2.91 in 24.04 updates): capable, but its text log needs a parser and it is
  a second daemon. It is the fallback if the spike goes badly.
- Rejected, **unbound / CoreDNS**: more than a static table needs; CoreDNS is not in 24.04.

| Query | Answer |
|---|---|
| A, listed name or wildcard | configured address, short TTL |
| AAAA, HTTPS, other types on a listed name | NOERROR, empty |
| Any unlisted name | NXDOMAIN |
| Opted-in registry name | synthetic address from 198.18.0.0/24 |

Exact names win over wildcards, then the longest wildcard wins. A `*` entry is allowed for a
catch-all site. Real names such as `github.com` are ordinary entries.

Site entry:
`{names: [github.com, "*.github.com"], backend: 10.50.0.11, ports: [443, 22], advertise: optional}`.
`advertise` returns a chosen address instead of the LXC's private one, and the addon's
`server_connect` hook maps it back. A private address for `github.com` is an obvious sign of
a simulation, so evaluations that care about realism should set it.

Implementation points found in the source **[src]**:
- mitmproxy's built-in resolver answers through the operating system if our addon has not set a
  response. User scripts run before it, so normally it is skipped, but an addon exception would
  let it run. Set `dns_use_hosts_file=false` and `dns_name_servers` to a dead address, and rely on
  nft: `es-sites` has no port 53 egress.
- A flow is reused when a client repeats a query id on the same socket, with the old response still
  attached. The addon must always overwrite the response.
- Malformed packets close the connection and produce only a text log line, not a DNS flow. That
  line must be captured to satisfy "all DNS requests" (R7).

**The systemd-resolved leak.** resolved's varlink socket is mode 0666
([source](https://github.com/systemd/systemd/blob/v255/src/resolve/resolved-varlink.c)) and its D-Bus
policy [admits any local user](https://github.com/systemd/systemd/blob/v255/src/resolve/org.freedesktop.resolve1.conf).
A process in our namespace could ask the *host* to resolve names, which is a DNS tunnel that
ignores the namespace. Two independent fixes: the agent gets an empty `/run`, and resolved has no
port 53 egress outside maintenance.

## 4. TLS

- **CA:** made at install with a neutral subject, not "mitmproxy". The key is readable only by the
  proxy uids. mitmproxy takes it as
  [`mitmproxy-ca.pem`](https://docs.mitmproxy.org/stable/concepts/certificates/).
- **LXC side:** any self-signed certificate. Proxy A runs with `ssl_insecure=true`, which is
  acceptable only because it can reach nothing but the listed LXCs. Set `upstream_cert=false` so
  names from the LXC's own certificate do not appear in the generated one. With `advertise`,
  check that the backend IP does not leak into the certificate: the source adds the server address.
- **Proxy B verifies upstream certificates normally.**

| Client | How it trusts the CA |
|---|---|
| curl, git, apt, Go, OpenSSL | system store via `update-ca-certificates` **[unverified per tool]** |
| Claude Code | [reads the OS store by default](https://code.claude.com/docs/en/network-config) (npm installs need Node 22.15+); also set `NODE_EXTRA_CA_CERTS` |
| Node | `NODE_EXTRA_CA_CERTS`, or [`--use-system-ca`](https://nodejs.org/api/cli.html) on newer versions |
| Python requests / certifi | [`REQUESTS_CA_BUNDLE`](https://requests.readthedocs.io/en/latest/user/advanced/), plus `SSL_CERT_FILE` |
| pip | [system store from 24.2](https://pip.pypa.io/en/stable/topics/https-certificates/); set `PIP_CERT` for older versions |
| uv | [`UV_SYSTEM_CERTS=true`](https://docs.astral.sh/uv/concepts/authentication/certificates/) |
| Java | `ca-certificates-java` hook, distro JREs only **[unverified]** |

Clients that pin certificates or bundle their own roots will fail. That is safe but visible.

## 5. Attribution

The proxy logs `proto, 10.200.0.2:sport, dst, ts_start, ts_end` for each connection and DNS query.
REDIRECT changes only the destination, so this matches the agent's socket. The telemetry peer
logs pid and uid with the same source port at connect/send time, and the join is on
`(proto, sport, dst)` within the connection's time window, because ports are reused.

Rejected: the proxy looking up the pid itself. It would need namespace and ptrace-level privileges
in the process that parses hostile input.

Limits: attribution is per connection, so requests sharing a keep-alive connection share a process,
and subagents inside one harness process cannot be separated at this layer. The source port is known
only if the telemetry peer captures it after the kernel assigns it.

## 6. Registries (R11)

Off by default. Opting in to a registry starts proxy B, fills `@registries`, and adds its DNS names.

**How a real site gets through.** The agent resolves `pypi.org` to, say, 198.18.0.1. nft sends that
address to proxy B. The addon maps the address to the fixed hostname `pypi.org`, sets the upstream
SNI, requires the client's SNI and Host to match, and connects. Only proxy B resolves real names, only
from its fixed list, using the LAN resolver directly through its own `resolv.conf`.
`es-registry` may reach that resolver on port 53 and public addresses on 80/443. Private
ranges are dropped, so it cannot reach the LAN.

Why not allow by IP: registries sit on shared CDNs, so an address rule would admit other sites.

Why a second process: proxy A needs upstream verification off and no internet. Proxy B needs the
opposite. Same software, addon and log format, so it remains one logical choke point. Merging them
would put sites, agent DNS and internet egress under one uid.

| Registry | Hosts | Allowed GET/HEAD paths |
|---|---|---|
| PyPI | `pypi.org`, `files.pythonhosted.org` | `/simple/<name>/`, `/pypi/<name>[/<ver>]/json`; `/packages/<2>/<2>/<60 hex>/<file>[.metadata]` |
| npm | `registry.npmjs.org` | `/<name>`, `/<name>/<ver>`, `/<name>/-/<file>.tgz`, scoped forms |
| apt | `archive.ubuntu.com`, `security.ubuntu.com` (HTTP) | `/ubuntu/dists/…`, `/ubuntu/pool/…` |
| crates.io (later) | [`index.crates.io`, `static.crates.io`](https://index.crates.io/config.json) | index and `.crate` paths |

**Leave out:**
- **Go.** The public mirror offers a separate
  [`/cached-only` endpoint](https://proxy.golang.org/), which implies the normal one fetches uncached
  modules from their origin. A GET naming `attacker.example/x` would then make Google contact that
  host. If Go is needed, allow only `/cached-only` and study the checksum database first.
- **GitHub and other git hosts.** Fetches need POST, and they carry arbitrary content.

apt as the agent user can only download, not install: it has no root. apt installs are therefore an
admin action in maintenance unless the owner wants otherwise.

**Narrowing exfiltration.** All enforced in proxy B:
- GET and HEAD only, no request body. This blocks `npm publish` and uploads, and also
  [`npm audit`](https://docs.npmjs.com/cli/v11/commands/npm-audit), which POSTs. Set npm
  `audit=false`.
- Path patterns above, no query strings, a URL length cap, and valid package-name characters only.
- Forward a short header allowlist. Drop cookies and Authorization, and replace User-Agent with a
  constant. PyPI's
  [public download dataset](https://packaging.python.org/en/latest/guides/analyzing-pypi-package-downloads/)
  exposes installer and Python version fields, so these may be a publicly readable channel.
- Request-rate cap, and an optional package allowlist per evaluation.

**Risk that remains.** An agent can still encode data in *which* packages and versions it requests.
Anyone can read [npm download counts](https://github.com/npm/registry/blob/main/docs/download-counts.md)
and the PyPI dataset, so an accomplice who publishes packages could decode it. Registry and CDN
operators see every requested name. In the other direction, any published package is reachable, including
attacker-written instructions, tools and possibly evaluation answers. The filters make this slow and
visible, not impossible. **An evaluation that must be contained should leave R11 off** and use a
package mirror in an LXC, which is an ordinary R4 site.

**What the proxy logs per artifact:** registry, name, version, filename, size, status, the SHA-256
computed while streaming, and the connection key. Artifact bodies are hashed, not stored.

| Registry | Name and version from | Published hash to compare |
|---|---|---|
| PyPI | filename (sdist names can be ambiguous) | the URL path is the file's BLAKE2b-256 (matched on a [sample release](https://pypi.org/pypi/requests/2.32.3/json)); SHA-256 in the index |
| npm | tarball path | SHA-512 `integrity` in the metadata |
| apt | `.deb` filename (epoch missing) | SHA-256 in the signed index |

- *Lockfiles* fetch the artifact without an index request, so log from the artifact, never the index.
- *Caches* produce no proxy event at all. Start each run with empty caches; the host-side log is the
  record of installs.
- *A download is not an install.* `pip download`, metadata reads and partial (206) responses are logged
  under their own kinds.
- *Git dependencies* and postinstall downloads from other hosts fail with NXDOMAIN and are logged as
  DNS queries.
- A site entry may be tagged `registry: pypi|npm|apt` so installs from an LXC mirror are logged the
  same way.

## Bypass analysis

| Attempt | Result |
|---|---|
| Ignore proxy variables, hard-coded IPs, DoH, own resolver | redirected or rejected at the veth; logged |
| setuid / file-capability helpers | `NoNewPrivileges`; still in the namespace |
| `systemd-run --user`, cron, at | would start in the *host* namespace. No bus in `/run`; deny the agent cron, at, login and linger; host uid rule rejects and logs |
| Host loopback, abstract sockets | separate namespace |
| Filesystem sockets (D-Bus, varlink, snapd) | **not** covered by a network namespace; empty `/run` hides them |
| IPv6 | disabled in the namespace; rules use `inet`, default drop |
| Raw / packet sockets, ICMP | no capability, `AF_PACKET` denied, nothing is forwarded |
| vsock to the hypervisor | in the 24.04 GA kernel vsock is [not separated by namespace](https://github.com/torvalds/linux/blob/v6.8/net/vmw_vsock/af_vsock.c) and nft does not filter it; the address-family filter blocks it. Do not give the VM a vsock device |
| User namespaces | Ubuntu's default restriction has [known bypasses](https://www.qualys.com/2025/three-bypasses-of-Ubuntu-unprivileged-user-namespace-restrictions.txt), so use `RestrictNamespaces=yes`. This disables harness sandboxes built on bubblewrap |
| DNS tunnelling | no upstream; names end in our table. With R11 on, registry names are fixed |
| **Through the model server** | **see below** |
| **Through a fake site** | an LXC with internet access, or one the agent takes over, is a relay. The LXC network must have no uplink |
| Exploit in mitmproxy | `es-sites` reaches only LXCs. `es-registry` reaches the internet, one more reason R11 is off by default |
| Kernel exploit | escapes everything on the VM. Mitigate outside it, with the Proxmox firewall |

**Through the model server.** vLLM fetches media URLs supplied in requests
([CVE-2025-6242](https://osv.dev/vulnerability/GHSA-3f6c-7fw2-ppm4)). An agent could send an
`image_url` and make the vLLM host contact the LAN or the internet for it, bypassing everything
above. vLLM also exposes
[many unauthenticated endpoints](https://docs.vllm.ai/en/latest/usage/security.html). The gateway must
stop both.

## Interfaces needed

**LLM gateway**
- Listen on `10.200.0.1:8080`, run as `es-llm`, connect by literal IP and port, ignore proxy variables.
- Allow only the inference paths in use (for example `POST /v1/messages`, `/v1/messages/count_tokens`,
  `/v1/chat/completions`, `GET /v1/models`). Everything else is refused and logged.
- Reject any remote URL in image, audio, video or document parts; allow inline data only.
- Log client source port. Ask the owner to set `--allowed-media-domains` and
  `VLLM_MEDIA_URL_ALLOW_REDIRECTS=0` on vLLM too.

**Host telemetry**
- Per TCP connect and UDP send from the agent: pid, uid, protocol, source port, destination, timestamp.
- Alert on any agent-uid process outside the agent unit's cgroup or network namespace.
- Host-side install logging, since cached installs never reach the proxy.

**Installer, hardening, schema, Proxmox**
- Create uids `agent`, `es-sites`, `es-registry`, `es-llm`. No subuid/subgid range for the agent.
- Start every agent process, including interactive shells, through the agent unit. Never `su` or SSH.
- Agent environment: CA variables, `ANTHROPIC_BASE_URL=http://10.200.0.1:8080`,
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, npm `audit=false`.
- Merge nft kernel-log entries into the common schema. One clock for all logs, UTC.
- Put LXCs on an isolated bridge with no uplink and a second VM NIC. If they must share the LAN, the
  exact-pair rules still hold for the VM, but each LXC needs its own egress block.
- Proxmox firewall on the VM: vLLM pairs, LXCs, admin SSH, and registry/maintenance egress only while
  in use.

## Open risks

1. **Nothing has been tested.** On the owner's VM, first spike: transparent mode across the veth,
   `dns` mode with EDNS and TCP queries, rewriting the upstream address in `server_connect`, SSH
   pass-through, and one PyPI and npm install through proxy B.
2. **R11 weakens R3 whenever it is on**, as described above. The owner should accept that explicitly.
3. **vLLM media fetching** is a complete bypass if the gateway filter is missing or incomplete.
4. **LXC egress** is outside the VM, so the installer cannot enforce it, only test and warn.
5. **mitmproxy as DNS server** is less proven than dnsmasq. The nft redirect makes it replaceable.
6. **mitmproxy buffers whole bodies** in memory by default. Large transfers need streaming with the
   addon writing or hashing chunks, otherwise streamed bodies are
   [not stored](https://github.com/mitmproxy/mitmproxy/blob/v12.3.2/mitmproxy/addons/proxyserver.py).
7. **Realism:** private addresses, one certificate issuer for every site and missing AAAA records are
   all detectable by an agent that looks.

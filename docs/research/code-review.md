# Adversarial code reviews

Independent reviewers attacked the finished code, not the plans. They had to prove each finding with a script. "Held" means that they tried and failed.

## Model gateway, events, port owner, DNS

**Held:** making vLLM or the gateway reach another address, route or parameter (45 raw HTTP forms, parser differences, smuggling); an accepted request that is missing from the log;
forged log lines (60,000 random bodies and hostile headers); a cut reply that looks complete.

| # | Severity | Finding | Decision |
|---|---|---|---|
| 1 | high | A request with a malformed host kills aiohttp's connection task silently and leaks the socket. In numbers this ends the run | Fix: every such failure is logged and closes the connection; the server caps its open connections itself |
| 2 | high | About 140 connections with unfinished requests exceed the memory limit | Fix: one budget for all bodies in memory, smaller header and queue limits |
| 3 | high | The process is looked up once per connection. If the socket is handed over, later requests name the wrong process | Fix: one lookup per request, and per message for DNS over TCP |
| 4 | medium | A thread with a descriptor table of its own is invisible, so a bystander can be named as the only owner | Fix: threads are searched too; an incomplete search never names a single owner |
| 5 | medium | After `log_space` the agent has ten more seconds and can fill the volume | Fix: SIGKILL at once when the logs are in danger |
| 6 | medium | Large bodies block the event loop, also during shutdown | Fix: checked and compressed in a thread, one large body at a time |
| 7 | medium | A burst of DNS queries is dropped by the kernel and makes the run incomplete | Fix: a queue limited by bytes, a larger receive buffer |
| 8 | unproven | A very large tool schema can slow the model server for everybody | Schemas are capped at 256 KiB; the rest is an accepted limit |
| 9 | low | `"stream": 1` is forwarded but logged as false | Fix: refused |

## Site and registry proxies, firewall rules

**Held:** reaching another address, port or registry path (absolute-form requests, foreign Host and SNI, CONNECT, upgrades, h2c, reused connections; 17,700 registry requests);
ending the run with malformed input (55,000 mutated connections); data that is missing from the log, apart from findings 2 and 3 (99,839 tagged pieces of text).

| # | Severity | Finding | Decision |
|---|---|---|---|
| 1 | high | The process is looked up once per connection and reused | Fix: one lookup per request, chunk and message from the agent |
| 2 | high | A ClientHello reaches a silent site before anything about it is logged | Fix: SNI and ALPN are logged before anything is sent |
| 3 | medium | The reason phrase of a response is not logged | Fix: `reason` in `http.response` |
| 4 | low | Two different paths look alike in the log; long messages of `proxy.log` are cut without a mark | Fix |
| 5 | high | A one-character SNI, or a silent site, leaves connections open for an hour | Fix: cleanup, a deadline for the handshake, a cap in the process |
| 6 | high | 164 HTTP/2 connections use up all descriptors | Fix: no open file per body; `LimitNOFILE=65536` |
| 7 | high | One connection can exceed the memory limit | Fix: limits for request heads, WebSocket messages and send buffers |
| 8 | medium | One small request blocks all others for up to 30 s | Fix: linear instead of quadratic, a limit for the hello |
| 9 | unproven | Closed connections can fill the kernel's connection table and block SSH | Fix: forgotten after 10 s; to be tried on the VM |
| 10 | medium | Registry requests carry about 590 freely chosen bytes in their headers, at any rate | Fix: constant headers. The choice of names remains and is documented; no rate limit, because honest installs are bursts too |

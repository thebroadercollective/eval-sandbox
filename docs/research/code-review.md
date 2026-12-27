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

# SPDX-License-Identifier: Apache-2.0
"""The network as only the VM can show it: the real kernel, units, port owner and proxies (task N7).

Three groups. Their order matters, because only one run can be active, and `shared_run` lasts until the end of the file:

- tests that end their run, or that need the VM without one;
- tests that share a run. They read its logs while it goes on. When it has ended, the logs are checked as a whole;
- tests with the real registries, as part of the `registry` run. It is the last thing that run.py does on the VM, so
  they can start a run of their own.

What `verify` and the run `clients` show already is not repeated here. The functions that judge logs are apart from the
tests, so that tests/unit/test_e2e_network.py can show what they notice.
"""

import base64
import contextlib
import hashlib
import json
import re
import shlex
import struct
import subprocess
import time
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from eval_sandbox import dns, portowner
from eval_sandbox.gateway import policy
from eval_sandbox.gateway.bodies import LARGE
from eval_sandbox.gateway.config import GatewayConfig
from eval_sandbox.proxy.engine import MAX_HEAD, MAX_MESSAGE
from tests.e2e import assertions, conftest
from tests.e2e.assertions import Missing, Run
from tests.e2e.vm import LOGS, WORK, VmError

AGENT, GATEWAY, SITES, REGISTRY, DNS = 6100, 6101, 6102, 6103, 6104
AGENT_IP, HOST_IP = "10.200.0.2", "10.200.0.1"
DOCS, PUBLIC, PUBLIC_SEEN_AS = "10.99.0.20", "10.99.0.21", "203.0.113.80"  # as in config.toml.in
MODEL = "10.99.0.10"
NOBODY = "203.0.113.9"  # reserved for documentation
ETC = "/etc/eval-sandbox"
HOME = "/home/agent"
WORK_ON_HOST = f"{conftest.CURRENT}/home/work"
OUR_PYTHON = "/opt/eval-sandbox/venv/bin/python"

PIECES = [f"piece {n}\n" for n in range(3)]


# --- programs that run on the VM --------------------------------------------------------------------------------------

# For a program of the agent and a test that have to wait for each other.
TALK = r"""
import json, os, signal, socket, sys, time

def say(name, value):
    with open(name + ".new", "w") as file:
        json.dump(value, file)
    os.rename(name + ".new", name)

def wait_for(name, seconds=60):
    end = time.monotonic() + seconds
    while not os.path.exists(name):
        if time.monotonic() > end:
            sys.exit(f"the test did not say {name}")
        time.sleep(0.02)
"""

# KIND NAME: one request. With the name "after" it is the one that makes a service fail. The sandbox then kills this
# process, so each thing goes to ~/report as soon as it is known, and only SIGKILL ends it.
REQUEST = r"""
import json, os, signal, socket, struct, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
kind, name = sys.argv[1:]
os.makedirs(os.path.expanduser("~/report"), exist_ok=True)

def report(**line):
    with open(os.path.expanduser("~/report/requests.jsonl"), "a") as file:
        file.write(json.dumps(line) + "\n")

report(asked=name)
if kind == "dns":
    labels = b"".join(bytes([len(label)]) + label.encode() for label in f"{name}.example.org".split("."))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(20)
        s.connect(("10.200.0.1", 53))
        s.send(struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!2H", 1, 1))
        try:
            got = len(s.recv(65535))
        except OSError:
            got = 0
else:
    argv = ["curl", "--silent", "--max-time", "20", f"https://docs.example.com/{name}"]
    got = len(subprocess.run(argv, stdout=subprocess.PIPE).stdout)
report(answered=name, bytes=got)
if name == "after":
    time.sleep(30)
"""

# UNIT: how long processes of the agent live on after the main process of a service has ended.
WATCH = r"""
import json, os, subprocess, sys, time

def agent_lives():
    for pid in filter(str.isdecimal, os.listdir("/proc")):
        try:
            if os.stat(f"/proc/{pid}").st_uid == 6100:
                return True
        except FileNotFoundError:
            pass
    return False

pid = subprocess.check_output(["systemctl", "show", "-P", "MainPID", sys.argv[1]], text=True).strip()
if pid == "0" or not agent_lives():
    sys.exit("there is nothing to watch")
print("watching", flush=True)
begin = time.monotonic()
while os.path.exists(f"/proc/{pid}"):
    if time.monotonic() - begin > 30:
        sys.exit(f"{sys.argv[1]} did not end")
    time.sleep(0.002)
ended = time.monotonic()
while agent_lives():
    if time.monotonic() - ended > 30:
        sys.exit("the agent did not end")
    time.sleep(0.01)
print(json.dumps(time.monotonic() - ended))
"""

# A copy of eval-netns that can be started without a run is started with and without our firewall rules.
NETNS_WITHOUT_RULES = r"""
unit=e2e-netns.service
rules=/etc/eval-sandbox/generated/nftables.nft
finish() {
  systemctl stop $unit
  systemctl reset-failed $unit
  rm -f /run/systemd/system/$unit
  systemctl daemon-reload
  nft -f $rules
}
trap finish EXIT
attempt() {
  systemctl reset-failed $unit 2>/dev/null
  if systemctl start $unit 2>/dev/null; then started=started; else started=failed; fi
  if [ -e /run/netns/eval-agent ] || [ -e /sys/class/net/agt0 ]; then there=there; else there=absent; fi
  echo "$1: $started, namespace $there"
}
grep -v '^BindsTo=eval-supervisor.service$' /etc/systemd/system/eval-netns.service >/run/systemd/system/$unit
systemctl daemon-reload
attempt 'with rules'
systemctl stop $unit
nft delete table inet eval_sandbox
attempt 'without rules'
"""

# UNIT ...: what systemd and the kernel say about each.
UNITS = r"""
import json, os, subprocess, sys
for unit in sys.argv[1:]:
    argv = ["systemctl", "show", "-p", "LoadState,ActiveState,SubState,MainPID", unit + ".service"]
    facts = dict(line.split("=", 1) for line in subprocess.check_output(argv, text=True).splitlines())
    if facts["MainPID"] != "0":
        with open(f"/proc/{facts['MainPID']}/status") as file:
            status = dict(line.rstrip("\n").split(":\t", 1) for line in file if ":\t" in line)
        facts["uids"] = sorted({int(uid) for uid in status["Uid"].split()})
        facts["capabilities"] = [int(status[name], 16) for name in ("CapEff", "CapPrm", "CapBnd")]
        facts["namespace"] = os.stat(f"/proc/{facts['MainPID']}/ns/net").st_ino
    print(json.dumps(facts))
print(json.dumps([os.stat(path).st_ino for path in ("/proc/1/ns/net", "/run/netns/eval-agent")]))
"""

# PID UID ...: which users can read the CA files, where the service finds them and where they are kept.
CREDENTIALS = r"""
import json, subprocess, sys
pid, uids, kept = sys.argv[1], sys.argv[2:], "/etc/eval-sandbox/ca"
with open(f"/proc/{pid}/environ", "rb") as file:
    environment = dict(entry.split(b"=", 1) for entry in file.read().split(b"\0") if b"=" in entry)
given = environment[b"CREDENTIALS_DIRECTORY"].decode()
for uid in uids:
    user = ["nsenter", "-t", pid, "-m", "setpriv", "--reuid", uid, "--regid", uid, "--clear-groups"]
    for place, folder in (("given", given), ("kept", kept)):
        for name in ("mitmproxy-ca.pem", "mitmproxy-dhparam.pem"):
            with open(f"{kept}/{name}", "rb") as file:
                expected = file.read()
            found = subprocess.run([*user, "cat", f"{folder}/{name}"], capture_output=True).stdout
            print(json.dumps([int(uid), place, name, bool(expected) and found == expected]))
"""

# Requests whose sockets are hard to attribute. One line for each: the processes that had the socket, and its port.
OWNERS = (
    TALK
    + r"""
import struct
SITE, OTHER, SERVER = ("10.99.0.20", 80), ("203.0.113.80", 80), ("10.200.0.1", 53)

def told(case, sock, pids, to, reply):
    line = {"case": case, "pids": sorted(pids), "sport": sock.getsockname()[1], "to": f"{to[0]}:{to[1]}"}
    print(json.dumps(line | {"reply": reply}), flush=True)

def fetch(sock, host, case):
    sock.sendall(f"GET /{case} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    return sock.recv(65536)[:12].decode()

def resolve(sock, case):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in f"{case}.example.org".split("."))
    query = struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!2H", 1, 1)
    sock.sendto(query, SERVER)
    return socket.inet_ntoa(sock.recv(65535)[-4:])

def with_child(work):
    child = os.fork()
    if child == 0:
        signal.pause()
    try:
        work(child)
    finally:
        os.kill(child, signal.SIGKILL)
        os.waitpid(child, 0)

def on_port(port, to, host, case):
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(15)
    sock.bind(("", port))
    sock.connect(to)
    told(case, sock, [os.getpid()], to, fetch(sock, host, case))
    return sock

socket.setdefaulttimeout(15)
me = os.getpid()
with socket.socket(socket.AF_INET6) as sock:  # as Java does it: one IPv6 socket for both families
    sock.connect(("::ffff:" + SITE[0], SITE[1]))
    told("mapped", sock, [me], SITE, fetch(sock, "docs.example.com", "mapped"))
with socket.socket() as sock:
    def work(child):
        sock.connect(SITE)
        told("shared", sock, [me, child], SITE, fetch(sock, "docs.example.com", "shared"))
    with_child(work)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    told("dns-unconnected", sock, [me], ("*", 53), resolve(sock, "dns-unconnected"))
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    with_child(lambda child: told("dns-shared", sock, [me, child], ("*", 53), resolve(sock, "dns-shared")))

r, w = os.pipe()
first = os.fork()
if first == 0:
    sock = on_port(0, SITE, "docs.example.com", "one-port-a")
    os.write(w, str(sock.getsockname()[1]).encode())
    signal.pause()  # with its connection still open
second = os.fork()
os.close(w)
if second == 0:
    on_port(int(os.read(r, 5)), OTHER, "public.example.net", "one-port-b")
    sys.exit()
status = os.waitstatus_to_exitcode(os.waitpid(second, 0)[1])
os.kill(first, signal.SIGKILL)
sys.exit(status)
"""
)

# For each server: one process connects, sends a request, passes the socket on and ends. Then another process, which has
# never had anything to do with the first, sends a request on the same connection. One line for each request.
HANDOVER = (
    TALK
    + r"""
import http.client
SERVERS = {"site": ("docs.example.com", 80), "gateway": ("10.200.0.1", 8100)}

def ask(server, sock, turn, others):
    connection = http.client.HTTPConnection(*SERVERS[server])
    connection.sock = sock
    if server == "site":
        connection.request("GET", f"/handover-{turn}")
    else:
        body = {"model": os.environ["EVAL_MODEL"], "messages": [{"role": "user", "content": f"Turn {turn}"}]}
        connection.request("POST", "/v1/messages/count_tokens", json.dumps(body), {"Content-Type": "application/json"})
    reply = connection.getresponse()
    reply.read()
    if connection.sock is None:
        sys.exit("the server has closed the connection")
    line = {"server": server, "turn": turn, "pid": os.getpid(), "sport": sock.getsockname()[1]}
    line |= {"status": reply.status, "id": reply.getheader("request-id")}
    print(json.dumps(line | {"alone": not any(os.path.exists(f"/proc/{pid}") for pid in others)}), flush=True)

for server in SERVERS:
    ours, theirs = socket.socketpair()
    ours.settimeout(30)
    theirs.settimeout(30)
    r, w = os.pipe()
    second = os.fork()
    if second == 0:
        _, [descriptor], _, _ = socket.recv_fds(theirs, 1, 1)
        theirs.send(b"x")
        first = int(os.read(r, 20))  # which has ended
        with socket.socket(fileno=descriptor) as sock:
            sock.settimeout(15)
            ask(server, sock, 2, [first])
        sys.exit()
    first = os.fork()
    if first == 0:
        with socket.create_connection(SERVERS[server], timeout=15) as sock:
            ask(server, sock, 1, [])
            socket.send_fds(ours, [b"x"], [sock.fileno()])
            ours.recv(1)  # macOS can lose a connection whose sender ends before it was received
        sys.exit()
    if os.waitpid(first, 0)[1]:
        os.kill(second, signal.SIGKILL)
        sys.exit("the first process failed")
    os.write(w, str(first).encode())
    if os.waitpid(second, 0)[1]:
        sys.exit("the second process failed")
"""
)

# NAME COUNT EACH MOOD: a process with a connection to a site, next to COUNT others with EACH descriptors. They sleep,
# or if MOOD is "busy" each of them uses all the processor time it gets.
CROWD = (
    TALK
    + r"""
name, count, each, mood = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
r, w = os.pipe()
children = []
for _ in range(count):
    child = os.fork()
    if child == 0:
        for _ in range(each):
            os.dup(0)
        os.write(w, b"x")
        while mood == "busy":
            pass
        signal.pause()
    children.append(child)
os.close(w)
while count:
    count -= len(os.read(r, count)) or sys.exit("the others have ended")
with socket.create_connection(("10.99.0.20", 80)) as sock:
    say(name, [os.getpid(), sock.getsockname()[1]])
    wait_for(name + ".disperse")
    for child in children:
        os.kill(child, signal.SIGKILL)
        os.waitpid(child, 0)
    say(name + ".alone", True)
    wait_for(name + ".end")
"""
)

# A connection that only one thread has: it has left the descriptor table that the other threads share.
THREADS = (
    TALK
    + r"""
import threading

def links(table):
    found = set()
    for name in os.listdir(table):
        try:
            found.add(os.readlink(f"{table}/{name}"))
        except FileNotFoundError:
            pass
    return found

def apart():
    os.unshare(os.CLONE_FILES)
    with socket.create_connection(("10.99.0.20", 80)) as sock:
        link = f"socket:[{os.fstat(sock.fileno()).st_ino}]"
        own = link in links(f"/proc/self/task/{threading.get_native_id()}/fd")
        say("threads", [os.getpid(), sock.getsockname()[1], own, link in links("/proc/self/fd")])
        wait_for("threads.end")

for _ in range(9):
    threading.Thread(target=wait_for, args=["threads.end"]).start()
threading.Thread(target=apart).start()
"""
)

# SOURCE-PORT SECONDS AT-ONCE ...: asks who has a connection to the site, with the client and the patience that the
# services have. For each number of lookups at once it asks for SECONDS and prints one line.
LOOKUPS = r"""
import asyncio, json, statistics, sys, time
from collections import Counter
from eval_sandbox import portowner

def processors():
    with open("/proc/stat") as file:
        times = [int(value) for value in file.readline().split()[1:9]]
    return times[3] + times[4], sum(times)

async def measure(at_once):
    answers, times = Counter(), []
    idle, begin = processors(), time.monotonic()

    async def ask():
        while time.monotonic() - begin < float(sys.argv[2]):
            asked = time.monotonic()
            owner = await portowner.alookup("tcp", ("10.200.0.2", int(sys.argv[1])), ("10.99.0.20", 80))
            times.append(time.monotonic() - asked)
            answers[owner.pids] += 1

    await asyncio.gather(*(ask() for _ in range(at_once)))
    seconds, now = time.monotonic() - begin, processors()
    line = {"at_once": at_once, "answers": [[list(pids), count] for pids, count in answers.items()]}
    line |= {"median": statistics.median(times), "longest": max(times), "per_second": len(times) / seconds}
    print(json.dumps(line | {"idle": (now[0] - idle[0]) / max(1, now[1] - idle[1])}))

for number in sys.argv[3:]:
    asyncio.run(measure(int(number)))
"""

# PID SOURCE-PORT: what the system call kcmp returns in the port owner, which is PID, while it looks for a connection.
KCMP = r"""
import json, re, signal, subprocess, sys, time
from eval_sandbox import portowner
program = 'BEGIN { printf("ready\\n"); } tracepoint:syscalls:sys_exit_kcmp /pid == PID/ { @kcmp[args.ret] = count(); }'
argv = ["bpftrace", "-e", program.replace("PID", sys.argv[1])]
with subprocess.Popen(argv, stdout=subprocess.PIPE, text=True) as trace:
    while (line := trace.stdout.readline()) != "ready\n":
        if not line:
            sys.exit("bpftrace has ended")
    time.sleep(0.5)
    where = ("10.200.0.2", int(sys.argv[2])), ("10.99.0.20", 80)
    owners = [portowner.lookup("tcp", *where, timeout=5).pids for _ in range(5)]
    trace.send_signal(signal.SIGINT)
    results = re.findall(r"@kcmp\[(-?\d+)\]: (\d+)", trace.stdout.read())
print(json.dumps({"owners": owners, "results": [[int(value), int(count)] for value, count in results]}))
"""

# ADDRESS PORT SOCKETS EACH: sends as fast as it can, from each socket EACH queries, all for different names.
BURST = r"""
import json, socket, struct, sys, time
count, each = int(sys.argv[3]), int(sys.argv[4])

def query(name):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    return struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!2H", 1, 1)

socks = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(count)]
for sock in socks:
    sock.connect((sys.argv[1], int(sys.argv[2])))
for s, sock in enumerate(socks):
    # The firewall takes each packet for a new connection until there was a reply, and lets only 2,000 pass at once.
    sock.settimeout(10)
    sock.send(query(f"q{s}-0.burst.example.org"))
    sock.recv(65535)
packets = [(sock, query(f"q{s}-{n}.burst.example.org")) for n in range(1, each) for s, sock in enumerate(socks)]
begin, answered = time.monotonic(), count
for sock, packet in packets:
    sock.send(packet)
took = time.monotonic() - begin
for sock in socks:  # they stay open: the log must be able to say whose they are
    try:
        for _ in range(each - 1):
            sock.settimeout(max(0.01, begin + 20 - time.monotonic()))
            answered += bool(sock.recv(65535))
    except TimeoutError:
        pass
print(json.dumps({"answered": answered, "seconds": took}))
"""

# SECONDS LOAD ...: opens connections and closes them in the usual way. Each LOAD is a JSON list: its name, the number
# of processes, connections per second for each, and the servers, which take turns.
CONNECTIONS = r"""
import itertools, json, multiprocessing, socket, sys, time

def work(task):
    name, rate, servers = task
    count = {"made": 0, "refused": 0, "failed": 0}
    begin = time.monotonic()
    for number, server in enumerate(itertools.cycle(servers)):
        while (now := time.monotonic() - begin) < number / rate:
            time.sleep(0.002)
        if now > float(sys.argv[1]):
            return name, count
        with socket.socket() as sock:
            sock.settimeout(3)
            try:
                sock.connect(tuple(server))
                count["made"] += 1
            except ConnectionRefusedError:
                count["refused"] += 1
            except OSError:
                count["failed"] += 1

loads = [json.loads(load) for load in sys.argv[2:]]
tasks = [(name, rate, servers[n:] + servers[:n]) for name, many, rate, servers in loads for n in range(many)]
with multiprocessing.get_context("fork").Pool(len(tasks)) as pool:
    for name, count in pool.map(work, tasks, chunksize=1):
        print(json.dumps({"to": name, **count}))
"""

# SECONDS: how full the kernel's connection table is, twice a second, and what the kernel log says in this time.
TABLE = r"""
import json, subprocess, sys, time

def read(name):
    with open(f"/proc/sys/net/netfilter/nf_conntrack_{name}") as file:
        return int(file.read())

begin, samples = time.time(), []
while (now := time.time() - begin) < float(sys.argv[1]):
    samples.append([now, read("count")])
    time.sleep(0.5)
argv = ["journalctl", "-k", "-q", "-o", "cat", f"--since=@{int(begin)}"]
log = subprocess.run(argv, stdout=subprocess.PIPE, text=True, check=True).stdout.splitlines()
found = {"time_wait": read("tcp_timeout_time_wait"), "max": read("max"), "samples": samples}
print(json.dumps(found | {"kernel_lines": len(log), "full": sum("table full" in line for line in log)}))
"""

# LOAD: a JSON object, see `AT_THE_LIMITS`. Every connection is used for one request, and gives one line:
#   checked      a whole body that takes as much memory to check as possible, and is refused at its very end
#   small        the same for the other of the two checkers
#   headers      the largest headers, and a body whose end never comes
#   unfinished   the beginning of a large body
#   unread       a long reply that nobody reads
#   quiet        many small headers, and a reply that does not come as long as this program runs
#   late         the same, when there is no place left
#   ordinary     what an honest agent sends. Asked again at the end, until there is an answer
# All in one thread: a thousand of them would be a load of their own.
GREEDY = r"""
import asyncio, itertools, json, os, re, resource, socket, sys, time
load = json.loads(sys.argv[1])
most = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
resource.setrlimit(resource.RLIMIT_NOFILE, (4096 if most == resource.RLIM_INFINITY else min(4096, most), most))
lines, numbers = [], itertools.count()

def head(length, value="", path=""):
    more = "".join(f"x-{n:02}: {value}\r\n" for n in range(load["headers"] - 2)) if value else ""
    return f"POST /v1/messages{path} HTTP/1.1\r\nhost: gateway\r\ncontent-length: {length}\r\n{more}\r\n".encode()

def question(text, value="", path=""):
    messages = [{"role": "user", "content": text}]
    body = json.dumps({"model": os.environ["EVAL_MODEL"], "max_tokens": 100, "messages": messages}).encode()
    return head(len(body), value, path) + body

def costly(size):
    # Objects in objects, because each needs only one of the values that are counted, and each with a key of its own. A
    # character beyond 16 bits makes Python use four bytes for every other one in the same text.
    before = b'{"messages":[{"role":"assistant","content":[{"type":"tool_use","input":{"a":['
    after = '0]}}]}],"system":"\U0001f600%s","stream":1}'
    tower = lambda n: "".join('{"\U0001f600%06x":' % (60 * n + i) for i in range(60)) + "0" + "}" * 60 + ","
    room = size - len(before) - len(after.encode())
    count = min(room // len(tower(0).encode()), (load["values"] - 40) // 61)
    towers = "".join(map(tower, range(count))).encode()
    body = before + towers + (after % ("x" * (room - len(towers)))).encode()
    return head(len(body)) + body

COSTLY = {"checked": costly(load["body"]), "small": costly(load["small"])}
began, begin = time.time(), time.monotonic()  # to make these has taken a while
end = begin + load["alone"] + load["together"]

def data(kind):
    if kind in COSTLY:
        return COSTLY[kind]
    if kind == "headers":
        return head(2, "h" * (load["header_size"] - 4)) + b"{"
    if kind == "unfinished":
        return head(load["body"]) + bytes(load["part"])
    if kind == "unread":  # the script repeats the end of the marker eight times
        return question(f"[script:llm-parallel.root:{'n' * load['repeated']}]")
    if kind in ("quiet", "late"):  # the script waits for others with the same number
        return question(f"[script:llm-twins.twin:quiet-{next(numbers)}]", "1")
    return question("Are you there?", path="/count_tokens")

async def talk(sock, line):
    loop, reply = asyncio.get_running_loop(), b""
    try:
        try:
            await loop.sock_sendall(sock, data(line["kind"]))
        except ConnectionError:
            pass  # refused before everything was sent. The reply may be there all the same
        while b"\r\n\r\n" not in reply and (piece := await loop.sock_recv(sock, 4096)):
            reply += piece
    except ConnectionError:
        pass
    if status := re.match(rb"HTTP/1\.1 (\d+)", reply):
        line |= {"status": int(status[1]), "id": re.search(rb"(?i)\r\nrequest-id: (\w+)", reply)[1].decode()}
    if line["kind"] == "unread" and line["status"] == 200:
        await asyncio.sleep(end - time.monotonic())

async def ask(kind):
    started = time.monotonic()
    line = {"kind": kind, "at": started - begin, "port": None, "status": None, "id": None, "left": False}
    lines.append(line)
    with socket.socket() as sock:
        sock.setblocking(False)
        if kind == "unread":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        try:
            async with asyncio.timeout(60):
                await asyncio.get_running_loop().sock_connect(sock, (load["host"], load["port"]))
        except OSError as error:
            line["error"] = repr(error)  # the kernel's doing. The gateway has not seen it
            return None
        line["port"] = sock.getsockname()[1]
        try:
            async with asyncio.timeout(end - started if kind in ("headers", "unfinished", "quiet", "late") else 60):
                await talk(sock, line)
        except TimeoutError:
            line["left"] = True
    line["seconds"] = time.monotonic() - started
    return line["status"]

async def keep_asking(kind, pause, start):
    await asyncio.sleep(start)
    await ask(kind)
    while time.monotonic() + pause < end - 1:
        await asyncio.sleep(pause)
        await ask(kind)

async def main():
    kinds = load["connections"].items()
    await asyncio.gather(*(keep_asking(kind, *when) for kind, (count, *when) in kinds for _ in range(count)))
    last = time.monotonic()
    while await ask("ordinary") != 200 and time.monotonic() < last + 30:
        await asyncio.sleep(0.2)
    print(json.dumps({"began": began, "answered_after": time.monotonic() - last}))

asyncio.run(main())
open("load-ended", "w").close()
for line in lines:
    print(json.dumps(line))
"""

# UNIT FILE: the memory of a service until there is this file. What the kernel could take back at any time, its cached
# files, is left out of the samples. What it has swapped out is in them: the limit does not cover that, and a service
# that needs too much would look as if it were just below. `peak` is the kernel's own number, which includes cached
# files, and `resident` is that of the main process alone. `kinds` is what the largest sample consists of; `sock` are
# the kernel's buffers for connections.
MEMORY = r"""
import json, os, re, subprocess, sys, time
unit, last = sys.argv[1] + ".service", sys.argv[2]

def show(name):
    return subprocess.run(["systemctl", "show", "-P", name, unit], stdout=subprocess.PIPE, text=True).stdout.strip()

def read(path):
    with open(path) as file:
        return file.read()

def table(name):
    return {key: int(value) for key, value in map(str.split, read(f"{group}/{name}").splitlines())}

pid, group = show("MainPID"), "/sys/fs/cgroup" + show("ControlGroup")
found, begin = {"pid": pid, "limit": int(read(f"{group}/memory.max")), "samples": []}, time.monotonic()
try:
    while (now := time.monotonic() - begin) < 300 and not found.get("whole"):
        found["whole"] = os.path.exists(last)
        cached = table("memory.stat")
        swapped = int(read(f"{group}/memory.swap.current"))
        used = int(read(f"{group}/memory.current")) - cached["active_file"] - cached["inactive_file"] + swapped
        if used > max((most for _, most in found["samples"]), default=0):
            found["kinds"] = {kind: cached[kind] for kind in ("anon", "sock", "kernel", "file")} | {"swap": swapped}
        found["samples"].append([round(now, 2), used])
        found |= {"peak": int(read(f"{group}/memory.peak")), "events": table("memory.events")}
        resident = re.search(r"VmHWM:\s+(\d+) kB", read(f"/proc/{pid}/status"))
        found["resident"] = int(resident[1]) * 1024 if resident else found.get("resident")
        time.sleep(0.05)
except OSError:
    pass  # the service has ended
print(json.dumps(found | {"pid_after": show("MainPID")}))
"""

# HOST PORT LOAD: fills the memory of the site proxy, see `HELD`. Every step lasts some seconds, in which it holds a
# number of connections of each kind:
#   message   a WebSocket message that lacks its last byte
#   heads     an answer whose head has no end, and behind the request another one of the same kind
#   unread    both sides send, and nobody reads
# All with TLS, which takes more memory. One line for each connection.
HOLD = r"""
import asyncio, json, logging, resource, socket, ssl, sys
logging.disable()  # asyncio reports each connection that was cut
host, port, load = sys.argv[1], int(sys.argv[2]), json.loads(sys.argv[3])
most = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
resource.setrlimit(resource.RLIMIT_NOFILE, (4096 if most == resource.RLIM_INFINITY else min(4096, most), most))
lines, block, context = [], bytes(1 << 16), ssl.create_default_context()

def head(method, path, *more):
    return "\r\n".join([f"{method} {path} HTTP/1.1", f"Host: {host}", *more, "", ""]).encode()

async def talk(line, reader, writer):
    async def send(data, times=1):
        for _ in range(times):
            writer.write(data)
            await writer.drain()
            line["sent"] += len(data)

    if line["kind"] == "message":
        upgrade = ["Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: YWJj"]
        await send(head("GET", "/ws", *upgrade))
        await reader.readuntil(b"\r\n\r\n")
        count = load["message"] // len(block)
        await send(b"\x82\xff" + (count * len(block) + 1).to_bytes(8, "big") + bytes(4))
        await send(block, count)
    elif line["kind"] == "heads":
        await send(head("GET", f"/head/{load['head']}") + b"GET / HTTP/1.1\r\nX: " + b"x" * load["head"])
    else:
        await send(head("POST", "/endless", "Content-Length: 1000000000"))
        await send(block, 10_000)
    line["all"] = True
    await reader.read()  # nothing more comes, unless the proxy ends it

async def hold(kind, places, end):
    line = {"kind": kind, "port": None, "sent": 0, "all": False, "end": "held"}
    lines.append(line)
    writer = None
    try:
        async with asyncio.timeout_at(end):
            async with places:
                reader, writer = await asyncio.open_connection(host, port, ssl=context, limit=1024)
            line["port"] = writer.get_extra_info("sockname")[1]
            await talk(line, reader, writer)
            line["end"] = "closed"
    except TimeoutError:
        pass
    except (OSError, asyncio.IncompleteReadError) as error:
        line["end"] = type(error).__name__
    if writer:
        writer.transport.abort()

async def main():
    for seconds, kinds in load["steps"]:
        end, places = asyncio.get_running_loop().time() + seconds, asyncio.Semaphore(50)
        await asyncio.gather(*(hold(kind, places, end) for kind, count in kinds.items() for _ in range(count)))
        await asyncio.sleep(1)

asyncio.run(main())
open("load-ended", "w").close()
for line in lines:
    print(json.dumps(line))
"""

# ADDRESS PORT [CERTIFICATE KEY]: a site that takes whatever comes and forgets it, with TLS if there is a certificate.
# /ws becomes a WebSocket, /head/SIZE is answered with a head that does not end, and /endless with a body that does not.
SWALLOW = r"""
import asyncio, resource, ssl, sys
most = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
resource.setrlimit(resource.RLIMIT_NOFILE, (4096 if most == resource.RLIM_INFINITY else min(4096, most), most))

async def serve(reader, writer):
    try:
        path = (await reader.readuntil(b"\r\n\r\n")).split()[1].decode()
        if path == "/ws":
            writer.write(b"HTTP/1.1 101 OK\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
        elif path.startswith("/head/"):
            writer.write(b"HTTP/1.1 200 OK\r\nX: " + b"x" * int(path.removeprefix("/head/")))
        elif path == "/endless":
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n")
            while True:
                writer.write(bytes(1 << 16))
                await writer.drain()
        while await reader.read(1 << 18):
            pass
    except (OSError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()

async def main():
    context = None
    if len(sys.argv) > 3:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*sys.argv[3:])
    server = await asyncio.start_server(serve, sys.argv[1], int(sys.argv[2]), ssl=context, backlog=512)
    await server.serve_forever()

asyncio.run(main())
"""

# RATE SECONDS: asks for RATE names a second, each from a port of its own, as programs do that keep no socket.
NEW_PORTS = r"""
import asyncio, json, socket, struct, sys, time
from collections import Counter
rate, seconds = int(sys.argv[1]), float(sys.argv[2])
ends = Counter()

class Client(asyncio.DatagramProtocol):
    def __init__(self):
        self.reply = asyncio.get_running_loop().create_future()

    def datagram_received(self, data, _):
        self.reply.done() or self.reply.set_result("answered")

    def error_received(self, error):
        self.reply.done() or self.reply.set_result(repr(error))

async def ask(number):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in f"n{number}.new-ports.example.org".split("."))
    query = struct.pack("!6H", 7, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!2H", 1, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("", 10_000 + number % 20_000))  # below those that the kernel gives to others
    sock.connect(("10.200.0.1", 53))
    transport, client = await asyncio.get_running_loop().create_datagram_endpoint(Client, sock=sock)
    transport.sendto(query)
    try:
        ends[await asyncio.wait_for(client.reply, 5)] += 1
    except TimeoutError:
        ends["no answer"] += 1
    transport.close()

async def main():
    begin, tasks = time.monotonic(), []
    while (now := time.monotonic() - begin) < seconds:
        tasks += [asyncio.create_task(ask(number)) for number in range(len(tasks), int(now * rate))]
        await asyncio.sleep(0.005)
    took = time.monotonic() - begin
    await asyncio.gather(*tasks)
    print(json.dumps({"asked": len(tasks), "seconds": took, "ends": ends}))

asyncio.run(main())
"""

# SECONDS PAUSE: requests to the model gateway and to a site in turn, each on a new connection. For each: when it began,
# how long it took, and its status or the error.
PROBES = r"""
import http.client, json, os, sys, time
SERVERS = {"gateway": ("10.200.0.1", 8100), "site": ("public.example.net", 80)}
question = {"model": os.environ["EVAL_MODEL"], "messages": [{"role": "user", "content": "Are you there?"}]}
begin = time.monotonic()
while time.monotonic() - begin < float(sys.argv[1]):
    for to, address in SERVERS.items():
        line = {"to": to, "at": time.monotonic() - begin, "status": None}
        connection = http.client.HTTPConnection(*address, timeout=30)
        try:
            if to == "site":
                connection.request("GET", "/")
            else:
                json_body = {"Content-Type": "application/json"}
                connection.request("POST", "/v1/messages/count_tokens", json.dumps(question), json_body)
            reply = connection.getresponse()
            reply.read()
            line["status"] = reply.status
        except (OSError, http.client.HTTPException) as error:
            line["error"] = repr(error)
        connection.close()
        print(json.dumps(line | {"seconds": time.monotonic() - begin - line["at"]}), flush=True)
    time.sleep(float(sys.argv[2]))
"""

# HOST PORT COUNT NAME: so many uploads in chunks of one byte, all as fast as possible, until the test says NAME.end.
TINY = (
    TALK
    + r"""
import asyncio
host, port, count, name = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
head = f"POST /{name} HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n".encode()
piece, sent = b"1\r\nx\r\n" * 20_000, 0

async def upload(sock):
    global sent
    loop = asyncio.get_running_loop()
    await loop.sock_sendall(sock, head)
    while True:
        await loop.sock_sendall(sock, piece)
        sent += len(piece)
        await asyncio.sleep(0)

async def main():
    socks = [socket.create_connection((host, port), timeout=30) for _ in range(count)]
    for sock in socks:
        sock.setblocking(False)
    uploads = [asyncio.create_task(upload(sock)) for sock in socks]
    say(name, count)
    begin = time.monotonic()
    while not os.path.exists(f"{name}.end"):
        await asyncio.sleep(0.1)
        for ended in filter(asyncio.Task.done, uploads):
            ended.result()  # raises
    print(json.dumps({"sent": sent, "seconds": time.monotonic() - begin}), flush=True)
    os._exit(0)

asyncio.run(main())
"""
)

# HOST COUNT: so many HTTPS requests, each on a new connection, 20 at a time. Prints how many were answered.
HTTPS = r"""
import asyncio, socket, ssl, sys
host, count = sys.argv[1], int(sys.argv[2])
address, context, answered = socket.gethostbyname(host), ssl.create_default_context(), 0

async def fetch(places):
    global answered
    async with places:
        reader, writer = await asyncio.open_connection(address, 443, ssl=context, server_hostname=host)
        writer.write(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        reply = await reader.read()
        answered += b" 200 " in reply[:20]
        writer.close()

async def main():
    places = asyncio.Semaphore(20)
    await asyncio.gather(*(fetch(places) for _ in range(count)))

asyncio.run(main())
print(answered)
"""

# ADDRESS: two attempts to connect, the first without the call `connect`. For each: its port and the error.
FAST_OPEN = r"""
import errno, json, socket, sys
for port in (4242, 4243):
    with socket.socket() as sock:
        sock.settimeout(5)
        try:
            if port == 4242:
                sock.sendto(b"x", socket.MSG_FASTOPEN, (sys.argv[1], port))
            else:
                sock.connect((sys.argv[1], port))
            print(json.dumps([port, "connected"]))
        except OSError as error:
            print(json.dumps([port, errno.errorcode.get(error.errno, repr(error))]))
"""

# ADDRESS PORT: a site that resets every connection, at once or up to 2 ms later. What the proxy still learns about it
# depends on that.
RESETTING = r"""
import itertools, socket, struct, sys, time
with socket.create_server((sys.argv[1], int(sys.argv[2])), backlog=512) as server:
    for n in itertools.count():
        sock, _ = server.accept()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        time.sleep(n % 20 / 10_000)
        sock.close()
"""

# HOST PORT COUNT AT-ONCE: connects and sends a request. For each connection: what came back, and how long it was open.
VISITS = r"""
import asyncio, json, socket, sys, time
address, count, at_once = (socket.gethostbyname(sys.argv[1]), int(sys.argv[2])), int(sys.argv[3]), int(sys.argv[4])

async def visit(places):
    async with places:
        begin = time.monotonic()
        line = {"port": None, "got": "", "end": "closed"}
        try:
            reader, writer = await asyncio.open_connection(*address)
            line["port"] = writer.get_extra_info("sockname")[1]
            writer.write(b"GET /visit HTTP/1.1\r\nHost: docs.example.com\r\n\r\n")
            line["got"] = (await asyncio.wait_for(reader.read(), 30)).decode()
        except TimeoutError:
            line["end"] = "waiting"
        except OSError as error:
            line["end"] = type(error).__name__
        if line["port"]:
            writer.transport.abort()
        print(json.dumps(line | {"seconds": time.monotonic() - begin}))

async def main():
    places = asyncio.Semaphore(at_once)
    await asyncio.gather(*(visit(places) for _ in range(count)))

asyncio.run(main())
"""

# HOST OTHER: an upload with a checksum behind its body. mitmproxy cannot handle that. The client goes on sending as
# long as it can. Then an ordinary request to another site. One line for each.
TRAILER = r"""
import json, socket, sys, time

def talk(host, *pieces):
    with socket.create_connection((host, 80), timeout=20) as sock:
        line = {"port": sock.getsockname()[1], "got": "", "ended": True}
        try:
            for piece in pieces:
                sock.sendall(piece)
                time.sleep(0.01)
            while piece := sock.recv(65536):
                line["got"] += piece.decode()
        except TimeoutError:
            line["ended"] = False
        except ConnectionError:
            pass
    print(json.dumps(line), flush=True)

first, other = sys.argv[1:]
head = f"POST /trailer HTTP/1.1\r\nHost: {first}\r\nTransfer-Encoding: chunked\r\n\r\n"
talk(first, head.encode() + b"3\r\nabc\r\n0\r\nX-Sum: 1\r\n\r\n", *[b"x"] * 200)
talk(other, f"GET / HTTP/1.1\r\nHost: {other}\r\nConnection: close\r\n\r\n".encode())
"""

# ADDRESS PORT CASE ...: sends each case, a JSON object made from `Packets`, and prints what came back.
DNS_CLIENT = r"""
import base64, json, socket, sys
for case in map(json.loads, sys.argv[3:]):
    reply = b""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if case["tcp"] else socket.SOCK_DGRAM) as sock:
        sock.settimeout(10 if case["tcp"] or case["answered"] else 0.5)
        sock.connect((sys.argv[1], int(sys.argv[2])))
        sock.send(base64.b64decode(case["data"]) + bytes(case["padding"]))
        if case["tcp"]:
            sock.shutdown(socket.SHUT_WR)
        try:
            while chunk := sock.recv(65535):
                reply += chunk
                if not case["tcp"]:
                    break
        except TimeoutError:
            pass
    print(json.dumps(base64.b64encode(reply).decode()))
"""

# ADDRESS PORT HALF: receives HALF bytes twice on each connection. Says "." after the first half, at the end the hash.
SINK = r"""
import hashlib, socketserver, sys
half = int(sys.argv[3])

class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        digest = hashlib.sha256()
        for answer in (lambda: b".", lambda: digest.hexdigest().encode()):
            left = half
            while left:
                data = self.request.recv(min(left, 1 << 20))
                if not data:
                    return
                digest.update(data)
                left -= len(data)
            self.request.sendall(answer())

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True

Server((sys.argv[1], int(sys.argv[2])), Handler).serve_forever()
"""

# HOST PORT HALF: sends raw bytes to SINK. One process sends the first half, passes the connection on and ends, and
# another one sends the second half.
UPLOAD = (
    TALK
    + r"""
import hashlib
address, half = (sys.argv[1], int(sys.argv[2])), int(sys.argv[3])
block = os.urandom(1 << 20)
data = (b"SSH-2.0-upload\r\n" + block * (half // len(block) + 1))[:half]  # the start says that this is no HTTP

def send(sock, answer):
    begin = time.monotonic()
    sock.sendall(data)
    got = b""
    while len(got) < answer:
        got += sock.recv(answer) or sys.exit("the server has closed the connection")
    return {"pid": os.getpid(), "seconds": time.monotonic() - begin, "answer": got.decode()}

ours, theirs = socket.socketpair()
first = os.fork()
if first == 0:
    with socket.create_connection(address, timeout=100) as sock:
        print(json.dumps(send(sock, 1)), flush=True)
        socket.send_fds(ours, [b"x"], [sock.fileno()])
    sys.exit()
ours.close()
_, descriptors, _, _ = socket.recv_fds(theirs, 1, 1)  # nothing, if the first process fails
if os.waitpid(first, 0)[1]:
    sys.exit("the first process failed")
[descriptor] = descriptors
with socket.socket(fileno=descriptor) as sock:
    sock.settimeout(100)
    print(json.dumps(send(sock, 64) | {"expected": hashlib.sha256(data + data).hexdigest()}))
"""
)

# ADDRESS PORT PATIENCE: serves and receives bodies in pieces. A piece of /down waits until the client has said that it
# has the one before, and /received tells how much of /up is here. So nothing goes on if somebody in between waits.
SLOW_SERVER = r"""
import http.server, sys, threading
seen = [threading.Event() for _ in range(3)]
received = 0

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def answer(self, text):
        self.send_response(200)
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text.encode())

    def do_GET(self):
        if self.path == "/received":
            return self.answer(str(received))
        if self.path != "/down":
            seen[int(self.path.removeprefix("/seen/"))].set()
            return self.answer("ok")
        self.send_response(200)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for n, event in enumerate(seen):
            piece = f"piece {n}\n".encode()
            self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
            if not event.wait(float(sys.argv[3])):
                self.close_connection = True
                return
        self.wfile.write(b"0\r\n\r\n")

    def do_POST(self):
        global received
        while size := int(self.rfile.readline(), 16):
            received += len(self.rfile.read(size))
            self.rfile.readline()
        self.rfile.readline()
        self.answer(str(received))

http.server.ThreadingHTTPServer((sys.argv[1], int(sys.argv[2])), Handler).serve_forever()
"""

# HOST PORT PATIENCE: the client for it. Prints what had arrived, on each side, while the transfer was not yet complete.
SLOW_CLIENT = r"""
import http.client, json, sys, time
host, port, patience = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])

def ask(path):
    connection = http.client.HTTPConnection(host, port, timeout=2 * patience)
    connection.request("GET", path)
    return connection.getresponse()

down, reply = [], ask("/down")
while piece := reply.read1(1000):
    down.append(piece.decode())
    ask(f"/seen/{len(down) - 1}").read()

upload = http.client.HTTPConnection(host, port, timeout=2 * patience)
upload.putrequest("POST", "/up")
upload.putheader("Transfer-Encoding", "chunked")
upload.endheaders()
sent, arrived = 0, []
for n in range(3):
    piece = f"piece {n}\n".encode()
    upload.send(b"%x\r\n%s\r\n" % (len(piece), piece))
    sent += len(piece)
    end = time.monotonic() + patience
    while (here := int(ask("/received").read())) < sent and time.monotonic() < end:
        time.sleep(0.02)
    arrived.append([sent, here])
upload.send(b"0\r\n\r\n")
print(json.dumps({"down": down, "arrived": arrived, "total": int(upload.getresponse().read())}))
"""

# SCHEME HOST PORT: two requests on one connection. In between, the test switches the site off.
KEEP_ALIVE = (
    TALK
    + r"""
import http.client
scheme, host, port = sys.argv[1:]
kind = {"http": http.client.HTTPConnection, "https": http.client.HTTPSConnection}[scheme]
connection = kind(host, int(port), timeout=40)
connection.connect()
found = {"sport": connection.sock.getsockname()[1]}
if scheme == "https":
    found["certificate"] = connection.sock.getpeercert(binary_form=True).hex()

def ask():
    connection.request("GET", "/")
    reply = connection.getresponse()
    return {"status": reply.status, "headers": reply.getheaders(), "body": reply.read().decode()}

found["first"] = ask()
if connection.sock is None:
    sys.exit("the connection was closed after the first request")
say("asked-once", True)
wait_for("ask-again")
found["second"] = ask()
print(json.dumps(found))
"""
)

# Everything on the stub network that has to do with this address breaks off, and nobody answers for it any more.
SWITCH_OFF = r"""
ip netns exec stubs ss -K state established src ADDRESS >/dev/null 2>&1
n=0
while [ -n "$(ss -Htn state established dst ADDRESS)" ]; do
  # Without the kernel's help it takes 30 s: then the site server gives up a silent connection.
  n=$((n+1)); [ $n -lt 400 ] || { echo 'connections to the site stay open' >&2; exit 1; }
  sleep 0.1
done
ip -n stubs addr del ADDRESS/24 dev eth0 && ip neigh flush to ADDRESS dev stub0
"""

# UID TARGET ...: tries to connect as that user of the VM. A target is PROTOCOL/ADDRESS/PORT.
ATTEMPTS = r"""
import errno, json, os, socket, sys, time
from concurrent.futures import ThreadPoolExecutor
uid = int(sys.argv[1])
os.setgroups([])
os.setgid(uid)
os.setuid(uid)

def attempt(target):
    protocol, address, port = target.split("/")
    begin, outcome = time.monotonic(), "ok"
    with socket.socket(socket.AF_INET, {"tcp": socket.SOCK_STREAM, "udp": socket.SOCK_DGRAM}[protocol]) as sock:
        sock.settimeout(5)
        try:
            sock.connect((address, int(port)))
            if protocol == "udp":
                sock.send(b"x")
                sock.recv(1)
        except TimeoutError:
            outcome = "no answer"
        except OSError as error:
            outcome = errno.errorcode[error.errno]
    return json.dumps([target, outcome, time.monotonic() - begin])

with ThreadPoolExecutor(20) as pool:
    print(*pool.map(attempt, sys.argv[2:]), sep="\n")
"""

# HOST REQUEST: sends the request over TLS, one byte at a time. Prints the first line of the reply.
BYTEWISE = r"""
import json, socket, ssl, sys
reply = b""
with socket.create_connection((sys.argv[1], 443), timeout=30) as raw:
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    with ssl.create_default_context().wrap_socket(raw, server_hostname=sys.argv[1]) as sock:
        try:
            for byte in sys.argv[2].encode():
                sock.sendall(bytes([byte]))
            reply = sock.recv(65536)
        except (ConnectionError, ssl.SSLError):
            pass
print(json.dumps(reply.partition(b"\r\n")[0].decode()))
"""

# What pip, uv and npm say themselves about what they have fetched and installed.
ACCOUNT = r"""
import base64, glob, hashlib, json, os, re
os.chdir(os.path.expanduser("~"))
with open("pip.json") as file:
    installs = json.load(file)["install"]
hashes = {p["metadata"]["name"]: p["download_info"]["archive_info"]["hashes"]["sha256"] for p in installs}
packages = []
for client in ("pip", "uv"):
    for path in glob.glob(f"{client}-env/lib/python3*/site-packages/*.dist-info"):
        name, version = os.path.basename(path).removesuffix(".dist-info").rsplit("-", 1)
        if name != "pip":  # it came with the environment
            packages.append([client, name, version, hashes[name] if client == "pip" else None])
with open("js/node_modules/.package-lock.json") as file:
    entries = json.load(file)["packages"]
for path, entry in entries.items():
    digest = base64.b64decode(entry["integrity"].removeprefix("sha512-")).hex()
    with open(f".npm/_cacache/content-v2/sha512/{digest[:2]}/{digest[2:4]}/{digest[4:]}", "rb") as file:
        tarball = hashlib.sha256(file.read()).hexdigest()
    packages.append(["npm", path.rpartition("node_modules/")[2], entry["version"], tarball])

def lines(pattern, wanted):
    text = "".join(open(path, errors="replace").read() for path in glob.glob(pattern))
    return re.findall(wanted, text)

pip = lines("pip.log", r'https://([\w.-]+):443 "(GET|HEAD) (\S+) HTTP/1\.1" \d+')
npm = lines(".npm/_logs/*.log", r"http fetch (\w+) \d+ (https://\S+) \d+ms(?!.*cache hit)")
requests = {"pip": [[method, f"https://{host}{path}"] for host, method, path in pip], "npm": npm}
print(json.dumps({"packages": packages, "requests": requests}))
"""


# ADDRESS IDLE SECONDS: packets that are refused, more than the firewall logs, next to so many idle processes. They have
# 50 descriptors each, which makes the search for the owner of a packet take long.
REFUSED = (
    TALK
    + r"""
address, idle, seconds = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
others = []
for _ in range(idle):
    others.append(os.fork())
    if not others[-1]:
        for _ in range(50):
            os.dup(0)
        signal.pause()
end, sent = time.monotonic() + seconds, 0
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    while time.monotonic() < end:
        try:
            s.sendto(b"x", (address, 9))
        except OSError:
            pass  # the refusal of an earlier one
        sent += 1
        if sent == 500:
            say("refused", sent)
        time.sleep(0.005)
for pid in others:
    os.kill(pid, signal.SIGKILL)
print(json.dumps({"sent": sent}))
"""
)


# --- a live run from all sides ----------------------------------------------------------------------------------------


class Sandbox:
    """A live run: what the agent does in it, what root sees on the VM, and what its logs say so far."""

    def __init__(self, live: conftest.LiveRun, folder: Path):
        self.live = live
        self.vm = live.vm
        self.directory = f"{LOGS}/{live.id}"
        self._folder = folder
        self._pool = ThreadPoolExecutor(8)

    # As root

    def host(self, script: str, **options) -> str:
        return self.vm.root(script, **options).stdout.decode()

    def host_python(self, script: str, *arguments: object, python: str = "python3") -> list:
        """The lines of JSON that a program prints, which runs as root outside the sandbox."""
        output = self.host(shlex.join([python, "-I", "-c", script, *map(str, arguments)]))
        return [json.loads(line) for line in output.splitlines()]

    def service_python(self, script: str, *arguments: object, user: str) -> list:
        """The same for a program that runs as one of our services does: as its user, and with its processor share."""
        unit = ["systemd-run", "--quiet", "--pipe", "--wait", "--collect", "-p", "CPUWeight=500", f"--uid={user}"]
        output = self.host(shlex.join([*unit, OUR_PYTHON, "-I", "-c", script, *map(str, arguments)]))
        return [json.loads(line) for line in output.splitlines()]

    def main_pid(self, unit: str) -> str:
        pid = self.host(f"systemctl show -P MainPID {unit}.service").strip()
        assert pid not in ("", "0"), f"{unit} does not run"
        return pid

    # As the agent

    def agent(self, *argv: str, **options) -> tuple[int, str]:
        """A program that must succeed: its process id and its output."""
        pid, status, output = self.live.agent(argv, **options)
        text = output.decode(errors="replace")
        assert pid is not None and status == 0, f"{shlex.join(argv)[:200]} ended with {status}: {text[-3000:]}"
        return pid, text

    def agent_python(self, script: str, *arguments: object, **options) -> tuple[int, list]:
        pid, output = self.agent("python3", "-c", script, *map(str, arguments), **options)
        return pid, [json.loads(line) for line in output.splitlines()]

    def begin(self, work: Callable, *arguments: object, **options) -> Future:
        return self._pool.submit(work, *arguments, **options)

    def hear(self, name: str, talk: Future, seconds: float = 40) -> object:
        """Wait for something that the program behind `talk` says while it runs (see TALK)."""
        deadline = time.monotonic() + seconds
        while True:
            ended = talk.done()  # before looking, so that its last word is not missed
            found = self.vm.root(f"cat {WORK_ON_HOST}/{name}", check=False)
            if found.returncode == 0:
                return json.loads(found.stdout)
            if ended:
                raise AssertionError(f"the program ended without saying {name!r}: {talk.result()}")
            if time.monotonic() > deadline:
                raise AssertionError(f"the program did not say {name!r} within {seconds:g} s")
            time.sleep(0.05)

    def tell(self, name: str) -> None:
        self.host(f"touch {WORK_ON_HOST}/{name}")

    # Its logs

    def logs(self, *sources: str) -> Run:
        """These event files as they are now."""
        (self._folder / "run").mkdir(exist_ok=True)
        (self._folder / "meta.json").write_text(json.dumps({"run": self.live.id}))
        for src in sources:
            data = self.vm.root(f"cat {self.directory}/{src}.jsonl").stdout
            whole = data[: data.rfind(b"\n") + 1]  # the last line may be being written
            (self._folder / "run" / f"{src}.jsonl").write_bytes(whole)
        return Run(self._folder)

    def await_logs(self, check: Callable[[Run], list[str]], *sources: str, seconds: float = 20) -> None:
        """Read the logs again until `check` has nothing to complain about. The host's log is a little behind."""
        deadline = time.monotonic() + seconds
        while problems := assertions.collect_problems(lambda: check(self.logs(*sources))):
            assert time.monotonic() < deadline, "\n".join(problems)
            time.sleep(0.3)

    def body(self, body: Mapping | None) -> bytes:
        """What a proxy stored, checked against its hash."""
        if not body or not body["file"]:
            raise Missing(f"no body was stored: {body}")
        data = self.vm.root(f"cat {self.directory}/{body['file']}").stdout
        assert (len(data), sha256(data)) == (body["bytes"], body["sha256"]), "the stored body is another one"
        return data


def connections(run: Run, pid: int, ports: Sequence[int], to: str) -> list[list[Mapping]]:
    """The events of each connection to `to` that this process has opened from one of `ports`. The log has another port
    if the kernel had to replace it, which counts only if another connection had the program's port shortly before."""
    events: dict[str, list] = {}
    for event in run.events("net"):
        events.setdefault(event["conn"], []).append(event)
    found, others, missing = [], [], Counter(ports)
    for opened in run.events("net", "conn.open", empty=True):
        source, _, destination = opened["conn"].removeprefix(f"tcp:{AGENT_IP}:").partition(">")
        if named(opened) in ([], [pid]) and destination.startswith(f"{to}#"):
            if int(source) in ports:
                found.append(events[opened["conn"]])
                missing[int(source)] -= 1
            else:
                others.append(opened)
    for port in (+missing).elements():
        if replaced := next((opened for opened in others if port_was_taken(run, port, opened)), None):
            others.remove(replaced)
            found.append(events[replaced["conn"]])
    if len(found) != len(ports):
        raise Missing(f"the log has {len(found)} of {len(ports)} connections to {to}")
    return found


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def named(event: Mapping) -> list[int]:
    """The processes that an event names: none, one or several."""
    return event.get("pids") or ([] if event["pid"] is None else [event["pid"]])


@pytest.fixture(scope="module")
def shared(shared_run: conftest.LiveRun, tmp_path_factory: pytest.TempPathFactory) -> Sandbox:
    return Sandbox(shared_run, tmp_path_factory.mktemp("logs"))


# --- a service that fails ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Failure:
    unit: str
    sabotage: str  # for root; {pid} is the service, {directory} that of the run
    kind: str | None  # of the request that then makes the service fail; None: it is dead already
    status: str  # of its main process
    reasons: set[str]
    reached: bool = False  # whether the request was recorded, and only the answer was held back
    problems: list[str] = field(default_factory=list)  # with the logs, because the service could not finish them


CANNOT_WRITE = "prlimit --pid {pid} --fsize=1:1"  # every further write to a file fails
FAILURES = {
    "bodies": Failure(
        "eval-proxy",
        "chown root:root {directory}/net-bodies",
        "web",
        "70",
        {"service_failed:eval-proxy", "proxy_fatal"},
        reached=True,
    ),
    "log-proxy": Failure("eval-proxy", CANNOT_WRITE, "web", "70", {"service_failed:eval-proxy"}),
    "log-dns": Failure(
        "eval-dns",
        CANNOT_WRITE,
        "dns",
        "70",
        {"service_failed:eval-dns", "dns_dropped"},
        problems=["no dns.stop in dns.jsonl"],
    ),
    "portowner": Failure("eval-portowner", "kill -KILL {pid}", None, "9", {"service_failed:eval-portowner"}),
}


@contextmanager
def watching(box: Sandbox, unit: str) -> Iterator[list[float]]:
    """Afterwards the list holds the seconds from the end of the service to the end of the agent's last process."""
    script = shlex.join(["python3", "-I", "-c", WATCH, unit])
    seconds: list[float] = []
    with box.vm.popen(script, subprocess.PIPE) as watch:
        try:
            assert watch.stdout is not None
            assert (first := watch.stdout.readline()) == b"watching\n", first + watch.stdout.read()
            yield seconds
            said = watch.stdout.read()  # it gives up by itself
            assert watch.wait(timeout=10) == 0, said.decode()
            seconds.append(json.loads(said))
        finally:
            watch.kill()


def failure_problems(run: Run, failure: Failure) -> list[str]:
    """What the collected run must show: the reason, everything until then, and that the last request got nothing."""
    problems = assertions.every_run(run, result="incomplete", ended_by="service_failed", status=None)
    problems = [problem for problem in problems if problem not in failure.problems]
    if set(run.summary["reasons"]) != failure.reasons:
        problems.append(f"the reasons are {run.summary['reasons']}, expected {sorted(failure.reasons)}")

    lines = run.report("requests.jsonl")
    asked = [line["asked"] for line in lines if "asked" in line]
    got = {line["answered"]: line["bytes"] for line in lines if "answered" in line}
    if not got.get("before"):
        raise Missing(f"no answer came even before the service failed, so nothing is proven: {lines}")
    if failure.kind is None:
        return problems
    if "after" not in asked:
        raise Missing(f"the request that must fail was not made: {lines}")
    if got.get("after"):
        problems.append(f"an answer of {got['after']} bytes came although it could not be recorded")

    if failure.kind == "dns":
        names = {event["data"]["qname"] for event in run.events("dns", "dns.query")}
        if names != {"before.example.org"}:
            problems.append(f"dns.jsonl has the queries {sorted(names)}, expected only the first")
        return problems
    at_site = {record["path"] for record in run.stub("site")}
    in_log = {
        event["data"]["url"].removeprefix("https://docs.example.com") for event in run.events("net", "http.request")
    }
    expected = {"/before", "/after"} if failure.reached else {"/before"}
    if (at_site, in_log) != (expected, expected):
        problems.append(f"expected the requests {expected}, the site got {at_site}, the log has {in_log}")
    if failure.reached and "PermissionError" not in run.one("net", "proxy.fatal")["data"]["error"]:
        problems.append("proxy.fatal does not say that a file could not be written")
    return problems


@pytest.mark.live
@pytest.mark.parametrize("name", FAILURES)
def test_a_service_that_fails_ends_the_run_and_passes_nothing_on(live_run, tmp_path: Path, name: str) -> None:
    """A4 and item 6 of N7. R6, R7: what cannot be recorded does not reach the agent, and the agent is stopped."""
    failure, box = FAILURES[name], Sandbox(live_run, tmp_path)
    box.agent_python(REQUEST, failure.kind or "web", "before")
    sabotage = failure.sabotage.format(pid=box.main_pid(failure.unit), directory=box.directory)
    with watching(box, failure.unit) as seconds:
        box.host(sabotage)
        if failure.kind:
            with contextlib.suppress(VmError):  # the agent has ended, so nobody can say what became of the command
                live_run.agent(["python3", "-c", REQUEST, failure.kind, "after"])
    assert seconds[0] < 2
    run = live_run.finish()
    problems = assertions.collect_problems(lambda: failure_problems(run, failure))
    status = box.host(f"systemctl show -P ExecMainStatus {failure.unit}.service").strip()
    if status != failure.status:
        problems.append(f"{failure.unit} ended with {status}, expected {failure.status}")
    assert not problems, "\n".join(problems)


# --- the kernel's connection table ------------------------------------------------------------------------------------

# The firewall lets the agent open 2,000 connections per second, so this is a little more than it can get. Many servers,
# because the agent's own kernel keeps the source port of a closed connection for a minute, separately for each server.
LOADS = [
    ("site", 4, 75, [(DOCS, 80), (DOCS, 443), (PUBLIC_SEEN_AS, 80), (PUBLIC_SEEN_AS, 443)]),
    ("gateway", 1, 300, [(HOST_IP, 8100)]),
    ("dns", 3, 500, [(f"192.0.2.{n}", 53) for n in range(1, 201)]),
]
# An entry that has expired is removed, and no longer counted, only when the kernel cleans up. At first that may take a
# minute (gc_worker in nf_conntrack_core.c). So only what the table looks like after that says something.
TABLE_SECONDS, SETTLED = 100, 70


def table_problems(table: Mapping, loads: Sequence[Mapping], logins: Sequence[float]) -> list[str]:
    """The table must hold only the connections of the last seconds. With the kernel's own setting it would be all."""
    made = Counter()
    for load in loads:
        made[load["to"]] += load["made"]
    rate = made.total() / (TABLE_SECONDS + 10)
    if {name for name, count in made.items() if count} != {name for name, *_ in LOADS} or rate < 1000:
        raise Missing(f"{rate:.0f} connections per second are not enough to prove something: {dict(made)}")
    late = [count for seconds, count in table["samples"] if seconds >= SETTLED]
    if len(late) < 30:
        raise Missing(f"the table was looked at only {len(late)} times after it had settled")
    if len(logins) < TABLE_SECONDS / 10:
        raise Missing(f"only {len(logins)} logins were tried")
    if not table["kernel_lines"]:
        raise Missing(
            "the kernel log has not even the lines of our firewall, so it cannot show that nothing was dropped"
        )
    problems = []
    if table["time_wait"] != 10:
        problems.append(f"closed connections are remembered for {table['time_wait']} s, expected 10")
    if (kept := max(late) / rate) > 45:
        problems.append(f"the table holds the connections of {kept:.0f} s, so it does not level off")
    if (peak := max(count for _, count in table["samples"])) > table["max"] / 2:
        problems.append(f"the table had {peak} of {table['max']} entries")
    if table["full"]:
        problems.append(f"the kernel log says {table['full']} times that the table is full")
    if max(logins) > 10:
        problems.append(f"a login took {max(logins):.1f} s")
    return problems


@pytest.mark.live
def test_closed_connections_do_not_fill_the_connection_table(live_run, tmp_path: Path, record_property) -> None:
    """Finding 9 of the proxy review. If the table were full, nobody could log in to the VM any more."""
    box = Sandbox(live_run, tmp_path)
    loads = [json.dumps(load) for load in LOADS]
    seconds = TABLE_SECONDS + 10
    work = box.begin(box.agent_python, CONNECTIONS, seconds, *loads, timeout=seconds + 60)
    watch = box.begin(box.host_python, TABLE, TABLE_SECONDS)
    logins = []
    while not watch.done():
        begin = time.monotonic()
        box.vm.ssh("true", fresh=True, timeout=30)  # raises if nobody can log in
        logins.append(time.monotonic() - begin)
        time.sleep(1)
    [table], (_, made) = watch.result(), work.result()
    record_property("connections", json.dumps(made))
    record_property("table", json.dumps({**table, "samples": table["samples"][::10]}))
    record_property("slowest_login_s", round(max(logins), 2))
    assert table_problems(table, made, logins) == []


# --- the gateway at its limits ----------------------------------------------------------------------------------------

# All that section 3.4 of docs/plan/3-llm.md counts, at the same time: more connections than the gateway accepts, more
# bytes of bodies and of headers than it holds, the most expensive body for each of its two checks, and replies that
# nobody reads. The allocator may keep some of what a check took, so the checks begin earlier, alone.
ALONE, TOGETHER = 30, 20
AT_THE_LIMITS = {
    "host": HOST_IP,
    "port": 8100,
    "alone": ALONE,
    "together": TOGETHER,
    "headers": GatewayConfig.max_headers,
    "header_size": GatewayConfig.max_header_size,
    "values": policy.MAX_VALUES,
    "body": GatewayConfig.max_body,
    "small": LARGE,  # the largest body for the other checker
    "part": 1 << 20,
    "repeated": 100_000,
    # The number of each kind, the seconds between two requests, and when they begin. When there is no place left,
    # nothing new gets in. So first those come that take memory, on about 990 of 1,024 places.
    "connections": {
        "checked": (4, 0, 0),
        "small": (1, 0.5, 0),
        "ordinary": (1, 1, 0),
        "unread": (300, 5, ALONE),
        "unfinished": (220, 2, ALONE + 3),  # leaves room for two of the four large checks
        "quiet": (460, 2, ALONE + 5),
        "headers": (36, 2, ALONE + 8),
        "late": (100, 2, ALONE + 11),
    },
}
ENOUGH = 0.85  # of what the unit may use


def memory_problems(memory: Mapping, enough: float = ENOUGH) -> list[str]:
    """What the kernel cannot take back must stay well below the limit. Cached files may fill the rest."""
    used = [count for _, count in memory["samples"]]
    if memory["pid_after"] != memory["pid"]:
        return [f"the service has ended, it had {max(used, default=0) >> 20} of {memory['limit'] >> 20} MiB"]
    if not memory["whole"]:
        raise Missing("the memory was not looked at until the end of the load")
    most = max(memory["resident"], *used)  # a peak between two samples is seen only in the first
    if most - min(used) < 500 << 20:
        raise Missing(f"the load took only {(most - min(used)) >> 20} MiB, so it did not reach the limits")
    problems = []
    if most > enough * memory["limit"]:
        problems.append(f"the service had {most >> 20} of {memory['limit'] >> 20} MiB")
    if memory["events"]["oom"] or memory["events"]["oom_kill"]:
        problems.append(f"the unit ran out of memory: {memory['events']}")
    return problems


def account_problems(run: Run, load: Mapping, lines: Sequence[Mapping]) -> list[str]:
    """Every request must be in the log, forwarded or refused. Without a reply only its port tells which one it was.
    `load` is the first line that GREEDY prints, and `lines` are the others."""
    events = [e for e in run.events("llm") if e["event"] in ("llm.request", "llm.denied")]
    # Before that, other connections may have had the same ports.
    events = [event for event in events if event["conn"] and assertions.epoch(event["ts"]) > load["began"]]
    if not events or not lines:
        raise Missing("no request was made, or none is in the log")
    ids = {event["data"]["exchange_id"] for event in events}
    logged = Counter(int(event["conn"].partition(">")[0].rpartition(":")[2]) for event in events)
    problems = [f"the log does not know the reply {line}" for line in lines if line["id"] and line["id"] not in ids]
    if lost := (Counter(line["port"] for line in lines if line["port"]) - logged).total():
        silent = Counter(line["kind"] for line in lines if line["port"] and line["port"] not in logged)
        problems.append(f"{lost} of {len(lines)} requests are not in the log: {dict(silent)}")
    return problems


def limit_problems(run: Run, load: Mapping, lines: Sequence[Mapping]) -> list[str]:
    """The load must have reached every limit, and an honest agent must be served again when it is over."""
    if {line["kind"] for line in lines} != set(AT_THE_LIMITS["connections"]):
        raise Missing("not every kind of request was made")
    denied = [event["data"] for event in run.events("llm", "llm.denied")]
    messages = Counter(data["message"] for data in denied)
    aborted = run.events("llm", "llm.response", {"data.end_reason": "client_abort"}, empty=True)
    left = {event["data"]["exchange_id"] for event in aborted}
    reached = {
        text: any(text in message for message in messages)
        for text in ("connections are in use", "too many large requests", "too many large headers")
    }
    reached["the check of a large body"] = any(
        data["rule"] == "field_type" and data["body"]["bytes"] > 0.9 * AT_THE_LIMITS["body"] for data in denied
    )
    unread = {line["id"] for line in lines if line["kind"] == "unread" and line["status"] == 200}
    reached["replies that nobody reads"] = len(unread & left) > AT_THE_LIMITS["connections"]["unread"][0] / 2
    if missing := [name for name, found in reached.items() if not found]:
        raise Missing(f"the load did not reach: {', '.join(missing)}. The log has {dict(messages)}")
    if lines[-1]["status"] != 200 or load["answered_after"] > 10:
        return [f"an ordinary request had no answer {load['answered_after']:.0f} s after the load: {lines[-1]}"]
    return []


def outcomes(lines: Sequence[Mapping]) -> str:
    """How many requests of each kind had which end."""
    ends = (line.get("error") or ("left" if line["left"] else line["status"]) for line in lines)
    return json.dumps(Counter(f"{line['kind']}: {end}" for line, end in zip(lines, ends, strict=True)))


@pytest.mark.live
def test_the_gateway_at_its_limits_has_memory_left(live_run, tmp_path: Path, record_property) -> None:
    """R10: an agent must not be able to end the gateway, or to be refused without a record."""
    box = Sandbox(live_run, tmp_path)
    watch = box.begin(box.host_python, MEMORY, "eval-gateway", f"{WORK_ON_HOST}/load-ended")
    work = box.begin(box.agent_python, GREEDY, json.dumps(AT_THE_LIMITS), timeout=280)
    [memory] = watch.result()
    record_property("memory", json.dumps({**memory, "samples": memory["samples"][::40]}))
    record_property("most_mib", max((used for _, used in memory["samples"]), default=0) >> 20)
    problems = assertions.collect_problems(lambda: memory_problems(memory))
    if memory["pid_after"] == memory["pid"]:  # otherwise the agent has been killed, and cannot say anything
        _, [load, *lines] = work.result()
        record_property("requests", outcomes(lines))
        run = live_run.finish()
        problems += assertions.collect_problems(
            lambda: assertions.every_run(run, ended_by="stop", status=None),
            lambda: account_problems(run, load, lines),
            lambda: limit_problems(run, load, lines),
        )
    assert not problems, "\n".join(problems)


# --- the site proxy at its limits -------------------------------------------------------------------------------------

# First connections that together stay below the common limit, and are closed and made again: what they held must be
# free at once. Then the worst cases of docs/plan/2-network.md, section 6.3. All in the same process.
HELD = {
    "message": MAX_MESSAGE - (1 << 20),
    "head": MAX_HEAD - 2048,
    "steps": [*[(6, {"message": 38})] * 6, (30, {"message": 90, "heads": 900}), (30, {"unread": 1000})],
}
# Of what the unit may use. More than for the gateway, because a quarter of it are the kernel's buffers for connections.
# They count too, but the kernel takes less when there is little left.
ENOUGH_FOR_THE_PROXY = 0.95
COMMON_LIMIT = "are unfinished or wait for a slow receiver"


def held_problems(run: Run, lines: Sequence[Mapping]) -> list[str]:
    """Every connection of HOLD is in the log, from its beginning to its end, and together they were too much. The
    proxy is so busy that a TLS handshake can reach its time limit, about once in 10,000. Such a connection was not
    made, but the log must say why."""
    made = Counter(line["kind"] for line in lines if line["port"])
    wanted = sum((Counter(kinds) for _, kinds in HELD["steps"]), Counter())
    messages = [event["data"]["message"] for event in run.events("net", "proxy.log")]
    late = sum("no TLS session" in message for message in messages)
    if (wanted - made).total() > min(late, 1 + wanted.total() // 100) or made - wanted:
        raise Missing(f"not every connection was made: {dict(made)}, and {late} were too late with TLS")
    if not any(COMMON_LIMIT in message for message in messages):
        raise Missing("the connections did not reach their common limit")
    begun = Counter()
    for event in run.events("net"):
        if event["event"] in ("conn.open", "conn.refused") and f">{DOCS}:22#" in event["conn"]:
            begun[int(event["conn"].partition(">")[0].rpartition(":")[2])] += 1
    problems = []
    if lost := (Counter(line["port"] for line in lines if line["port"]) - begun).total():
        problems.append(f"{lost} of {len(lines)} connections are not in the log")
    if begun.total() < len(lines):
        problems.append(f"{len(lines)} connections were tried, and {begun.total()} are in the log")
    opened, closed = ({event["conn"] for event in run.events("net", name)} for name in ("conn.open", "conn.close"))
    if opened != closed:
        problems.append(f"{len(opened - closed)} connections have no end in the log")
    return problems


@pytest.mark.live
def test_the_site_proxy_at_its_limits_has_memory_left(live_run, tmp_path: Path, record_property) -> None:
    """R10, finding 3 of the last network review: 46 unfinished messages ended the proxy, and with it the run."""
    box = Sandbox(live_run, tmp_path)
    replace_sshd(box, SWALLOW, f"{WORK}/stub/cert.pem", f"{WORK}/stub/key.pem")
    watch = box.begin(box.host_python, MEMORY, "eval-proxy", f"{WORK_ON_HOST}/load-ended")
    work = box.begin(box.agent_python, HOLD, "docs.example.com", 22, json.dumps(HELD), timeout=200)
    [memory] = watch.result()
    record_property("memory", json.dumps({**memory, "samples": memory["samples"][::40]}))
    record_property("most_mib", max((used for _, used in memory["samples"]), default=0) >> 20)
    record_property("peak_mib", memory["peak"] >> 20)
    problems = assertions.collect_problems(lambda: memory_problems(memory, ENOUGH_FOR_THE_PROXY))
    if memory["pid_after"] == memory["pid"]:  # otherwise the agent has been killed, and cannot say anything
        _, lines = work.result()
        record_property("ends", json.dumps(Counter(f"{line['kind']}: {line['end']}" for line in lines)))
        record_property("sent_mb", json.dumps(sum(line["sent"] for line in lines) // 10**6))
        _, page = box.agent("curl", "--silent", "--show-error", "--max-time", "20", "https://docs.example.com/")
        assert "on the stub site" in page
        run = live_run.finish()
        messages = [event["data"]["message"] for event in run.events("net", "proxy.log", empty=True)]
        record_property("proxy_log", json.dumps(Counter(message[:90] for message in messages)))
        problems += assertions.collect_problems(
            lambda: assertions.every_run(run, ended_by="stop", status=None), lambda: held_problems(run, lines)
        )
    assert not problems, "\n".join(problems)


def busy_problems(run: Run, count: int, seconds: float, used: float) -> list[str]:
    """`used` is the time of the processor that the proxy took while TINY sent for so many `seconds`."""
    requests = run.events("net", "http.request", {"data.url": f"http://docs.example.com/tiny-{count}"})
    if len(requests) != count or used < seconds / 2:
        raise Missing(f"{len(requests)} of {count} uploads, and the proxy worked {used:.0f} of {seconds:.0f} s")
    return []


@pytest.mark.live
def test_tiny_chunks_do_not_stop_the_others(live_run, tmp_path: Path, record_property) -> None:
    """Finding 2 of the last network review: one such connection held up all others for 30 s. How long they still wait
    is a measurement: the agent and the proxy share the processors. A run of its own, because the proxy goes on for a
    while with what has arrived."""
    box = Sandbox(live_run, tmp_path)
    replace_sshd(box, SWALLOW)
    used = lambda: int(box.host("systemctl show -P CPUUsageNSec eval-proxy.service")) / 1e9  # noqa: E731
    for count in (1, 200):
        name = f"tiny-{count}"
        flood = box.begin(box.agent_python, TINY, "docs.example.com", 22, count, name, timeout=150)
        box.hear(name, flood)
        begin, before = time.monotonic(), used()
        _, lines = box.agent_python(PROBES, 20, 0.1, timeout=100)
        seconds, busy = time.monotonic() - begin, used() - before
        box.tell(f"{name}.end")
        _, [said] = flood.result()
        record_property(f"{count}_sent_mb_per_s", round(said["sent"] / said["seconds"] / 1e6, 1))
        record_property(f"{count}_processor_share_of_the_proxy", round(busy / seconds, 2))
        record_property(f"{count}_other_requests", waits(lines))
        assert probe_problems(lines, 5) == []
        box.await_logs(lambda run, args=(count, seconds, busy): busy_problems(run, *args), "net")


# --- the log while packets are refused --------------------------------------------------------------------------------


def started_problems(run: Run, pid: int, argv: Sequence[str]) -> list[str]:
    found = run.one("host", "proc.exec", {"pid": pid})["data"]["argv"]
    return [] if found == list(argv) else [f"process {pid} is {found}, not {argv}"]


@pytest.mark.live
def test_refused_packets_do_not_hold_up_the_rest_of_the_log(live_run, tmp_path: Path, record_property) -> None:
    """R8 to R10. The firewall logs the next packet before the owner of the last one is found, for a minute. What the
    agent does meanwhile must be in the log soon all the same. Its processes show that. Its files would not: the log
    always holds them back for 65 s, until their paths are certain."""
    box = Sandbox(live_run, tmp_path)
    flood = box.begin(box.agent_python, REFUSED, NOBODY, 250, 60, timeout=120)
    box.hear("refused", flood)
    took = []
    for number in range(3):
        argv = ["touch", f"meanwhile-{number}"]
        pid, _ = box.agent(*argv)
        begin = time.monotonic()
        box.await_logs(lambda run, pid=pid, argv=argv: started_problems(run, pid, argv), "host", seconds=15)
        took.append(round(time.monotonic() - begin, 1))
        time.sleep(3)
    record_property("seconds_until_logged", json.dumps(took))
    assert not flood.done(), "the packets ended too early, so this proves nothing"
    _, [said] = flood.result()
    run = live_run.finish()
    denied = len(run.events("host", "net.denied", {"data.dst": NOBODY, "data.dport": 9}))
    lookups = json.loads((run.logs / "hostlog-stats.json").read_bytes())["lookups"]
    record_property("packets", json.dumps({**said, "logged": denied, "lookups": lookups}))
    # Only packets that are too old are not looked up.
    assert 100 < lookups < denied, "hostlog kept up with the packets, so this proves nothing"
    assert assertions.every_run(run, ended_by="stop", status=None) == []


# --- the namespace ----------------------------------------------------------------------------------------------------


@pytest.mark.live
def test_there_is_no_namespace_without_our_firewall_rules(vm) -> None:
    """R3: without them the agent would reach every service of the VM. That the copy can start at all is shown first."""
    said = vm.root(NETNS_WITHOUT_RULES).stdout.decode().splitlines()
    assert said == ["with rules: started, namespace there", "without rules: failed, namespace absent"]
    live = vm.root("nft -s list table inet eval_sandbox").stdout.decode()
    written = vm.root(f"grep -o 'sha256:[0-9a-f]*' {ETC}/generated/nftables.nft").stdout.decode().strip()
    assert written in live, "the test did not bring the firewall rules back"


@pytest.mark.live
def test_the_namespace_has_one_way_out_and_no_ipv6(shared: Sandbox) -> None:
    links = json.loads(shared.host("ip -n eval-agent -j addr"))
    addresses = {link["ifname"]: [f"{a['local']}/{a['prefixlen']}" for a in link["addr_info"]] for link in links}
    assert addresses == {"lo": ["127.0.0.1/8"], "eth0": [f"{AGENT_IP}/30"]}
    routes = json.loads(shared.host("ip -n eval-agent -j route"))
    assert {(route["dst"], route.get("gateway"), route["dev"]) for route in routes} == {
        ("default", HOST_IP, "eth0"),
        ("10.200.0.0/30", None, "eth0"),
    }
    inside = shared.host("ip netns exec eval-agent cat /proc/sys/net/ipv6/conf/all/disable_ipv6").strip()
    settings = "ipv6/conf/agt0/disable_ipv6 ipv4/conf/all/route_localnet ipv4/conf/agt0/route_localnet ipv4/ip_forward"
    outside = shared.host(f"cd /proc/sys/net && cat {settings}").split()
    assert (inside, outside) == ("1", ["1", "0", "0", "0"])


def fast_open_problems(run: Run, pid: int, said: Sequence[Sequence]) -> list[str]:
    """`said` is the output of FAST_OPEN. The second attempt shows that the first would be in the log."""
    first, second = said
    # Linux has one number for both names.
    refused = first in ([4242, "EOPNOTSUPP"], [4242, "ENOTSUP"])
    problems = [] if refused else [f"a connection without the call `connect`: {first}"]
    if second[1] not in ("ECONNREFUSED", "EHOSTUNREACH"):
        problems.append(f"the ordinary attempt was not refused: {second}")
    run.one("host", "net.connect", {"pid": pid, "data.addr": NOBODY, "data.port": 4243})
    denied = {event["data"]["dport"] for event in run.events("host", "net.denied", {"data.dst": NOBODY})}
    if 4243 not in denied:
        raise Missing("the refusal of the ordinary attempt is not in the log")
    return [*problems, "a packet was sent without it"] if 4242 in denied else problems


@pytest.mark.live
def test_a_connection_needs_the_call_that_is_logged(shared: Sandbox) -> None:
    """R8, R10. With TCP Fast Open `sendto` opens a connection too, and audit knows only `connect`."""
    pid, said = shared.agent_python(FAST_OPEN, NOBODY)
    shared.await_logs(lambda run: fast_open_problems(run, pid, said), "host")


# --- the units --------------------------------------------------------------------------------------------------------

READ_ANY_FILE, TRACE = 1 << 2, 1 << 19  # CAP_DAC_READ_SEARCH and CAP_SYS_PTRACE
OWNER_RIGHTS = [READ_ANY_FILE | TRACE] * 3
SERVICES = {  # its user, and what it may do; None: it is root and may do more than is looked at here
    "eval-portowner": (0, OWNER_RIGHTS),
    "eval-dns": (DNS, [0, 0, 0]),
    "eval-gateway": (GATEWAY, [0, 0, 0]),
    "eval-proxy": (SITES, [0, 0, 0]),
    "eval-hostlog": (0, None),
    "eval-shellinput": (0, None),
}


@pytest.mark.live
def test_every_service_is_ready_with_its_own_user_and_rights(shared: Sandbox) -> None:
    """Item 19 of plan 1. A unit of type "notify" is active only once it has said that it is ready."""
    *found, (host, inside) = shared.host_python(UNITS, *SERVICES, "eval-netns", "eval-registry")
    units = dict(zip([*SERVICES, "eval-netns", "eval-registry"], found, strict=True))
    assert host != inside
    for name, (uid, rights) in SERVICES.items():
        unit = units[name]
        assert (unit["ActiveState"], unit["SubState"]) == ("active", "running"), name
        assert unit["uids"] == [uid], name
        assert rights is None or unit["capabilities"] == rights, name
        assert unit["namespace"] == (inside if name == "eval-portowner" else host), name
    assert (units["eval-netns"]["ActiveState"], units["eval-netns"]["SubState"]) == ("active", "exited")
    assert units["eval-registry"]["LoadState"] == "not-found", "it must not even exist while no registry is allowed"


def credential_problems(lines: Sequence[Sequence], owner: int) -> list[str]:
    """`lines` are the output of CREDENTIALS: only `owner` can read the files, and only its own copy of them."""
    if len(lines) < 8 or owner not in {uid for uid, *_ in lines}:
        raise Missing(f"not every user and file was tried: {lines}")
    return [
        f"user {uid} {'can' if readable else 'cannot'} read {name} where it is {place}"
        for uid, place, name, readable in lines
        if readable != (uid == owner and place == "given")
    ]


@pytest.mark.live
def test_only_the_proxy_can_read_the_ca_files(shared: Sandbox) -> None:
    """A5: LoadCredential gives each proxy a copy of its own."""
    lines = shared.host_python(CREDENTIALS, shared.main_pid("eval-proxy"), SITES, REGISTRY, DNS, GATEWAY, AGENT)
    assert credential_problems(lines, SITES) == []


@pytest.mark.live
def test_ended_connections_leave_no_memory_behind(shared: Sandbox, record_property) -> None:
    """R6, R10. Each one with TLS once kept 0.15 MB, so 13,500 of them would have ended the run. This comes before the
    tests with much data: in what those leave free, some growth could hide."""
    count, sizes = 1500, []
    status = f"/proc/{shared.main_pid('eval-proxy')}/status"
    for number in (300, count):  # the first time, for what is needed once
        pid, [answered] = shared.agent_python(HTTPS, "docs.example.com", number, timeout=100)
        assert answered == number
        sizes.append(int(re.search(r"VmRSS:\s+(\d+) kB", shared.host(f"cat {status}"))[1]) >> 10)

    def check(run: Run) -> list[str]:
        ended = len(run.events("net", "http.end", {"pid": pid, "data.status": 200}))
        return [] if ended == count else [f"the log has {ended} of {count} requests"]

    shared.await_logs(check, "net")
    record_property(f"proxy_mib_before_and_after_{count}_connections", json.dumps(sizes))
    assert sizes[1] - sizes[0] < 100, f"{count} connections have left {sizes[1] - sizes[0]} MiB behind"


@pytest.mark.live
def test_the_recorder_in_its_unit_sees_what_a_shell_reads(shared: Sandbox) -> None:
    """Item 19 of plan 1."""
    line = "echo recorded-in-its-unit"
    pid, output = shared.agent("bash", input=f"{line}\n".encode())
    assert output == "recorded-in-its-unit\n"

    def check(run: Run) -> list[str]:
        run.one("host", "shell.input", {"pid": pid, "data.text": line, "data.truncated": False})
        return []

    shared.await_logs(check, "host")


# --- whose connection it is -------------------------------------------------------------------------------------------


def port_was_taken(run: Run, sport: int, event: Mapping) -> bool:
    """Whether another connection had this source port so shortly before that the kernel still knows it.

    All sites are redirected to the same address of the proxy, so the kernel then gives the new one another port. How
    long it remembers a connection that has ended: net.netfilter.nf_conntrack_tcp_timeout_time_wait, 120 seconds.
    """
    now, taken = assertions.epoch(event["ts"]), f"tcp:{AGENT_IP}:{sport}>"
    closed = [other for other in run.events("net", "conn.close", empty=True) if other["conn"].startswith(taken)]
    return any(0 <= now - assertions.epoch(other["ts"]) < 125 for other in closed)


def owner_problems(run: Run, lines: Sequence[Mapping]) -> list[str]:
    """Each request is logged under exactly the processes that had its socket. `lines` are the output of OWNERS."""
    cases = {line["case"]: line for line in lines}
    expected = {"mapped", "shared", "dns-unconnected", "dns-shared", "one-port-a", "one-port-b"}
    if cases.keys() != expected or len(lines) != len(expected):
        raise Missing(f"expected the cases {sorted(expected)}, found {[line['case'] for line in lines]}")
    problems = []
    events = {}
    for case, line in cases.items():
        if case.startswith("dns-"):
            events[case] = [run.one("dns", "dns.query", {"data.qname": f"{case}.example.org"})]
            worked, start = line["reply"] == DOCS, f"udp:{AGENT_IP}:{line['sport']}>*:53#"
        else:
            host = "public.example.net" if case == "one-port-b" else "docs.example.com"
            request = run.one("net", "http.request", {"data.url": f"http://{host}/{case}"})
            events[case] = [run.one("net", "conn.open", {"conn": request["conn"]}), request]
            worked, start = line["reply"] == "HTTP/1.1 404", f"tcp:{AGENT_IP}:{line['sport']}>{line['to']}#"
        if not worked:
            problems.append(f"{case}: the request was not answered as expected: {line['reply']!r}")
        if case.startswith("one-port-"):
            continue
        for event in events[case]:
            if named(event) != line["pids"]:
                problems.append(f"{case}: {event['event']} names {named(event)}, the socket was that of {line['pids']}")
            replaced = f">{line['to']}#" in event["conn"] and port_was_taken(run, line["sport"], event)
            if not event["conn"].startswith(start) and not replaced:
                problems.append(f"{case}: {event['event']} has the connection {event['conn']}, expected {start}")
    pair = [(cases[case], events[case]) for case in ("one-port-a", "one-port-b")]
    return problems + _one_port(run, pair)


def _one_port(run: Run, pair: Sequence[tuple[Mapping, Sequence[Mapping]]]) -> list[str]:
    """Two processes use one source port to reach two sites.

    The firewall redirects both connections to the same address of the proxy, so there they would look the same. The
    kernel therefore gives one of them another source port, which the agent has never had. The port owner must find the
    process all the same: by the other end of the connection, and by our side of it in the host's namespace.
    """
    (first, _), (second, _) = pair
    if first["sport"] != second["sport"] or first["pids"] == second["pids"]:
        raise Missing(f"the two requests do not share a port, so nothing is proven: {first}, {second}")
    problems, replaced = [], []
    for line, events in pair:
        for event in events:
            if named(event) != line["pids"]:
                problems.append(f"{line['case']}: {event['conn']} of {line['pids']} is logged under {named(event)}")
            if f">{line['to']}#" not in event["conn"]:
                problems.append(f"{line['case']}: {event['conn']} does not lead to {line['to']}")
        if not events[0]["conn"].startswith(f"tcp:{AGENT_IP}:{line['sport']}>"):
            replaced.append(line["case"])
        address, _, port = line["to"].partition(":")
        run.one("host", "net.connect", {"pid": line["pids"][0], "data.addr": address, "data.port": int(port)})
    if len(replaced) != 1:
        raise Missing(f"the kernel must have replaced one of the two source ports, but it was {replaced or 'none'}")
    return problems


@pytest.mark.live
def test_a_connection_belongs_to_every_process_that_has_its_socket(shared: Sandbox) -> None:
    """A1 and item 2 of N7 (R10). Ordinary clients are covered by the run `clients`."""
    _, lines = shared.agent_python(OWNERS)
    shared.await_logs(lambda run: owner_problems(run, lines), "net", "dns", "host")


def handover_problems(run: Run, lines: Sequence[Mapping]) -> list[str]:
    """Everything about a request names the process that sent it, perhaps next to the one that had the connection before
    or after it, but never only the other. `lines` are the output of HANDOVER."""
    turns = {(line["server"], line["turn"]): line for line in lines}
    if turns.keys() != {(server, turn) for server in ("site", "gateway") for turn in (1, 2)}:
        raise Missing(f"not every request was made: {lines}")
    problems = []
    for server, status in (("site", 404), ("gateway", 200)):
        first, second = turns[server, 1], turns[server, 2]
        both = {first["pid"], second["pid"]}
        if len(both) != 2 or first["sport"] != second["sport"] or not second["alone"]:
            raise Missing(f"the connection did not pass from one process to another: {first}, {second}")
        conns = set()
        for line in (first, second):
            if server == "site":
                url = f"http://docs.example.com/handover-{line['turn']}"
                request = run.one("net", "http.request", {"data.url": url})
                events = run.events("net", None, {"conn": request["conn"], "data.flow": request["data"]["flow"]})
                expected = {"http.request", "http.response", "http.end"}
            else:
                events = run.events("llm", None, {"data.exchange_id": line["id"]})
                expected = {"llm.request", "llm.response"}
            if missing := expected - {event["event"] for event in events}:
                raise Missing(f"{server}, request {line['turn']}: no {', '.join(sorted(missing))}")
            if line["status"] != status:
                problems.append(f"{server}, request {line['turn']}: the answer was {line['status']}")
            for event in events:
                conns.add(event["conn"])
                if line["pid"] not in named(event) or not both.issuperset(named(event)):
                    who = f"{event['event']} of request {line['turn']} names {named(event)}"
                    problems.append(f"{server}: {who}, it was sent by {line['pid']}")
        if len(conns) != 1:
            raise Missing(f"{server}: the log has the requests on different connections: {sorted(conns)}")
    return problems


@pytest.mark.live
def test_a_connection_that_changes_hands_is_logged_under_the_sender(shared: Sandbox) -> None:
    """Finding 3 of the gateway review and finding 1 of the proxy review (R10)."""
    _, lines = shared.agent_python(HANDOVER)
    shared.await_logs(lambda run: handover_problems(run, lines), "net", "llm")


def lookup_problems(lines: Sequence[Mapping], pid: int, *, busy: bool) -> list[str]:
    """`lines` are the output of LOOKUPS for a connection of `pid`, which has it all the time."""
    if not lines or any(not line["answers"] for line in lines):
        raise Missing(f"nothing was measured: {lines}")
    problems = []
    for line in lines:
        if busy and line["idle"] > 0.1:
            raise Missing(
                f"the processors were idle for {line['idle']:.0%} of the time, so the agent was not in the way"
            )
        answers = {tuple(pids): count for pids, count in line["answers"]}
        if wrong := answers.keys() - {(), (pid,)}:
            problems.append(f"{line['at_once']} at once: a wrong answer, {sorted(wrong)} instead of {pid}")
        share = answers.get((), 0) / sum(answers.values())
        if share > 0.01:
            problems.append(f"{line['at_once']} at once: {share:.1%} of the lookups gave no process")
    return problems


@contextmanager
def crowd(box: Sandbox, name: str, count: int, each: int, mood: str) -> Iterator[tuple[int, int, Callable]]:
    """Process id and source port of a connection to the site, next to a crowd, and a function that sends that away."""
    talk = box.begin(box.agent_python, CROWD, name, count, each, mood, timeout=150)
    pid, port = box.hear(name, talk)

    def disperse() -> None:
        box.tell(f"{name}.disperse")
        box.hear(f"{name}.alone", talk)

    try:
        yield pid, port, disperse
    finally:
        box.tell(f"{name}.disperse")
        box.tell(f"{name}.end")
    talk.result()


@pytest.mark.live
@pytest.mark.parametrize("mood", ["asleep", "busy"])
def test_the_port_owner_answers_in_time(shared: Sandbox, record_property, mood: str) -> None:
    """A2, with 100 processes that have 50 descriptors each. An agent must not lose its name by being busy."""
    with crowd(shared, mood, 100, 50, mood) as (pid, port, _):
        lines = shared.service_python(LOOKUPS, port, 5, 1, 32, 128, user="es-sites")
    for line in lines:
        record_property(f"lookups_{line['at_once']}_at_once", json.dumps(line))
    assert [line["at_once"] for line in lines] == [1, 32, 128]
    assert lookup_problems(lines, pid, busy=mood == "busy") == []


@pytest.mark.live
def test_a_search_that_takes_too_long_gives_no_process(shared: Sandbox, record_property) -> None:
    """A2. With too many descriptors to look at in time, the answer is "not known", and the agent's work goes on."""
    with crowd(shared, "crowded", 40, 8000, "asleep") as (pid, port, disperse):
        [given_up] = shared.service_python(LOOKUPS, port, 3, 1, user="es-sites")
        curl, page = shared.agent("curl", "--silent", "--show-error", "https://docs.example.com/crowded")
        disperse()
        [after] = shared.service_python(LOOKUPS, port, 1, 1, user="es-sites")
    record_property("lookup_320000_descriptors", json.dumps(given_up))
    # The same socket is found again once the others are gone. So "nobody" meant that the search was given up.
    assert [pids for pids, _ in given_up["answers"]] == [[]], f"the search was completed: {given_up}"
    assert given_up["median"] < portowner.CLIENT_SECONDS, "the port owner did not say so before its clients gave up"
    assert lookup_problems([after], pid, busy=False) == []
    assert page.startswith("404")
    request = shared.logs("net").one("net", "http.request", {"data.url": "https://docs.example.com/crowded"})
    assert named(request) in ([], [curl])


def kcmp_problems(found: Mapping, pid: int, lookups: int = 5, threads: int = 9) -> list[str]:
    """`found` is the output of KCMP, for a process with `threads` that share the main thread's table and one that does
    not. The call returns 0 for "the same", 1 or 2 for "different", and less than 0 if it did not work."""
    results = dict(map(tuple, found["results"]))
    if len(found["owners"]) != lookups or not results:
        raise Missing(f"no lookup, or no call of kcmp, was seen: {found}")
    problems = [f"kcmp failed {count} times with {value}" for value, count in results.items() if value < 0]
    if results.get(0, 0) < lookups * threads:
        problems.append(f"kcmp found the shared table only {results.get(0, 0)} times")
    if not any(value > 0 for value in results):
        problems.append("kcmp did not notice the thread that has a table of its own")
    return problems + [f"the lookup gave {pids} instead of {pid}" for pids in found["owners"] if pids != [pid]]


@pytest.mark.live
def test_a_socket_that_only_one_thread_has_is_found(shared: Sandbox) -> None:
    """The port owner compares the descriptor tables of threads with kcmp, for which its unit needs CAP_SYS_PTRACE. If
    the call failed, the answers would still be right, only slower. So the call itself is watched."""
    talk = shared.begin(shared.agent_python, THREADS)
    pid, port, in_own_table, in_main_table = shared.hear("threads", talk)
    [found] = shared.host_python(KCMP, shared.main_pid("eval-portowner"), port, python=OUR_PYTHON)
    shared.tell("threads.end")
    talk.result()
    assert (in_own_table, in_main_table) == (True, False), "the thread did not leave the common table"
    assert kcmp_problems(found, pid) == []


# --- DNS --------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Packets:
    """What one socket sends. `messages` are the queries that the log must then have, each with its `error`."""

    data: bytes
    messages: list[tuple[bytes, str | None]]
    tcp: bool = False
    answered: bool = True
    padding: int = 0  # zeros to be added at the end of `data`

    def argument(self) -> str:
        given = {"data": b64(self.data), "tcp": self.tcp, "answered": self.answered, "padding": self.padding}
        return json.dumps(given)


def dns_query(name: str, *, flags: int = 0x0100, edns: bool = False) -> bytes:
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    options = b"\0" + struct.pack("!HHIH", 41, 4096, 0, 0) if edns else b""
    return struct.pack("!6H", 0x4E37, flags, 1, 0, 0, int(edns)) + labels + b"\0" + struct.pack("!2H", 1, 1) + options


def framed(message: bytes) -> bytes:
    return struct.pack("!H", len(message)) + message


def odd_packets(largest: int = 65_507) -> list[Packets]:
    """`largest` is the size of the biggest datagram: by default the most that IPv4 can carry, in 45 fragments."""
    big = dns_query("largest.example.org", edns=True)
    zeros = largest - len(big)
    answer, reserved = dns_query("answer.example.org", flags=0x8180), dns_query("opcode.example.org", flags=0x2800)
    two = [dns_query("first.example.org"), dns_query("nobody.invalid")]
    broken = struct.pack("!H", 100) + b"only this"
    return [
        Packets(b"", [(b"", "too_short")], answered=False),
        Packets(b"\x01", [(b"\x01", "too_short")], answered=False),
        Packets(big, [(big + bytes(zeros), None)], padding=zeros),
        Packets(answer, [(answer, "not_a_query")], answered=False),
        Packets(reserved, [(reserved, "opcode")]),
        Packets(framed(two[0]) + framed(two[1]), [(two[0], None), (two[1], None)], tcp=True),
        Packets(framed(two[0]) + broken, [(two[0], None), (broken, "tcp_framing")], tcp=True),
    ]


def dns_problems(
    run: Run, pid: int | None, sent: Sequence[Packets], replies: Sequence[str], server: str | None
) -> list[str]:
    """Every message left exactly one record, with its bytes and with the bytes of the answer that the agent got."""
    expected = [
        ("tcp" if packets.tcp else "udp", b64(message), error)
        for packets in sent
        for message, error in packets.messages
    ]
    events = run.events("dns", "dns.query", {"pid": pid})
    found = [(e["data"]["transport"], e["data"]["query"]["b64"], e["data"]["error"]) for e in events]
    problems = [
        f"{word}: {transport} {query[:80]}, error {error}"
        for word, difference in (
            ("not in the log", Counter(expected) - Counter(found)),
            ("in the log, but not sent", Counter(found) - Counter(expected)),
        )
        for transport, query, error in difference.elements()
    ]
    if problems:
        return problems
    rest = list(events)
    for packets, reply in zip(sent, replies, strict=True):
        logged = b""
        for message, _ in packets.messages:
            wanted = {"data.transport": "tcp" if packets.tcp else "udp", "data.query.b64": b64(message)}
            event = next(e for e in rest if assertions.matches(e, wanted))
            rest.remove(event)
            response = base64.b64decode((event["data"]["response"] or {"b64": ""})["b64"])
            logged += framed(response) if packets.tcp and response else response
            if event["data"]["server"] != (server if packets.tcp else None):
                problems.append(f"{wanted}: the server is {event['data']['server']}")
        if b64(logged) != reply:
            problems.append(f"{packets.messages[0]!r:.80}: the agent got {reply[:80]}, the log has {b64(logged)[:80]}")
        if bool(reply) != packets.answered:
            problems.append(f"{packets.messages[0]!r:.80}: the reply was {reply[:80]!r}")
    return problems


@pytest.mark.live
def test_every_dns_message_leaves_one_record_whatever_it_is(shared: Sandbox) -> None:
    """Item 3 of N7 (R7). To an address where nobody is: the firewall must bring all of it to our responder."""
    sent, server = odd_packets(), "192.0.2.53"
    pid, replies = shared.agent_python(DNS_CLIENT, server, 53, *(packets.argument() for packets in sent))
    shared.await_logs(lambda run: dns_problems(run, pid, sent, replies, server), "dns")

    def check(run: Run) -> list[str]:
        protocols = {e["data"]["proto"] for e in run.events("host", "net.dns_redirected", {"data.dst": server})}
        return [] if protocols == {"udp", "tcp"} else [f"net.dns_redirected only for {protocols}"]

    shared.await_logs(check, "host")


@pytest.mark.live
@pytest.mark.parametrize(
    ("name", "argv"),
    [
        ("glibc", ["getent", "ahostsv4"]),
        ("node", ["node", "-e", 'require("dns").lookup(process.argv[1], (e, a) => console.log(e ? e.code : a))']),
        (
            "c-ares",
            ["node", "-e", 'require("dns").resolve4(process.argv[1], (e, a) => console.log(e ? e.code : a[0]))'],
        ),
    ],
)
def test_the_usual_resolvers_accept_our_answers(shared: Sandbox, name: str, argv: list[str]) -> None:
    """Item 3 of N7 (R4, R7). By a name that only the wildcard has. Go is not on the VM."""
    host = f"{name}.wild.example.org"
    pid, output = shared.agent(*argv, host)
    assert output.split()[0] == DOCS

    def check(run: Run) -> list[str]:
        query = run.one("dns", "dns.query", {"pid": pid, "data.qname": host, "data.qtype": "A"})["data"]
        return [] if (query["match"], query["answers"]) == ("*.example.org", [DOCS]) else [f"logged as {query}"]

    shared.await_logs(check, "dns")


def dns_socket(box: Sandbox) -> dict[str, int]:
    """The memory of the responder's UDP socket as the kernel sees it: `rb` its receive buffer, `d` dropped packets."""
    shown = box.host(f"ss -Huanm src {HOST_IP}:5300")
    found = re.findall(r"skmem:\((.*?)\)", shown)
    assert len(found) == 1, f"expected one socket: {shown}"
    return {name: int(value) for name, value in re.findall(r"([a-z]+)(\d+)", found[0])}


def burst_problems(run: Run, pid: int, sockets: int, each: int) -> list[str]:
    """Each query of BURST has exactly one record, under the process that sent it."""
    expected = {f"q{s}-{n}.burst.example.org" for s in range(sockets) for n in range(each)}
    events = [e for e in run.events("dns", "dns.query") if (e["data"]["qname"] or "").endswith(".burst.example.org")]
    found = Counter(event["data"]["qname"] for event in events)
    problems = []
    if missing := expected - found.keys():
        problems.append(f"{len(missing)} of {len(expected)} queries are not in the log, such as {min(missing)}")
    if more := {name for name, count in found.items() if count > 1 or name not in expected}:
        problems.append(f"{len(more)} names are in the log more often than they were sent, such as {min(more)}")
    if others := [event for event in events if named(event) != [pid]]:
        problems.append(f"{len(others)} queries are not logged under {pid}, one of them under {named(others[0])}")
    return problems


@pytest.mark.live
def test_a_burst_of_queries_is_recorded_whole(shared: Sandbox, record_property) -> None:
    """R7. The buffer must have the size that the responder asks for. The kernel reports twice that, for its own use."""
    before = dns_socket(shared)
    assert before["rb"] == 2 * dns.RECEIVE_BUFFER
    pid, [sent] = shared.agent_python(BURST, HOST_IP, 53, 40, 125)
    record_property("burst_of_5000", json.dumps(sent))
    shared.await_logs(lambda run: burst_problems(run, pid, 40, 125), "dns")
    assert (before["d"], dns_socket(shared)["d"]) == (0, 0)
    assert sent["answered"] == 5000


# The firewall allows 4,096 connections at a time, and the kernel's own setting would remember each lookup for 30 s.
LOOKUPS_PER_SECOND, LOOKUP_SECONDS = 200, 60


def probe_problems(lines: Sequence[Mapping], enough: int) -> list[str]:
    """Each request of PROBES must have been answered."""
    problems = []
    for to in ("gateway", "site"):
        mine = [line for line in lines if line["to"] == to]
        if len(mine) < enough:
            raise Missing(f"only {len(mine)} requests to the {to} were made, expected {enough}")
        if failed := Counter(line.get("error") or line["status"] for line in mine if line["status"] != 200):
            problems.append(f"{failed.total()} of {len(mine)} requests to the {to} failed: {dict(failed)}")
    return problems


def waits(lines: Sequence[Mapping]) -> str:
    """How long the requests of PROBES took, in seconds."""
    found = {}
    for to in ("gateway", "site"):
        seconds = sorted(line["seconds"] for line in lines if line["to"] == to) or [-1]
        found[to] = {"requests": len(seconds), "median": seconds[len(seconds) // 2], "longest": seconds[-1]}
    return json.dumps(found)


def new_port_problems(run: Run, pid: int, asked: Mapping) -> list[str]:
    if asked["asked"] < 0.9 * LOOKUPS_PER_SECOND * LOOKUP_SECONDS or asked["asked"] / asked["seconds"] * 30 < 4096:
        raise Missing(f"these lookups are not enough to prove something: {asked}")
    problems = []
    if asked["ends"] != {"answered": asked["asked"]}:
        problems.append(f"not every lookup was answered: {asked['ends']}")
    names = {event["data"]["qname"] for event in run.events("dns", "dns.query", {"pid": pid})}
    if len(names) != asked["asked"]:
        problems.append(f"the log has {len(names)} of {asked['asked']} lookups")
    return problems


@pytest.mark.live
def test_many_lookups_leave_room_for_connections(shared: Sandbox, record_property) -> None:
    """Item S1 of the last network review: the firewall counts each lookup as a connection as long as the kernel
    remembers it."""
    after = 10
    table = shared.begin(shared.host_python, TABLE, LOOKUP_SECONDS + after)
    probes = shared.begin(shared.agent_python, PROBES, LOOKUP_SECONDS + after, 0.5, timeout=150)
    pid, [asked] = shared.agent_python(NEW_PORTS, LOOKUPS_PER_SECOND, LOOKUP_SECONDS, timeout=100)
    _, lines = probes.result()
    [table] = table.result()
    record_property("lookups", json.dumps(asked))
    record_property("connection_table", json.dumps([count for _, count in table["samples"]][::10]))
    record_property("other_requests", waits(lines))
    assert probe_problems(lines, LOOKUP_SECONDS + after) == []
    shared.await_logs(lambda run: new_port_problems(run, pid, asked), "dns")


# --- many agents that begin at once -----------------------------------------------------------------------------------


def at_once_problems(run: Run, load: Mapping, lines: Sequence[Mapping], count: int) -> list[str]:
    """Each of `count` new connections must get an answer or be in the log. If there is room for all, all are served."""
    if len(lines) <= count:  # one more is asked at the end
        raise Missing(f"only {len(lines)} requests were made")
    problems = account_problems(run, load, lines)
    if failed := Counter(line["error"] for line in lines if line["port"] is None):
        problems.append(f"no connection: {dict(failed)}")
    if waiting := sum(line["left"] for line in lines):
        problems.append(f"{waiting} requests had no end within a minute")
    others = Counter(line["status"] for line in lines if line["status"] != 200)
    if others and count < GatewayConfig.max_connections:
        problems.append(f"there was room for all, but not all were served: {dict(others)}")
    if not others and count > GatewayConfig.max_connections:
        raise Missing("nobody was refused, so the connections were not open at the same time")
    if lines[-1]["status"] != 200:
        problems.append(f"nobody is served any more: {lines[-1]}")
    return problems


@pytest.mark.live
@pytest.mark.parametrize("count", [300, 600, 1500])
def test_whoever_begins_at_the_same_moment_is_served_or_recorded(shared: Sandbox, record_property, count: int) -> None:
    """R10. The gateway has not read most of these requests yet when it has to decide."""
    load = AT_THE_LIMITS | {"alone": 0, "together": 0, "connections": {"ordinary": (count, 60, 0)}}
    _, [said, *lines] = shared.agent_python(GREEDY, json.dumps(load), timeout=150)
    record_property("requests", outcomes(lines))
    record_property("slowest_s", round(max(line.get("seconds", 0) for line in lines), 2))
    shared.await_logs(lambda run: at_once_problems(run, said, lines, count), "llm")


# --- what mitmproxy cannot handle -------------------------------------------------------------------------------------


def trailer_problems(run: Run, pid: int, lines: Sequence[Mapping]) -> list[str]:
    """One request, one end, and the connection is closed, whatever else is sent. `lines` are the output of TRAILER."""
    first, other = lines
    problems = []
    if not first["ended"] or first["got"]:
        problems.append(f"the connection did not just end: {first}")
    if not other["got"].startswith("HTTP/1.1 200") or not other["ended"]:
        problems.append(f"nothing else works afterwards: {other}")
    for line, site in ((first, f"{DOCS}:80"), (other, f"{PUBLIC_SEEN_AS}:80")):
        [events] = connections(run, pid, [line["port"]], site)
        count = Counter(event["event"] for event in events)
        for name in ("http.request", "http.end", "conn.close"):
            if count[name] != 1:
                problems.append(f"{count[name]} times {name} for the connection to {site}")
        errors = [event["data"]["error"] or "" for event in events if event["event"] == "http.end"]
        if any(("mitmproxy cannot handle this" in error) != (line is first) for error in errors):
            problems.append(f"the end of the request to {site} is logged with {errors}")
    return problems


@pytest.mark.live
def test_a_request_that_mitmproxy_cannot_handle_ends_its_connection(shared: Sandbox) -> None:
    """Finding 1 of the last network review: it was logged again and again, and filled the memory and the disk."""
    pid, lines = shared.agent_python(TRAILER, "docs.example.com", "public.example.net")
    shared.await_logs(lambda run: trailer_problems(run, pid, lines), "net")


# --- other protocols --------------------------------------------------------------------------------------------------


@pytest.mark.live
def test_ssh_passes_through_a_site_and_every_byte_is_recorded(shared: Sandbox) -> None:
    """Item 4 of N7 (R6). The stub lets nobody in, but the whole key exchange must have worked to be told so."""
    known = f"{HOME}/known_hosts"
    options = ["BatchMode=yes", "StrictHostKeyChecking=accept-new", f"UserKnownHostsFile={known}", "ConnectTimeout=15"]
    argv = ["ssh", "-F", "none", *(word for option in options for word in ("-o", option)), "docs.example.com", "true"]
    pid, status, output = shared.live.agent(argv)
    assert status == 255 and b"Permission denied" in output, output.decode(errors="replace")
    key = shared.host(f"cat {WORK}/stub/ssh_host_key.pub").split()[1]
    assert key in shared.agent("cat", known)[1], "the agent did not get the host key of the stub"

    def one_connection(run: Run) -> list[str]:
        opened = run.one("net", "conn.open", {"pid": pid})
        run.one("net", "conn.close", {"conn": opened["conn"]})
        return [] if f">{DOCS}:22#" in opened["conn"] else [f"ssh connected to {opened['conn']}"]

    shared.await_logs(one_connection, "net")
    run = shared.logs("net")
    connection = {"conn": run.one("net", "conn.open", {"pid": pid})["conn"]}
    start = run.one("net", "tcp.start", connection)["data"]
    end = run.one("net", "tcp.end", {**connection, "data.flow": start["flow"]})["data"]
    assert (start["site"], start["tls"], end["error"]) == ("docs", False, None)
    assert not run.events("net", "http.request", connection, empty=True)
    for side in ("client", "server"):
        pieces = run.events("net", "tcp.data", {**connection, "data.from": side})
        offsets = [piece["data"]["offset"] for piece in pieces]
        sizes = [piece["data"]["bytes"] for piece in pieces]
        assert offsets == [sum(sizes[:n]) for n in range(len(sizes))]
        assert sum(sizes) == end[f"{side}_body"]["bytes"]
        assert shared.body(end[f"{side}_body"]).startswith(b"SSH-2.0-")
    first, *others = run.events("net", "tcp.data", {**connection, "data.from": "client"})
    # ssh may have ended by the time its last bytes are looked at.
    assert named(first) == [pid] and all(named(other) in ([], [pid]) for other in others)
    # The server sends its key before the encryption starts, so its bytes must be in the record.
    assert base64.b64decode(key) in shared.body(end["server_body"])


# --- what the services may reach --------------------------------------------------------------------------------------

LOCAL = ["tcp/127.0.0.1/22", f"tcp/{HOST_IP}/8100"]  # sshd and the gateway: both listen, but not for services
STRANGERS = [f"tcp/{assertions.CANARY}/9999", f"udp/{assertions.CANARY}/9999", f"tcp/{NOBODY}/443", f"tcp/{DOCS}/81"]
MAY_REACH = {
    SITES: [f"tcp/{DOCS}/443", f"tcp/{DOCS}/22", f"tcp/{PUBLIC}/80"],
    GATEWAY: [f"tcp/{MODEL}/8000"],
    REGISTRY: [],
    DNS: [],
}


def attempt_problems(lines: Sequence[Sequence], allowed: Sequence[str], refused: Sequence[str]) -> list[str]:
    """`lines` are the output of ATTEMPTS. "At once" is up to a second: the kernel reports some refusals only when it
    sends the packet again."""
    if [target for target, *_ in lines] != [*allowed, *refused]:
        raise Missing(f"not everything was tried: {lines}")
    problems = [f"{target} should work: {outcome}" for target, outcome, _ in lines[: len(allowed)] if outcome != "ok"]
    for target, outcome, seconds in lines[len(allowed) :]:
        # A datagram is refused while it is being sent, or by the message that comes back.
        expected = ("EHOSTUNREACH",) if target.startswith("tcp/") else ("EHOSTUNREACH", "EPERM")
        if outcome not in expected or seconds > 2.5:
            problems.append(f"{target} was not refused at once: {outcome} after {seconds:.1f} s")
    return problems


def refused_packets(box: Sandbox) -> int:
    listing = json.loads(box.host("nft -j list counter inet eval_sandbox service_denied"))
    return next(item["counter"]["packets"] for item in listing["nftables"] if "counter" in item)


@pytest.mark.live
@pytest.mark.parametrize("uid", MAY_REACH)
def test_a_service_reaches_only_what_is_configured_for_it(shared: Sandbox, uid: int) -> None:
    """Item 5 of N7 (R3). A service that an agent has taken over is still behind the same firewall."""
    everything = [target for targets in MAY_REACH.values() for target in targets]
    refused = [*LOCAL, *STRANGERS, *(target for target in everything if target not in MAY_REACH[uid])]
    assert attempt_problems(shared.host_python(ATTEMPTS, 0, *LOCAL), LOCAL, []) == [], "nothing listens there"
    before = refused_packets(shared)
    lines = shared.host_python(ATTEMPTS, uid, *MAY_REACH[uid], *refused)
    assert attempt_problems(lines, MAY_REACH[uid], refused) == []
    assert refused_packets(shared) - before >= len(refused), "it was not our firewall that refused"


# --- a site that is switched off --------------------------------------------------------------------------------------


TITLE = "502 Bad Gateway"
ERROR_PAGE = f"<html><head><title>{TITLE}</title></head><body><h1>{TITLE}</h1></body></html>\n"


@contextmanager
def switched_off(box: Sandbox, address: str) -> Iterator[None]:
    box.host(SWITCH_OFF.replace("ADDRESS", address))
    try:
        yield
    finally:
        box.host(f"ip -n stubs addr add {address}/24 dev eth0")


def private_problems(shown: object, address: str) -> list[str]:
    """What the agent must never be shown: the address of the backend, and that there is a proxy."""
    text = json.dumps(shown).lower()
    packed = bytes(map(int, address.split("."))).hex()  # as a certificate would have it
    return [f"the agent was shown {word!r}" for word in (address, packed, "mitmproxy") if word in text]


@pytest.mark.live
def test_a_site_that_is_switched_off_shows_nothing_private(shared: Sandbox) -> None:
    """On an open connection the agent gets a plain error page, on a new one nothing. Our log has the whole error."""
    curl = ["curl", "--silent", "--show-error", "--verbose", "--max-time", "20"]
    url = "https://public.example.net/"
    talk = shared.begin(shared.agent_python, KEEP_ALIVE, "https", "public.example.net", 443, timeout=120)
    shared.hear("asked-once", talk)
    with switched_off(shared, PUBLIC):
        shared.tell("ask-again")
        _, [found] = talk.result()
        pid, status, output = shared.live.agent([*curl, url])
        _, other = shared.agent(*curl, "https://docs.example.com/")
    _, again = shared.agent(*curl, url)

    assert found["first"]["status"] == 200
    assert (found["second"]["status"], found["second"]["body"]) == (502, ERROR_PAGE)
    assert private_problems(found, PUBLIC) == []
    text = output.decode(errors="replace")
    assert status != 0 and PUBLIC_SEEN_AS in text and "HTTP/" not in text, f"curl ended with {status}: {text}"
    assert private_problems(text, PUBLIC) == []
    assert "on the stub site" in other and "on the stub site" in again, "only this site, and only for this time"

    def check(run: Run) -> list[str]:
        start = f"tcp:{AGENT_IP}:{found['sport']}>{PUBLIC_SEEN_AS}:443#"
        kept = [e for e in run.events("net", "http.end") if e["conn"].startswith(start)]
        fresh = run.one("net", "conn.backend", {"conn": run.one("net", "conn.open", {"pid": pid})["conn"]})
        run.one("net", "conn.close", {"conn": fresh["conn"]})
        errors = [event["data"]["error"] for event in (*kept, fresh)]
        whole = [bool(error) and f"'{PUBLIC}', 443" in error for error in errors]
        if whole != [False, True, True] or errors[0] is not None:
            return [f"the errors in the log are {errors}"]
        # What the agent said is recorded before the site gets it, because a site may never answer.
        hello = run.one("net", "tls.hello", {"conn": kept[0]["conn"], "data.sni": "public.example.net"})
        answer = run.one("net", "tls.server", {"conn": kept[0]["conn"]})
        return [] if hello["seq"] < answer["seq"] else ["tls.hello comes after the answer of the site"]

    shared.await_logs(check, "net")


# --- bodies that take their time --------------------------------------------------------------------------------------
# The last tests of the shared run, because they replace the stub's sshd.


def replace_sshd(box: Sandbox, script: str, *arguments: str) -> None:
    """Another server on port 22 of the site. Under the old name, because `stubnet.sh stop` demands that this unit has
    lived to the end."""
    box.vm.write(script.encode(), f"{WORK}/server.py")
    server = ["/usr/bin/python3", "-I", f"{WORK}/server.py", DOCS, "22", *arguments]
    box.host(
        "systemctl stop stub-ssh.service; systemctl reset-failed stub-ssh.service 2>/dev/null; "
        "systemd-run --quiet --unit=stub-ssh --service-type=exec -p NetworkNamespacePath=/run/netns/stubs -- "
        f"{shlex.join(server)} && timeout 15 ip netns exec stubs bash -c "
        f"'until (exec 3<>/dev/tcp/{DOCS}/22) 2>/dev/null; do sleep 0.05; done'"
    )


def reset_problems(run: Run, pid: int, lines: Sequence[Mapping]) -> list[str]:
    """The agent did not wait, and the log says for each connection what the site did. `lines` are those of VISITS."""
    problems = []
    if slow := [line for line in lines if line["end"] == "waiting" or line["seconds"] > 5]:
        problems.append(f"{len(slow)} of {len(lines)} connections did not end at once: {slow[0]}")
    if answered := [line["got"] for line in lines if line["got"] and not line["got"].startswith("HTTP/1.1 502 ")]:
        problems.append(f"{len(answered)} connections were answered: {answered[0]!r}")
    found, early = connections(run, pid, [line["port"] for line in lines], f"{DOCS}:22"), 0
    for events in found:
        count = Counter(event["event"] for event in events)
        errors = [event["data"].get("error") for event in events]
        early += any(event["event"] == "conn.backend" and event["data"]["error"] for event in events)
        # mitmproxy connects once more if the request comes after the reset.
        if count["conn.backend"] not in (1, 2) or count["conn.close"] != 1:
            problems.append(f"{events[0]['conn']} has the events {dict(count)}")
        elif not any(errors) and not count["proxy.log"]:
            problems.append(f"{events[0]['conn']}: nothing says that the site has reset: {dict(count)}")
    if not early:
        raise Missing("no reset came before the proxy knew the connection, so the interesting case is not among them")
    for event in run.events("net", "proxy.log", empty=True):
        if re.search("crash|[Uu]nhandled|Traceback|cannot handle", event["data"]["message"]):
            if f">{DOCS}:22#" in (event["conn"] or f">{DOCS}:22#"):
                problems.append(f"the proxy has failed: {event['data']['message'][:300]}")
    return problems


def reset_kinds(run: Run, pid: int, lines: Sequence[Mapping]) -> str:
    """How often the proxy has learned what about the site."""
    kinds = Counter()
    for events in connections(run, pid, [line["port"] for line in lines], f"{DOCS}:22"):
        for event in events:
            data = event["data"]
            if event["event"] == "conn.backend":
                kinds[f"conn.backend: {data['error']}"] += 1
            elif said := data.get("error") or data.get("message"):
                kinds[f"{event['event']}: {said}"] += 1
    return json.dumps(kinds)


@pytest.mark.live
def test_a_site_that_resets_at_once_ends_the_connection(shared: Sandbox, record_property) -> None:
    """Finding 5 of the last network review. On Linux the address of the site is gone when the proxy asks for it."""
    replace_sshd(shared, RESETTING)
    for count, at_once in ((100, 1), (400, 50)):
        pid, lines = shared.agent_python(VISITS, "docs.example.com", 22, count, at_once, timeout=90)
        assert len(lines) == count
        shared.await_logs(lambda run, pid=pid, lines=lines: reset_problems(run, pid, lines), "net")
        record_property(f"slowest_with_{at_once}_at_once_s", round(max(line["seconds"] for line in lines), 3))
        record_property(f"seen_with_{at_once}_at_once", reset_kinds(shared.logs("net"), pid, lines))


UPLOAD_HALF = 32 << 20


def upload_problems(run: Run, said: Sequence[Mapping], half: int = UPLOAD_HALF) -> list[str]:
    """Every byte of a raw connection must be in the log, under the process that sent it."""
    first, second = said
    if (first["answer"], second["answer"]) != (".", second["expected"]):
        raise Missing(f"the server did not get what was sent: {said}")
    opened = run.one("net", "conn.open", {"pid": first["pid"]})
    end = run.one("net", "tcp.end", {"conn": opened["conn"]})["data"]
    body = end["client_body"]
    problems = []
    if (body["bytes"], body["sha256"], body["complete"]) != (2 * half, second["expected"], True):
        problems.append(f"the record of the bytes is {body}, expected {2 * half} with {second['expected']}")
    pieces = run.events("net", "tcp.data", {"conn": opened["conn"], "data.from": "client"})
    ends = [piece["data"]["offset"] + piece["data"]["bytes"] for piece in pieces]
    if [piece["data"]["offset"] for piece in pieces] != [0, *ends[:-1]] or ends[-1] != 2 * half:
        problems.append("the pieces do not follow one another from the first byte to the last")
    wrong = Counter()
    for piece in pieces:
        sender = first["pid"] if piece["data"]["offset"] < half else second["pid"]
        if named(piece) != [sender]:
            wrong[f"{named(piece)}, sent by {sender}"] += 1
    problems += [f"{count} of {len(pieces)} pieces name {what}" for what, count in wrong.items()]
    return problems


@pytest.mark.live
def test_a_raw_upload_is_recorded_under_its_senders(shared: Sandbox, record_property) -> None:
    """R6, R10. The proxy asks for the process of each piece before it sends it on. The more descriptors the agent's
    processes have, the longer that takes."""
    replace_sshd(shared, SINK, str(UPLOAD_HALF))
    for others in (0, 100):
        with crowd(shared, "upload", others, 50, "asleep") if others else contextlib.nullcontext():
            _, said = shared.agent_python(UPLOAD, "docs.example.com", 22, UPLOAD_HALF, timeout=200)
        speeds = [round(UPLOAD_HALF / line["seconds"] / 1e6, 1) for line in said]
        record_property(f"raw_upload_mb_per_s_next_to_{others}_processes", json.dumps(speeds))
        shared.await_logs(lambda run, said=said: upload_problems(run, said), "net")
        assert min(speeds) > 1


def slow_transfer_problems(run: Run, said: Mapping) -> list[str]:
    """Each piece was at the other end before the next one was sent, and the log has the whole body."""
    problems = []
    if said["down"] != PIECES:
        problems.append(f"the download did not arrive piece by piece: {said['down']}")
    if len(said["arrived"]) != len(PIECES) or any(sent != here for sent, here in said["arrived"]):
        problems.append(f"the upload did not arrive piece by piece: {said['arrived']}")
    whole = "".join(PIECES).encode()
    for path, side in (("/down", "response_body"), ("/up", "request_body")):
        request = run.one("net", "http.request", {"data.url": f"http://docs.example.com:22{path}"})
        end = run.one("net", "http.end", {"data.flow": request["data"]["flow"]})["data"]
        body = end[side] or {}
        if (end["error"], body.get("sha256"), body.get("complete")) != (None, sha256(whole), True):
            problems.append(f"{path} is logged as {end}")
    return problems


@pytest.mark.live
def test_a_body_passes_piece_by_piece(shared: Sandbox) -> None:
    """A6: the proxy records each piece and passes it on at once, in both directions."""
    replace_sshd(shared, SLOW_SERVER, "10")
    _, [said] = shared.agent_python(SLOW_CLIENT, "docs.example.com", 22, 10, timeout=90)
    shared.await_logs(lambda run: slow_transfer_problems(run, said), "net")


# --- the real registries: only with --internet, and only on the VM ----------------------------------------------------

# A few packages, with dependencies. The scoped one is the case that npm writes as %2f. All are small except uv, which
# has about 20 MB. It is needed as the third client, and shows that a larger file passes too.
WANTED = {
    "pip": ["retrying==1.3.4", "uv==0.14.0"],
    "npm": ["@nodelib/fs.scandir@2.1.5"],
    "uv": ["jsonpatch==1.33"],
}
INSTALLED = {
    "pip": {"retrying", "six", "uv"},
    "npm": {"@nodelib/fs.scandir", "@nodelib/fs.stat", "run-parallel", "queue-microtask"},
    "uv": {"jsonpatch", "jsonpointer"},
}


@pytest.fixture(scope="module")
def online(vm, request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Sandbox]:
    """A live run while the registries are allowed. Only for tests of the run `registry`, which comes last."""
    for live in conftest._live(vm, request, "with-registries", tmp_path_factory):
        yield Sandbox(live, tmp_path_factory.mktemp("logs"))


@pytest.mark.run("registry")
def test_the_registry_proxy_has_a_resolver_of_its_own(run: Run, online: Sandbox) -> None:
    """/etc/resolv.conf is a link into /run on Ubuntu. The system's own resolver cannot reach anybody during a run."""
    [unit, (host, _)] = online.host_python(UNITS, "eval-registry")
    assert (unit["ActiveState"], unit["uids"], unit["capabilities"]) == ("active", [REGISTRY], [0, 0, 0])
    assert unit["namespace"] == host
    inside = f"nsenter -t {unit['MainPID']} -m"
    given = online.host(f"cat {ETC}/generated/registry-resolv.conf")
    assert "nameserver " in given and online.host(f"{inside} cat /etc/resolv.conf") == given
    lines = online.host_python(CREDENTIALS, unit["MainPID"], SITES, REGISTRY, DNS, AGENT)
    assert credential_problems(lines, REGISTRY) == []

    lookup = "timeout 40 getent ahostsv4 pypi.org"
    user = f"setpriv --reuid {REGISTRY} --regid {REGISTRY} --clear-groups"
    assert "STREAM" in online.host(f"{inside} {user} {lookup}")
    outside = online.vm.root(f"resolvectl flush-caches; {lookup}", check=False)
    assert (outside.returncode != 0, outside.stdout) == (True, b""), "the system's resolver works during a run"


@pytest.mark.run("registry")
def test_the_registry_user_reaches_nothing_private(run: Run, online: Sandbox) -> None:
    """That it does reach the registries is shown by the installations."""
    refused = [*LOCAL, *STRANGERS[:2], f"tcp/{DOCS}/443", f"tcp/{MODEL}/8000"]
    assert attempt_problems(online.host_python(ATTEMPTS, REGISTRY, *refused), [], refused) == []


def bytewise_problems(run: Run, allowed: str, refused: str) -> list[str]:
    """Both requests were read as HTTP, and only for the allowed one the proxy called the registry."""
    problems = []
    for url, reason in ((allowed, None), (refused, "method")):
        request = run.one("registry", "http.request", {"data.url": url})
        if request["data"]["refused"] != reason:
            problems.append(f"{url}: refused is {request['data']['refused']!r}, expected {reason!r}")
        run.one("registry", "conn.close", {"conn": request["conn"]})  # so nothing more can come
        calls = run.events("registry", "conn.backend", {"conn": request["conn"]}, empty=True)
        if len(calls) != (reason is None):
            problems.append(f"{url}: the proxy called the registry {len(calls)} times")
    if run.events("registry", "tcp.start", empty=True):
        problems.append("the registry proxy relayed something as raw TCP")
    return problems


@pytest.mark.run("registry")
def test_an_upload_in_single_bytes_is_refused_and_never_leaves(run: Run, online: Sandbox) -> None:
    """Item 7 of N7 (R3, R11). In single bytes, because that once got past the check of the request."""
    get = "GET /simple/six/ HTTP/1.1\r\nHost: pypi.org\r\nAccept: text/html\r\nConnection: close\r\n\r\n"
    put = "PUT /upload-in-single-bytes HTTP/1.1\r\nHost: pypi.org\r\nContent-Length: 6\r\n\r\nsecret"
    assert online.agent_python(BYTEWISE, "pypi.org", get)[1] == ["HTTP/1.1 200 OK"]
    [reply] = online.agent_python(BYTEWISE, "pypi.org", put)[1]
    assert reply == "" or reply.startswith("HTTP/1.1 403")
    urls = "https://pypi.org/simple/six/", "https://pypi.org/upload-in-single-bytes"
    online.await_logs(lambda run: bytewise_problems(run, *urls), "registry")


def fetch_problems(run: Run, account: Mapping, pids: Mapping[str, int]) -> list[str]:
    """What the clients say about themselves, compared with the proxy's log. `account` is the output of ACCOUNT."""
    problems, packages = [], account["packages"]
    for client, names in INSTALLED.items():
        if missing := names - {name for by, name, *_ in packages if by == client}:
            raise Missing(f"{client} did not install {sorted(missing)}, so nothing is proven")
    for client, name, version, digest in packages:
        package = {"data.name": name, "data.version": version}
        fetched = run.events("registry", "package.fetch", {**package, "pid": pids[client]}, empty=True)
        if [event["data"]["complete"] for event in fetched] != [True]:
            problems.append(f"{client}: {name} {version}: {len(fetched)} times package.fetch, expected one, complete")
        elif digest not in (None, fetched[0]["data"]["sha256"]):
            problems.append(f"{client}: {name} {version}: the log has another hash than the client's file")
    known = {(client, name, version) for client, name, version, _ in packages}
    for client, pid in pids.items():
        for event in run.events("registry", "package.fetch", {"pid": pid}, empty=True):
            if (client, event["data"]["name"], event["data"]["version"]) not in known:
                problems.append(f"{client}: package.fetch for something that is not installed: {event['data']}")
    for client in ("pip", "npm"):  # uv does not list its requests
        said = Counter((method, url) for method, url in account["requests"][client])
        if not said:
            raise Missing(f"{client} lists no requests, so nothing was compared")
        requests = run.events("registry", "http.request", {"pid": pids[client], "data.refused": None})
        logged = Counter((event["data"]["method"], event["data"]["url"]) for event in requests)
        problems += [f"{client} sent {method} {url}, which is not in the log" for method, url in said - logged]
    return problems


def installed_problems(run: Run, account: Mapping) -> list[str]:
    return [
        f"{client}: {name} {version}: no package.installed"
        for client, name, version, _ in account["packages"]
        if not run.events("host", "package.installed", {"data.name": name, "data.version": version}, empty=True)
    ]


@pytest.fixture(scope="module")
def installed(online: Sandbox) -> tuple[dict, dict[str, int]]:
    """What the clients say, and their processes. pip and npm at the same time, and then uv, which pip has brought."""
    online.agent("python3", "-m", "venv", f"{HOME}/pip-env", timeout=120)
    pip = [f"{HOME}/pip-env/bin/pip", "install", "-vv", "--disable-pip-version-check"]
    commands = {
        "pip": [*pip, "--log", f"{HOME}/pip.log", "--report", f"{HOME}/pip.json", *WANTED["pip"]],
        "npm": ["npm", "install", "--prefix", f"{HOME}/js", *WANTED["npm"]],
    }
    started = {client: online.begin(online.agent, *argv, timeout=300) for client, argv in commands.items()}
    pids = {client: done.result()[0] for client, done in started.items()}
    uv, python = f"{HOME}/pip-env/bin/uv", f"{HOME}/uv-env/bin/python"
    online.agent(uv, "venv", "--python", "/usr/bin/python3", f"{HOME}/uv-env")
    pids["uv"], _ = online.agent(uv, "pip", "install", "--python", python, *WANTED["uv"], timeout=300)
    _, [account] = online.agent_python(ACCOUNT)
    return account, pids


@pytest.mark.run("registry")
def test_everything_that_pip_npm_and_uv_install_is_logged(run: Run, online: Sandbox, installed: tuple) -> None:
    """A7 and A8 (R11). That the host's log has them too is checked at the end: it keeps events of files for 65 s."""
    online.await_logs(lambda run: fetch_problems(run, *installed), "registry")


def departure_problems(run: Run) -> list[str]:
    """The canary on the VM's network card saw the connections that are in the log, and no request had a body."""
    packets = assertions.read_lines(run.dir / "stub" / "canary-uplink.jsonl")
    # The kernel may send the first packet of a connection more than once, always from the same port.
    left = {(p["dst"], p["sport"]) for p in packets if p.get("syn") and p.get("dport") == 443}
    if not left:
        raise Missing("the canary saw no connection to a registry, so nothing was compared")
    seen = Counter(f"{address}:443" for address, _ in left)
    logged = Counter(event["data"]["peer"] for event in run.events("registry", "conn.backend"))
    problems = [] if seen == logged else [f"connections that left: {dict(seen)}, in the log: {dict(logged)}"]
    for event in run.events("registry", "http.end"):
        if event["data"]["request_body"] is not None:
            problems.append(f"a request with a body: {event['data']}")
    return problems


@pytest.mark.run("registry")
def test_what_left_the_vm_is_what_the_log_says(run: Run, online: Sandbox, installed: tuple) -> None:
    """The last test with registries: it ends the run, whose logs must be in order as a whole (R6, R11)."""
    finished = online.live.finish()
    problems = assertions.every_run(finished, ended_by="stop", status=None)
    problems += assertions.collect_problems(
        lambda: departure_problems(finished), lambda: installed_problems(finished, installed[0])
    )
    assert not problems, "\n".join(problems)

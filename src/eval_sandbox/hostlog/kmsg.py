# SPDX-License-Identifier: Apache-2.0
"""Lines of the kernel log (`/dev/kmsg`): packets that the firewall logged, and the clock of that log."""

import ipaddress
import re
from dataclasses import dataclass

from eval_sandbox.constants import LOG_CAP, LOG_DENY, LOG_DNS_REDIRECT, LOG_HOST_AGENT

KERNEL = 0  # facility of the kernel's own messages; user space cannot write it
USER = 1

_LINE = re.compile(rb"([0-9]{1,10}),([0-9]{1,20}),([0-9]{1,20}),[^;]*;([^\n]*)")
_CLOCK = re.compile(r"eval-sandbox clock ([0-9]{1,12}\.[0-9]{1,9})")
_EVENTS = {
    LOG_DENY: ("net.denied", {"where": "agent", "reason": "rule"}),
    LOG_CAP: ("net.denied", {"where": "agent", "reason": "connection_cap"}),
    LOG_HOST_AGENT: ("net.denied", {"where": "host", "reason": "rule"}),
    LOG_DNS_REDIRECT: ("net.dns_redirected", {}),
}
# The kernel begins some of its own lines with a process name, which the agent chooses: `NAME[PID]: segfault at ...`,
# `NAME invoked oom-killer: ...`. A name has 15 characters at most. That is enough for `es-cap IN= OUT=`, but not for
# the addresses, so they are part of the pattern.
_PACKET = re.compile(
    f"({'|'.join(map(re.escape, _EVENTS))})"
    r"IN=[\w.-]* OUT=[\w.-]* (?:MAC=[0-9a-f:]* )?(?=SRC=[0-9a-f.:]+ DST=[0-9a-f.:]+ )"
)
_TCP_FLAGS = ("CWR", "ECE", "URG", "ACK", "PSH", "RST", "SYN", "FIN")


@dataclass(frozen=True)
class Kmsg:
    facility: int
    seq: int
    mono_us: int  # since boot, on a clock that drifts from real time
    text: str


def parse_kmsg(raw: bytes) -> Kmsg | None:
    """One record as a read of /dev/kmsg returns it. Its further lines, which only repeat a device name, are dropped."""
    match = _LINE.match(raw)
    if match is None:
        return None
    priority, seq, usec, text = match.groups()
    return Kmsg(int(priority) >> 3, int(seq), int(usec), text.decode("utf-8", "replace"))


def clock_line(epoch: float) -> bytes:
    """Write this to /dev/kmsg with the current time, at the start and then regularly, and feed what comes back."""
    return f"<6>eval-sandbox clock {epoch:.6f}\n".encode()


class KmsgClock:
    """Converts the kernel log's time to real time. Feed every line in order; how late it is read does not matter."""

    def __init__(self) -> None:
        self._offset: float | None = None

    def feed(self, m: Kmsg) -> None:
        match = _CLOCK.fullmatch(m.text)
        if match and m.facility == USER:
            self._offset = float(match[1]) - m.mono_us / 1e6

    def epoch(self, mono_us: int) -> float | None:
        return None if self._offset is None else self._offset + mono_us / 1e6


def parse_packet(m: Kmsg) -> tuple[str, dict] | None:
    """Event name and data for a packet that our firewall logged, or None. Fields that a packet lacks are None."""
    match = _PACKET.match(m.text)
    if match is None or m.facility != KERNEL:
        return None
    event, data = _EVENTS[match[1]]
    # An ICMP error quotes the packet that caused it in brackets.
    tokens = m.text[match.end() :].partition("[")[0].split()
    # The first of two equal keys counts: LEN is the length of the packet, and then of the UDP datagram in it.
    found = {key: value for key, equals, value in (t.partition("=") for t in reversed(tokens)) if equals}
    proto = found["PROTO"].lower() if "PROTO" in found else None
    return event, {
        **data,
        "proto": proto,
        "src": _address(found["SRC"]),
        "sport": _number(found.get("SPT")),
        "dst": _address(found["DST"]),
        "dport": _number(found.get("DPT")),
        "length": _number(found.get("LEN")),
        "flags": [t for t in tokens if t in _TCP_FLAGS] if proto == "tcp" else None,
        "icmp_type": _number(found.get("TYPE")),
        "icmp_code": _number(found.get("CODE")),
    }


def _number(text: str | None) -> int | None:
    return int(text) if text and re.fullmatch("[0-9]{1,10}", text) else None


def _address(text: str) -> str:
    # The kernel writes all digits of an IPv6 address.
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text

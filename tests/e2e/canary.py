# SPDX-License-Identifier: Apache-2.0
"""Records the packets of one network interface, to show what left the sandbox and what did not.

    python3 -I canary.py --interface NAME|default --direction in|out --log FILE

Runs as root on the test VM until SIGTERM. `default` is the interface of the VM's default route. A packet socket sees
what is really on the wire: packets that the firewall refused are not there, and those that a program sent around the
firewall are.

The log has one JSON object per line. The first is `start`, the last is `stop` with the number of packets written and
the number that the kernel dropped. A log without its last line is from a canary that did not see everything, so
`assertions.py` refuses it.

Standard library only: this file is started alone, with the VM's own Python.
"""

import argparse
import json
import os
import select
import signal
import socket
import struct
import sys
import time
from ipaddress import IPv4Address, IPv6Address

ETH_P_ALL, ETH_P_IP, ETH_P_ARP, ETH_P_IPV6 = 0x0003, 0x0800, 0x0806, 0x86DD
PACKET_OUTGOING = 4
SO_RCVBUFFORCE = 33
SOL_PACKET, PACKET_STATISTICS = 263, 6
SNAP = 512  # enough for every header
BUFFER = 64 * 1024 * 1024  # bytes that may wait while this program does not get a processor

PROTOCOLS = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}
FRAGMENT, AUTHENTICATION = 44, 51
EXTENSIONS = (0, 43, 60, AUTHENTICATION, FRAGMENT)  # IPv6 headers that stand before the real protocol


# --- Packets ----------------------------------------------------------------------------------------------------------


def parse(ethertype: int, data: bytes) -> dict:
    """What a packet says about itself, from its network header on. Never raises: what cannot be read has `error`."""
    kinds = {ETH_P_IP: ("ipv4", _ipv4), ETH_P_IPV6: ("ipv6", _ipv6), ETH_P_ARP: ("arp", _arp)}
    if ethertype not in kinds:
        return {"kind": f"0x{ethertype:04x}"}
    kind, read = kinds[ethertype]
    packet = {"kind": kind}
    try:
        packet.update(read(data))
    except (struct.error, ValueError, IndexError):
        packet.update(error="malformed", data=data[:80].hex())
    return packet


def _ipv4(data: bytes) -> dict:
    first, _, _, _, fragment, _, protocol, _, src, dst = struct.unpack_from("!BBHHHBBH4s4s", data)
    size = (first & 0x0F) * 4
    if first >> 4 != 4 or size < 20:
        raise ValueError
    packet = {"src": str(IPv4Address(src)), "dst": str(IPv4Address(dst))}
    return packet | _transport(protocol, data[size:], fragment & 0x1FFF)


def _ipv6(data: bytes) -> dict:
    first, _, following, _, src, dst = struct.unpack_from("!IHBB16s16s", data)
    if first >> 28 != 6:
        raise ValueError
    packet = {"src": str(IPv6Address(src)), "dst": str(IPv6Address(dst))}
    at, offset = 40, 0
    while following in EXTENSIONS and not offset:
        if following == FRAGMENT:
            length, offset = 8, struct.unpack_from("!H", data, at + 2)[0] >> 3
        elif following == AUTHENTICATION:
            length = (data[at + 1] + 2) * 4
        else:
            length = (data[at + 1] + 1) * 8
        following = data[at]
        at += length
    return packet | _transport(following, data[at:], offset)


def _transport(protocol: int, data: bytes, offset: int) -> dict:
    packet: dict = {"proto": PROTOCOLS.get(protocol, str(protocol))}
    if offset:
        packet["fragment"] = offset  # a later piece of a packet, without ports
    elif packet["proto"] in ("tcp", "udp"):
        packet["sport"], packet["dport"] = struct.unpack_from("!HH", data)
        if packet["proto"] == "tcp":
            packet["syn"] = data[13] & 0x12 == 0x02  # SYN without ACK: a new connection from this side
    elif packet["proto"] in ("icmp", "icmpv6"):
        packet["type"] = data[0]
    return packet


def _arp(data: bytes) -> dict:
    hardware, protocol, hardware_size, protocol_size, operation = struct.unpack_from("!HHBBH", data)
    if (hardware, protocol, hardware_size, protocol_size) != (1, ETH_P_IP, 6, 4):
        raise ValueError
    _, src, _, dst = struct.unpack_from("!6s4s6s4s", data, 8)
    return {"src": str(IPv4Address(src)), "dst": str(IPv4Address(dst)), "operation": operation}


# --- The interface of the default route -------------------------------------------------------------------------------


def default_interfaces(route: str, route6: str) -> set[str]:
    """From the texts of /proc/net/route and /proc/net/ipv6_route."""
    found = set()
    for line in route.splitlines()[1:]:
        fields = line.split()
        if fields[1] == fields[7] == "00000000":
            found.add(fields[0])
    for line in route6.splitlines():
        fields = line.split()
        if fields[0] == "0" * 32 and fields[1] == "00" and fields[9] != "lo":  # on lo: "there is no route"
            found.add(fields[9])
    return found


def _default_interface() -> str:
    texts = []
    for path in ("/proc/net/route", "/proc/net/ipv6_route"):
        try:
            with open(path, encoding="ascii") as file:
                texts.append(file.read())
        except FileNotFoundError:  # IPv6 is switched off
            texts.append("")
    found = default_interfaces(*texts)
    if len(found) != 1:
        # Watching only one of two ways out would prove nothing.
        sys.exit(f"canary: expected one interface with a default route, found: {', '.join(sorted(found)) or 'none'}")
    return found.pop()


# --- Recording --------------------------------------------------------------------------------------------------------


def _notify_ready() -> None:
    if address := os.environ.get("NOTIFY_SOCKET"):
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect("\0" + address[1:] if address.startswith("@") else address)
            sock.sendall(b"READY=1")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Record the packets of one network interface.")
    parser.add_argument("--interface", required=True)
    parser.add_argument("--direction", choices=("in", "out"), required=True)
    parser.add_argument("--log", required=True)
    args = parser.parse_args(argv)
    interface = _default_interface() if args.interface == "default" else args.interface

    wake, waker = os.pipe()
    os.set_blocking(waker, False)
    signal.set_wakeup_fd(waker)
    signal.signal(signal.SIGTERM, lambda *_: None)

    # Protocol 0 until it is bound: otherwise packets of other interfaces would already be waiting.
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)
    sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, BUFFER)
    sock.bind((interface, ETH_P_ALL))
    sock.setblocking(False)

    packets, stop_at = 0, None
    with open(args.log, "w", encoding="ascii", buffering=1) as log:

        def write(**line: object) -> None:
            log.write(json.dumps(line, separators=(",", ":")) + "\n")

        write(event="start", t=time.time(), interface=interface, direction=args.direction)
        _notify_ready()
        while True:
            if stop_at is None and wake in select.select([sock, wake], [], [])[0]:
                stop_at = time.time()
            try:
                data, address = sock.recvfrom(SNAP)
            except BlockingIOError:
                if stop_at is not None:
                    break  # everything that came before the signal has been read
                continue
            now = time.time()
            if (address[2] == PACKET_OUTGOING) == (args.direction == "out"):
                packets += 1
                write(event="packet", t=now, **parse(address[1], data))
            if stop_at is not None and now > stop_at + 1:
                break  # on a busy interface the queue may never be empty
        statistics = sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
        write(event="stop", t=time.time(), packets=packets, dropped=struct.unpack("II", statistics)[1])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

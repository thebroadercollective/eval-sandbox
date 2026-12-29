# SPDX-License-Identifier: Apache-2.0
"""Loading, checking and querying the nftables table `inet eval_sandbox`, and the online window.

The ruleset itself comes from `render`. Other tables are never touched.
"""

import hashlib
import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from eval_sandbox import constants, system

TABLE = f"inet {constants.NFT_TABLE}"
# In one file with a ruleset, this replaces the table in one transaction. Alone, it removes the table.
_RESET = f"add table {TABLE}\ndelete table {TABLE}\n"
_HASH = re.compile(rb'comment "eval-sandbox sha256:([0-9a-f]{64})"')


def check(path: system.StrPath) -> None:
    system.run(["nft", "-c", "-f", str(path)])


def load(path: system.StrPath) -> None:
    system.run(["nft", "-f", str(path)])


def file_hash(path: system.StrPath) -> str | None:
    """The hash in the file's comment. None if the file is missing or does not match its own hash."""
    try:
        text = Path(path).read_bytes()
    except FileNotFoundError:
        return None
    match = _HASH.search(text)
    if match is None:
        return None
    # The renderer computed the hash with zeros in its place.
    digest = hashlib.sha256(text[: match.start(1)] + b"0" * 64 + text[match.end(1) :]).hexdigest()
    return digest if digest.encode() == match[1] else None


def live_hash() -> str | None:
    """The hash in the comment of the live table. None if the table or its comment is missing."""
    listing = system.run(["nft", "-s", "list", "table", *TABLE.split()], check=False)
    match = _HASH.search(listing.stdout.encode()) if listing.returncode == 0 else None
    return match[1].decode() if match else None


def foreign_tables() -> list[str]:
    """Family and name of every table that is not ours."""
    return [table for table in _tables() if table != TABLE]


def saved_rules(boot_file: system.StrPath) -> str:
    """A file for `nft -f` that brings back the table as it is now, or removes it if there is none."""
    live = live_hash()
    if live is not None and live == file_hash(boot_file):
        return Path(boot_file).read_text(encoding="utf-8")
    if TABLE in _tables():
        return _RESET + system.run(["nft", "-s", "list", "table", *TABLE.split()]).stdout
    return _RESET


def _tables() -> list[str]:
    return [line.removeprefix("table ").strip() for line in system.run(["nft", "list", "tables"]).stdout.splitlines()]


def counters() -> dict[str, int]:
    """Packets counted by each named counter since the rules were loaded."""
    listing = json.loads(system.run(["nft", "-j", "list", "counters", "table", *TABLE.split()]).stdout)
    found = (item["counter"] for item in listing["nftables"] if "counter" in item)
    return {counter["name"]: counter["packets"] for counter in found}


# --- online window ----------------------------------------------------------------------------------------------------


def window_open() -> bool:
    listing = system.run(["nft", "-j", "list", "set", *TABLE.split(), "window"], check=False)
    if listing.returncode != 0:
        return False  # no table, so no window in it
    return any(item["set"].get("elem") for item in json.loads(listing.stdout)["nftables"] if "set" in item)


def open_window(seconds: int = constants.WINDOW_SECONDS) -> None:
    """Open the window, or renew its time. The kernel closes it when the time is over."""
    # Adding an element that exists does not renew its timeout, so flush first.
    commands = (
        f"flush set {TABLE} window\nadd element {TABLE} window {{ {constants.WINDOW_MARK:#x} timeout {seconds}s }}\n"
    )
    system.run(["nft", "-f", "-"], input=commands)


def close_window() -> None:
    """Cut the network, then end everything that was using it. Each step runs even if the one before it failed."""
    try:
        system.run(["nft", "flush", "set", *TABLE.split(), "window"])
    finally:
        try:
            system.run(["systemctl", "stop", "eval-setup-*.service"], timeout=120)
        finally:
            system.kill_uid(constants.UIDS["eval-build"])


@contextmanager
def online_window() -> Iterator[None]:
    if system.run_active():
        raise system.SandboxError('a run is active: wait for it or use "eval-sandbox stop"')
    try:
        open_window()
        yield
    finally:
        close_window()

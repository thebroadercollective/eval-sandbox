# SPDX-License-Identifier: Apache-2.0
"""The events of a complete raw audit log, without the service."""

from collections.abc import Iterable

from eval_sandbox.hostlog.converter import Converter, FindVersion, Out
from eval_sandbox.hostlog.dirindex import DirIndex
from eval_sandbox.hostlog.records import Assembler, parse_line


def convert(
    lines: Iterable[bytes], index: DirIndex, find_version: FindVersion = lambda *_: None, first_serial: int = 0
) -> list[Out]:
    out: list[Out] = []
    assembler, converter = Assembler(first_serial), Converter(out.append, index, find_version)
    for line in lines:
        rec = parse_line(line)
        if rec and not rec.type.startswith("DAEMON_"):
            for ev in assembler.feed(rec):
                converter.feed(ev)
    for ev in assembler.close():
        converter.feed(ev)
    converter.close()
    return out

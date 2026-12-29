# SPDX-License-Identifier: Apache-2.0
"""One limit for the memory that many connections hold together. Used by the gateway and by the proxies."""

from typing import Any


class Budget:
    """Limits how much of what others have sent is in memory. A holder has the attribute `held`."""

    def __init__(self, limit: int):
        self.limit = limit
        self.used = 0

    def hold(self, holder: Any, size: int) -> bool:
        """Count `size` bytes for the holder, instead of what it held before. False if that is too much for now."""
        if size > holder.held and self.used + size - holder.held > self.limit:
            return False
        self.used += size - holder.held
        holder.held = size
        return True

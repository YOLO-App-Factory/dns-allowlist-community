"""Bounded token buckets."""

from __future__ import annotations

import ipaddress
import time
from collections import OrderedDict


class Buckets:
    def __init__(self, rate: float, burst: float, max_keys: int = 4096, clock=time.monotonic):
        self.rate, self.burst, self.max_keys, self.clock = rate, burst, max_keys, clock
        self.state: OrderedDict = OrderedDict()

    def take(self, key="") -> bool:
        now = self.clock()
        tokens, then = self.state.pop(key, (self.burst, now))
        tokens = min(self.burst, tokens + (now - then) * self.rate)
        ok = tokens >= 1
        self.state[key] = (tokens - 1 if ok else tokens, now)
        if len(self.state) > self.max_keys:
            self.state.popitem(last=False)
        return ok


def client_key(address) -> str:
    """One bucket per IPv4 address or IPv6 /64."""
    if address.version == 6:
        return str(ipaddress.ip_network((address, 64), strict=False))
    return str(address)

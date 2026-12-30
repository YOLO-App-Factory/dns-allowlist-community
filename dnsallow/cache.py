"""In-memory cache of upstream DNS answers.

Entries hold only the upstream reply for a name and type. Policy is applied again
on every query, so a deny or revoke still takes effect at once on this server.
The cache is bounded, lost on restart, and never written to the database.
"""

from __future__ import annotations

import time
from collections import OrderedDict

import dns.exception
import dns.message

CACHE_MAX_ENTRIES = 4_096


class AnswerCache:
    def __init__(self, max_entries: int = CACHE_MAX_ENTRIES, clock=time.monotonic):
        self.max_entries = max_entries
        self.clock = clock
        self.generation = 0
        self._entries: OrderedDict[tuple[str, int], tuple[bytes, float, int, int]] = OrderedDict()

    def __len__(self):
        self._drop_expired()
        return len(self._entries)

    def clear(self) -> int:
        """Drop every entry and ignore stores from lookups that started before this call."""
        removed = len(self)
        self.generation += 1
        self._entries.clear()
        return removed

    def lookup(self, name: str, qtype: int, upstream_generation: int):
        """Return a copy of a cached upstream reply with remaining TTLs, or None."""
        key = (name, qtype)
        entry = self._entries.get(key)
        if entry is None:
            return None
        wire, expires_at, cache_generation, stored_upstream = entry
        remaining = int(expires_at - self.clock())
        if remaining <= 0 or cache_generation != self.generation or stored_upstream != upstream_generation:
            del self._entries[key]
            return None
        self._entries.move_to_end(key)
        try:
            response = dns.message.from_wire(wire, one_rr_per_rrset=True)
        except (dns.exception.DNSException, ValueError, IndexError):
            del self._entries[key]
            return None
        for rrset in (*response.answer, *response.authority, *response.additional):
            rrset.ttl = min(rrset.ttl, remaining)
        return response

    def store(self, name: str, qtype: int, response, cache_generation: int, upstream_generation: int,
              max_ttl: int) -> bool:
        """Keep a successful upstream reply if this lookup still belongs to the current cache."""
        if cache_generation != self.generation:
            return False
        ttl = _ttl(response, max_ttl)
        if ttl <= 0:
            return False
        try:
            wire = response.to_wire(max_size=65535)
        except dns.exception.DNSException:
            return False
        key = (name, qtype)
        self._drop_expired()
        self._entries[key] = (wire, self.clock() + ttl, cache_generation, upstream_generation)
        self._entries.move_to_end(key)
        while len(self._entries) > self.max_entries:
            self._entries.popitem(last=False)
        return True

    def _drop_expired(self):
        now = self.clock()
        expired = [key for key, (_, expires_at, generation, _) in self._entries.items()
                   if expires_at <= now or generation != self.generation]
        for key in expired:
            del self._entries[key]


def _ttl(response, max_ttl: int) -> int:
    ttls = [rrset.ttl for rrset in response.answer]
    ttl = min(ttls) if ttls else max_ttl
    return min(ttl, max_ttl)

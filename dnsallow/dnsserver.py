"""UDP and TCP DNS front end."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import struct
import time

import dns.asyncquery
import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype

from . import names
from .cache import AnswerCache
from .config import Config
from .limits import Buckets, client_key
from .metrics import DnsMetrics
from .resolver import SUPPORTED_TYPES, Blocked, build_answer
from .store import Store

log = logging.getLogger("dnsallow.dns")
EDNS_SIZE = 1232
UPSTREAM_TIMEOUT = 3.0
UPSTREAM_DEADLINE = 6.0
MAX_INFLIGHT = 200
MAX_TCP = 64
MAX_TCP_PER_CLIENT = 32
TCP_IDLE = 10.0
FIREFOX_CANARY = "use-application-dns.net"


def _deny_reason(verdict) -> str:
    if verdict.source == "imported":
        return f"imported {verdict.rule} ({verdict.scope})"
    return f"rule {verdict.rule} ({verdict.scope})"


def _raw_reply(wire: bytes, rcode: int) -> bytes:
    """Header-only reply for messages that cannot be parsed."""
    ident, flags = struct.unpack("!HH", wire[:4])
    return struct.pack("!HHHHHH", ident, 0x8000 | (flags & 0x7900) | rcode, 0, 0, 0, 0)


class DnsService:
    def __init__(self, cfg: Config, store: Store):
        self.cfg, self.store = cfg, store
        self.clients = Buckets(cfg.client_qps, cfg.client_qps * 2)
        self.everyone = Buckets(cfg.global_qps, cfg.global_qps * 2)
        self.inflight = 0
        self.last_ok: float | None = None
        self.last_error: float | None = None
        self.tcp_clients: dict[str, int] = {}
        self.tasks: set[asyncio.Task] = set()
        self.udp = self.tcp = None
        self.metrics = DnsMetrics()
        self.cache = AnswerCache()

    async def start(self):
        loop = asyncio.get_running_loop()
        self.udp, _ = await loop.create_datagram_endpoint(
            lambda: _Udp(self), local_addr=(self.cfg.dns_listen, self.cfg.dns_port))
        self.tcp = await asyncio.start_server(self._tcp, self.cfg.dns_listen, self.cfg.dns_port, limit=70_000)

    async def stop(self):
        if self.udp:
            self.udp.close()
        if self.tcp:
            self.tcp.close()
        for task in list(self.tasks):
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)

    def spawn(self, coro):
        task = asyncio.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    # -- request handling -----------------------------------------------------
    async def handle(self, wire: bytes, peer: str, tcp: bool) -> bytes | None:
        started = time.monotonic()
        reply = await self._handle(wire, peer, tcp)
        if reply is not None:
            # Only replies are samples. Silent drops (disallowed clients, short or response messages) are not.
            self.metrics.observe_handling((time.monotonic() - started) * 1000)
        return reply

    async def _handle(self, wire: bytes, peer: str, tcp: bool) -> bytes | None:
        if len(wire) < 12 or wire[2] & 0x80:
            return None  # too short, or itself a response
        address = ipaddress.ip_address(peer.partition("%")[0])
        address = getattr(address, "ipv4_mapped", None) or address
        if not any(address in net for net in self.cfg.allowed_clients):
            return None  # silence: no reflection towards spoofed public addresses
        limited = not (self.clients.take(client_key(address)) and self.everyone.take())
        if (wire[2] >> 3) & 0xF != dns.opcode.QUERY:
            return _raw_reply(wire, dns.rcode.NOTIMP)
        try:
            query = dns.message.from_wire(wire)
        except (dns.exception.DNSException, ValueError, IndexError, struct.error):
            return _raw_reply(wire, dns.rcode.FORMERR)
        if len(query.question) != 1 or query.answer or query.authority:
            return _raw_reply(wire, dns.rcode.FORMERR)

        reply = dns.message.make_response(query, recursion_available=True, our_payload=EDNS_SIZE)
        if query.edns > 0:
            reply.set_rcode(dns.rcode.BADVERS)
        elif limited:
            self.store.count("limited")
            reply.set_rcode(dns.rcode.REFUSED)
        else:
            try:
                await self._answer(query, reply)
            except Exception as exc:  # fail closed on anything unforeseen
                log.error("query failed: %s", type(exc).__name__)
                reply.answer = []
                reply.set_rcode(dns.rcode.SERVFAIL)
        limit = 65535 if tcp else min(EDNS_SIZE, max(512, query.payload if query.edns >= 0 else 512))
        try:
            return reply.to_wire(max_size=limit)
        except dns.exception.TooBig:
            reply.answer = []
            reply.flags |= dns.flags.TC
            return reply.to_wire(max_size=limit)

    def _refuse(self, reply, text):
        reply.answer = []
        reply.set_rcode(dns.rcode.REFUSED)
        if reply.edns >= 0:
            reply.use_edns(0, 0, EDNS_SIZE, options=[dns.edns.EDEOption(dns.edns.EDECode.BLOCKED, text)])

    async def _answer(self, query, reply):
        question = query.question[0]
        name = names.key(question.name)
        if question.rdclass != dns.rdataclass.IN or name is None:
            self.store.count("unsupported")
            return self._refuse(reply, "Unsupported question")
        qtype = dns.rdatatype.to_text(question.rdtype)
        if name == FIREFOX_CANARY:
            reply.set_rcode(dns.rcode.NXDOMAIN)  # documented signal to keep DoH off by default
            return self.store.record(name, qtype, "denied", "Firefox DoH canary answered NXDOMAIN")

        verdict = self.store.verdict(name)
        observing = self.store.learning
        listing = self.store.blocklist
        # Built-in denials stay enforced. Saved allow/deny/unknown policy is observation-only while learning.
        if verdict.scope == "built-in" or (verdict.action == "deny" and not observing):
            self.store.record(name, qtype, "denied", _deny_reason(verdict))
            return self._refuse(reply, "Denied by policy")
        supported, busy = question.rdtype in SUPPORTED_TYPES, self.inflight >= MAX_INFLIGHT
        if verdict.action == "unknown":
            # Only an in-memory note: the database write and any AI review happen later, in other tasks.
            # Learning logs unsuccessful lookups instead of queueing them for review.
            if not observing and not listing:
                self.store.enqueue(name, qtype, forwarded=False)
                self.store.record(name, qtype, "unknown", "Not on the allowlist")
                return self._refuse(reply, "Awaiting review")
        if not supported:
            self.store.record(name, qtype, "blocked", "Unsupported record type")
            return self._refuse(reply, "Unsupported record type")
        cached = self.cache.lookup(name, question.rdtype, self.store.upstream_generation)
        if cached is None and busy:
            self.store.record(name, qtype, "error", "Too many upstream queries in flight")
            return reply.set_rcode(dns.rcode.SERVFAIL)

        if cached is not None:
            response, generation = cached, self.store.upstream_generation
        else:
            generation = self.store.upstream_generation
            cache_generation = self.cache.generation
            self.inflight += 1
            forwarded_at = time.monotonic()
            try:
                response, generation = await self._forward(name, question.rdtype)
            except (dns.exception.DNSException, OSError, EOFError, asyncio.TimeoutError) as exc:
                self._note_upstream(generation, ok=False)
                reason = f"Upstream {type(exc).__name__}"
                if observing:
                    reason += "; Learning mode: unsuccessful lookup logged, not queued for review"
                self.store.record(name, qtype, "error", reason)
                return reply.set_rcode(dns.rcode.SERVFAIL)
            finally:
                # Include timeouts, SERVFAIL retries and the wait until a final NOERROR or NXDOMAIN.
                self.metrics.observe_upstream((time.monotonic() - forwarded_at) * 1000)
                self.inflight -= 1

            rcode = response.rcode()
            if rcode not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                self._note_upstream(generation, ok=False)
                reason = f"Upstream {dns.rcode.to_text(rcode)}"
                if observing:
                    reason += "; Learning mode: unsuccessful lookup logged, not queued for review"
                self.store.record(name, qtype, "error", reason)
                return reply.set_rcode(dns.rcode.SERVFAIL)
            self._note_upstream(generation, ok=True)
            # A clear or resolver change during this lookup must not refill the cache.
            self.cache.store(name, question.rdtype, response, cache_generation, generation, self.cfg.max_ttl)

        rcode = response.rcode()
        try:
            # Mode and rules are read again here, so a switch to strict also stops queries in flight.
            # A new saved deny is logged in learning mode and enforced again once strict mode is back.
            observing = self.store.learning
            listing = self.store.blocklist
            answer, learned, observed = build_answer(
                name, question.rdtype, response, self.store.verdict, self.cfg.max_ttl,
                self._learnable if observing or listing else None, observe=observing)
        except Blocked as exc:
            if not observing:
                for target in exc.unknown:
                    if self.store.verdict(target).action == "unknown":
                        self.store.enqueue(target, qtype, via=name)
            self.store.record(name, qtype, "blocked", exc.reason)
            return self._refuse(reply, "Alias or answer not verified")
        reply.answer = answer
        reply.set_rcode(rcode)
        notes = [dns.rcode.to_text(rcode)] if rcode else []
        verdict = self.store.verdict(name)
        would = []
        if observing and verdict.action == "deny":
            would.append(f"Would refuse in strict mode: {_deny_reason(verdict)}")
        elif observing and verdict.action != "allow":
            notes.append("Learning mode: would refuse in strict mode")
        elif listing and verdict.action == "allow" and verdict.source == "manual":
            notes.append("Blocklist mode: administrator allow exception")
        elif listing and verdict.action != "allow":
            notes.append("Blocklist mode: no matching deny; resolved by default")
        if learned and listing:
            notes.append(f"Blocklist mode: alias target {learned[0]} resolved by default")
        for target in observed:
            would.append(f"Would refuse in strict mode: alias target {target} is denied")
        queued, missed = [], []
        # Persist later, and only after a verified NOERROR. Unsuccessful lookups are logged, not queued.
        if observing and rcode == dns.rcode.NOERROR and not would:
            if verdict.action == "unknown" and self._learnable(name):
                (queued if self.store.queue_learn(name) else missed).append(name)
            elif verdict.action == "unknown":
                notes.append("Learning mode: name is not eligible for a learned allow")
            for target in learned:
                (queued if self.store.queue_learn(target, via=name) else missed).append(target)
        elif observing and rcode == dns.rcode.NXDOMAIN and verdict.action == "unknown":
            notes.append("Learning mode: unsuccessful lookup logged, not queued for review")
        if queued:
            notes.append("Learning mode: exact-name allow queued for " + ", ".join(queued[:3])
                         + ("..." if len(queued) > 3 else ""))
        if missed:
            notes.append("Learning mode: exact-name allow was not queued for " + ", ".join(missed[:3])
                         + ("..." if len(missed) > 3 else ""))
        if would:
            notes = would + notes
        outcome = ("would-block" if would else
                   "forwarded" if verdict.action != "allow" or (learned and observing) or queued or missed else "allowed")
        self.store.record(name, qtype, outcome, "; ".join(notes))

    def _learnable(self, target: str) -> bool:
        """Learning mode passes public alias targets only; a public name must not lead to an internal one."""
        return names.can_learn(target, self.cfg.internal_suffixes)

    def isolate_upstreams(self):
        """Drop health notes and cached answers from the previous resolver list."""
        self.last_ok = self.last_error = None
        self.cache.clear()

    def clear_cache(self) -> int:
        """Drop cached upstream answers only. Rules, logs and resolver settings stay."""
        return self.cache.clear()

    def _note_upstream(self, generation, ok):
        if generation != self.store.upstream_generation:
            return
        if ok:
            self.last_ok = time.time()
        else:
            self.last_error = time.time()

    async def _forward(self, name: str, qtype: int):
        # Snapshot the list so a Settings change cannot mix resolvers inside one query.
        servers = tuple(self.store.upstreams)
        generation = self.store.upstream_generation
        deadline = time.monotonic() + (UPSTREAM_TIMEOUT if len(servers) == 1 else UPSTREAM_DEADLINE)
        # A fresh query: nothing from the client (EDNS options, client subnet) is passed on.
        query = dns.message.make_query(dns.name.from_text(name), qtype, use_edns=0, payload=EDNS_SIZE)
        last_response = last_error = None
        for ip, port in servers:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                response, _ = await dns.asyncquery.udp_with_fallback(
                    query, ip, timeout=min(UPSTREAM_TIMEOUT, remaining), port=port,
                    ignore_unexpected=True, ignore_errors=True, one_rr_per_rrset=True)
            except (dns.exception.DNSException, OSError, EOFError, asyncio.TimeoutError) as exc:
                last_error = exc
                continue
            if response.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                return response, generation
            last_response = response
        if last_response is not None:
            return last_response, generation
        raise last_error or dns.exception.Timeout()

    # -- TCP ---------------------------------------------------------------------
    async def _tcp(self, reader, writer):
        peer = writer.get_extra_info("peername")
        ip = peer[0] if peer else ""
        if not ip or sum(self.tcp_clients.values()) >= MAX_TCP or self.tcp_clients.get(ip, 0) >= MAX_TCP_PER_CLIENT:
            writer.close()
            return
        self.tcp_clients[ip] = self.tcp_clients.get(ip, 0) + 1
        try:
            while True:
                async with asyncio.timeout(TCP_IDLE):
                    size = int.from_bytes(await reader.readexactly(2))
                    wire = await reader.readexactly(size)
                reply = await self.handle(wire, ip, tcp=True)
                if reply is None:
                    break
                writer.write(len(reply).to_bytes(2) + reply)
                async with asyncio.timeout(TCP_IDLE):
                    await writer.drain()
        except (asyncio.IncompleteReadError, TimeoutError, ConnectionError):
            pass
        finally:
            self.tcp_clients[ip] -= 1
            if not self.tcp_clients[ip]:
                del self.tcp_clients[ip]
            writer.close()


class _Udp(asyncio.DatagramProtocol):
    def __init__(self, service: DnsService):
        self.service = service

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if addr[1]:
            self.service.spawn(self._reply(data, addr))

    async def _reply(self, data, addr):
        reply = await self.service.handle(data, addr[0], tcp=False)
        if reply is not None and not self.transport.is_closing():
            self.transport.sendto(reply, addr)

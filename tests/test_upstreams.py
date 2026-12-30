"""Configurable upstream resolvers: validation, failover, persistence and Settings."""

import asyncio
import sqlite3
import time

import dns.asyncquery
import dns.message
import dns.rcode
import pytest
from conftest import Browser, free_port, running
from mock_upstream import Upstream

from dnsallow import config
from dnsallow.dnsserver import UPSTREAM_DEADLINE, UPSTREAM_TIMEOUT
from dnsallow.store import SCHEMA_VERSION, Store

NOERROR, SERVFAIL, NXDOMAIN = dns.rcode.NOERROR, dns.rcode.SERVFAIL, dns.rcode.NXDOMAIN


def allow(box, *names):
    for name in names:
        box.store.add_rule(name, "exact", "allow")


async def ask(box, name, timeout=8):
    query = dns.message.make_query(name, "A")
    return await dns.asyncquery.udp(query, "127.0.0.1", timeout=timeout, port=box.cfg.dns_port)


class Silent(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        pass

    async def start(self):
        self.transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: self, local_addr=("127.0.0.1", 0))
        self.port = self.transport.get_extra_info("sockname")[1]
        self.server = await asyncio.start_server(self._tcp, "127.0.0.1", self.port)
        return self

    async def _tcp(self, reader, writer):
        await asyncio.sleep(30)
        writer.close()

    def stop(self):
        self.transport.close()
        self.server.close()


class AlwaysFail(Upstream):
    def _handle(self, wire):
        self.wires.append(wire)
        self.seen.append(dns.message.from_wire(wire).question[0].name.to_text(omit_final_dot=True))
        reply = dns.message.make_response(dns.message.from_wire(wire), recursion_available=True)
        reply.set_rcode(dns.rcode.SERVFAIL)
        return reply


def test_legacy_upstream_forms_and_list_validation():
    assert config.load({"UPSTREAM_DNS": "[2001:db8::1]:5353"}).upstream_port == 5353
    assert config.load({"UPSTREAM_DNS": "2001:db8::1"}).upstream_ip == "2001:db8::1"
    parsed = config.parse_upstream_list("192.0.2.1\n[2001:db8::1]:5353", "127.0.0.1", 5300)
    assert parsed == (("192.0.2.1", 53), ("2001:db8::1", 5353))
    for raw in ("dns.example.com", "192.0.2.1, dns.google", "0.0.0.0", "224.0.0.1", "",
                "127.0.0.1:5300", "192.0.2.1\n192.0.2.1", "1.1.1.1\n1.0.0.1\n8.8.8.8\n9.9.9.9\n8.8.4.4"):
        with pytest.raises(config.UpstreamError):
            config.parse_upstream_list(raw, "127.0.0.1", 5300)


def test_version_3_database_keeps_the_environment_default(tmp_path):
    cfg = config.load({"UPSTREAM_DNS": "192.0.2.1", "DATA_DIR": str(tmp_path)})
    store = Store(cfg)
    store.close()
    db = sqlite3.connect(tmp_path / "dnsallow.db")
    db.execute("PRAGMA user_version=3")
    db.close()
    store = Store(cfg)
    assert store.one("PRAGMA user_version")[0] == SCHEMA_VERSION
    assert store.upstreams == (("192.0.2.1", 53),) and store.upstreams_saved is False
    store.close()


async def test_settings_override_applies_without_restart_and_resets(box, browser):
    other = await Upstream().start()
    try:
        allow(box, "www.example.com")
        assert (await ask(box, "www.example.com")).rcode() == NOERROR
        assert box.upstream.seen == ["www.example.com"] and box.dns.last_ok
        await browser.login()
        text = await browser.get("/settings")
        assert "UPSTREAM_DNS" in text and f"127.0.0.1:{box.upstream.port}" in text
        await browser.post("/upstreams", page="/settings", servers=f"127.0.0.1:{other.port}")
        assert browser.status == 200 and box.store.upstreams == (("127.0.0.1", other.port),)
        assert box.dns.last_ok is None and box.dns.last_error is None
        box.upstream.seen.clear()
        assert (await ask(box, "www.example.com")).rcode() == NOERROR
        assert other.seen == ["www.example.com"] and box.upstream.seen == []
        await browser.post("/upstreams/reset", page="/settings")
        assert box.store.upstreams_saved is False
        assert box.store.upstreams == (("127.0.0.1", box.upstream.port),)
        other.seen.clear()
        assert (await ask(box, "www.example.com")).rcode() == NOERROR
        assert box.upstream.seen == ["www.example.com"] and other.seen == []
        actions = [r["action"] for r in box.store.all(
            "SELECT action FROM audit WHERE action LIKE 'upstream%' ORDER BY id")]
        assert actions == ["upstream resolvers set", "upstream resolvers reset"]
    finally:
        other.stop()


async def test_saved_resolvers_survive_restart(tmp_path):
    other = await Upstream().start()
    try:
        async with running(tmp_path) as box:
            allow(box, "www.example.com")
            box.store.set_upstreams((("127.0.0.1", other.port),))
        async with running(tmp_path) as box:
            assert box.store.upstreams_saved is True
            assert box.store.upstreams == (("127.0.0.1", other.port),)
            allow(box, "www.example.com")
            assert (await ask(box, "www.example.com")).rcode() == NOERROR
            assert other.seen == ["www.example.com"] and box.upstream.seen == []
    finally:
        other.stop()


async def test_ordered_failover_and_bounded_deadline(box):
    silent = await Silent().start()
    backup = await Upstream().start()
    failing = await AlwaysFail().start()
    try:
        allow(box, "www.example.com", "missing.example.com")
        box.store.set_upstreams((("127.0.0.1", silent.port), ("127.0.0.1", backup.port)))
        start = time.monotonic()
        assert (await ask(box, "www.example.com")).rcode() == NOERROR
        elapsed = time.monotonic() - start
        assert backup.seen == ["www.example.com"]
        assert UPSTREAM_TIMEOUT - 0.3 <= elapsed < UPSTREAM_DEADLINE + 1

        backup.seen.clear()
        box.store.set_upstreams((("127.0.0.1", failing.port), ("127.0.0.1", backup.port)))
        assert (await ask(box, "www.example.com")).rcode() == NOERROR
        assert failing.seen == ["www.example.com"] and backup.seen == ["www.example.com"]

        backup.seen.clear()
        assert (await ask(box, "missing.example.com")).rcode() == NXDOMAIN
        box.store.set_upstreams((("127.0.0.1", backup.port), ("127.0.0.1", failing.port)))
        failing.seen.clear()
        backup.seen.clear()
        assert (await ask(box, "missing.example.com")).rcode() == NXDOMAIN
        assert backup.seen == ["missing.example.com"] and failing.seen == []

        quiet = await Silent().start()
        try:
            box.store.set_upstreams((("127.0.0.1", silent.port), ("127.0.0.1", quiet.port)))
            start = time.monotonic()
            assert (await ask(box, "www.example.com", timeout=UPSTREAM_DEADLINE + 3)).rcode() == SERVFAIL
            assert time.monotonic() - start < UPSTREAM_DEADLINE + 1.5
        finally:
            quiet.stop()
    finally:
        silent.stop()
        backup.stop()
        failing.stop()


async def test_inflight_query_keeps_its_resolver_list(box, monkeypatch):
    other = await Upstream().start()
    started, release = asyncio.Event(), asyncio.Event()
    real = dns.asyncquery.udp_with_fallback

    async def gated(*args, **kwargs):
        started.set()
        await release.wait()
        return await real(*args, **kwargs)

    monkeypatch.setattr(dns.asyncquery, "udp_with_fallback", gated)
    try:
        allow(box, "www.example.com")
        task = asyncio.create_task(ask(box, "www.example.com"))
        await asyncio.wait_for(started.wait(), 2)
        box.store.set_upstreams((("127.0.0.1", other.port),))
        box.dns.isolate_upstreams()
        release.set()
        assert (await task).rcode() == NOERROR
        assert box.upstream.seen == ["www.example.com"] and other.seen == []
        assert box.dns.last_ok is None
        monkeypatch.setattr(dns.asyncquery, "udp_with_fallback", real)
        assert (await ask(box, "www.example.com")).rcode() == NOERROR
        assert other.seen == ["www.example.com"]
    finally:
        other.stop()


async def test_settings_reject_bad_resolvers_and_self_loops(box, browser):
    await browser.login()
    original = box.store.upstreams
    for servers in ("dns.example.com", "127.0.0.1:" + str(box.cfg.dns_port), "0.0.0.0",
                    f"127.0.0.1:{box.upstream.port}\n127.0.0.1:{box.upstream.port}"):
        text = await browser.post("/upstreams", page="/settings", servers=servers)
        assert browser.status == 200 and box.store.upstreams == original
        assert "already in use" not in text
    await browser.post("/upstreams", page="/settings",
                       servers=f"[::1]:{box.upstream.port}")
    # IPv6 loopback on a different port is not a self-loop; querying it is not required here.
    if box.store.upstreams != original:
        box.store.reset_upstreams()


async def test_upstream_forms_need_sign_in_and_csrf(box, browser):
    other_port = free_port()
    await browser.post("/upstreams", token="x", servers=f"127.0.0.1:{other_port}")
    assert box.store.upstreams_saved is False
    await browser.login()
    good = await browser.csrf("/settings")
    for token, headers in [("", {}), ("wrong", {}), (good, {"Origin": "http://evil.example"}),
                           (good, {"Sec-Fetch-Site": "cross-site"}), (good, {"Host": "evil.example"})]:
        await browser.post("/upstreams", token=token, headers=headers, servers=f"127.0.0.1:{other_port}")
        assert browser.status == 403 and box.store.upstreams_saved is False
        await browser.post("/upstreams/reset", token=token, headers=headers)
        assert browser.status == 403
    await browser.get("/upstreams")
    assert browser.status == 405 and box.store.upstreams_saved is False
    await browser.get("/upstreams/reset")
    assert browser.status == 405


async def test_invalid_saved_list_falls_back_to_environment(tmp_path):
    async with running(tmp_path) as box:
        box.store.db.execute("INSERT INTO meta VALUES('upstreams', ?)", ('[["dns.example.com", 53]]',))
    async with running(tmp_path) as box:
        assert box.store.upstreams_saved is False
        assert box.store.upstreams == (("127.0.0.1", box.upstream.port),)
        allow(box, "www.example.com")
        assert (await ask(box, "www.example.com")).rcode() == NOERROR
        assert box.upstream.seen == ["www.example.com"]


async def test_safeguards_still_apply_after_a_resolver_change(box):
    other = await Upstream().start()
    try:
        box.store.set_upstreams((("127.0.0.1", other.port),))
        box.store.set_learning(True)
        allow(box, "www.example.com")
        await ask(box, "www.example.com")
        assert dns.message.from_wire(other.wires[0]).options == ()
        box.store.add_rule("shop.example.com", "exact", "deny")
        assert (await ask(box, "shop.example.com")).rcode() == dns.rcode.NOERROR
        assert (await ask(box, "loop.example.com")).rcode() == dns.rcode.REFUSED
        assert "shop.example.com" in other.seen
        box.store.set_learning(False)
        assert (await ask(box, "shop.example.com")).rcode() == dns.rcode.REFUSED
    finally:
        other.stop()

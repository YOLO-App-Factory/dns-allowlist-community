"""Appliance DNS cache, Diagnostics page, and clearing only that cache."""

import asyncio
import time

import dns.asyncquery
import dns.message
import dns.rcode
from conftest import Browser, running

from dnsallow.cache import CACHE_MAX_ENTRIES, AnswerCache

NOERROR, REFUSED, NXDOMAIN, SERVFAIL = (
    dns.rcode.NOERROR, dns.rcode.REFUSED, dns.rcode.NXDOMAIN, dns.rcode.SERVFAIL)


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


def allow(box, *names):
    for name in names:
        box.store.add_rule(name, "exact", "allow")


def snapshot(box):
    box.store.flush()
    return {
        "rules": [dict(r) for r in box.store.all("SELECT name, scope, action, source FROM rules ORDER BY id")],
        "imported": [dict(r) for r in box.store.all("SELECT name, scope FROM imported_blocks ORDER BY id")],
        "pending": [dict(r) for r in box.store.all("SELECT name, hits FROM pending ORDER BY name")],
        "logs": [dict(r) for r in box.store.all("SELECT name, qtype, outcome FROM query_log ORDER BY id")],
        "upstreams": box.store.upstreams,
        "upstreams_saved": box.store.upstreams_saved,
        "mode": box.store.dns_mode,
        "queries": box.store.one("SELECT count(*) FROM query_log")[0],
    }


def test_cache_expires_and_stays_bounded():
    clock = Clock()
    cache = AnswerCache(max_entries=2, clock=clock)
    first = dns.message.make_response(dns.message.make_query("a.example.com", "A"))
    first.answer.append(dns.rrset.from_text("a.example.com.", 50, "IN", "A", "192.0.2.1"))
    second = dns.message.make_response(dns.message.make_query("b.example.com", "A"))
    second.answer.append(dns.rrset.from_text("b.example.com.", 50, "IN", "A", "192.0.2.2"))
    third = dns.message.make_response(dns.message.make_query("c.example.com", "A"))
    third.answer.append(dns.rrset.from_text("c.example.com.", 50, "IN", "A", "192.0.2.3"))
    assert cache.store("a.example.com", 1, first, cache.generation, 0, 300)
    assert cache.store("b.example.com", 1, second, cache.generation, 0, 300)
    cache.lookup("a.example.com", 1, 0)
    assert cache.store("c.example.com", 1, third, cache.generation, 0, 300)
    assert cache.lookup("b.example.com", 1, 0) is None
    assert cache.lookup("a.example.com", 1, 0) is not None
    clock.now += 50
    assert cache.lookup("a.example.com", 1, 0) is None
    assert len(cache) == 0
    stale = cache.generation
    cache.clear()
    assert cache.store("a.example.com", 1, first, stale, 0, 300) is False
    assert len(cache) == 0
    assert CACHE_MAX_ENTRIES <= 8192


async def test_repeat_lookup_uses_cache_until_cleared(box, browser):
    allow(box, "www.example.com")
    first = await box.ask("www.example.com")
    assert first.rcode() == NOERROR and first.answer[0].ttl == 300
    assert box.upstream.seen == ["www.example.com"]
    second = await box.ask("www.example.com")
    assert second.rcode() == NOERROR and second.answer[0][0].address == "192.0.2.10"
    assert box.upstream.seen == ["www.example.com"]
    assert len(box.dns.cache) == 1
    await browser.login()
    text = await browser.get("/diagnostics")
    assert "Clear DNS cache" in text
    assert "does not clear caches on clients, browsers or upstream resolvers" in text
    assert "1 cached entry" in text
    box.upstream.seen.clear()
    text = await browser.post("/diagnostics/cache", page="/diagnostics")
    assert "Cleared 1 cached DNS answer" in text
    assert "Client and upstream caches were not cleared" in text
    assert len(box.dns.cache) == 0
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    assert box.upstream.seen == ["www.example.com"]


async def test_cache_hit_still_enforces_policy_and_skips_upstream_sample(box):
    allow(box, "www.example.com")
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    before = box.dns.metrics.snapshot()
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    after = box.dns.metrics.snapshot()
    assert after.handling.count == before.handling.count + 1
    assert after.upstream.count == before.upstream.count
    box.store.add_rule("www.example.com", "exact", "deny")
    assert (await box.ask("www.example.com")).rcode() == REFUSED
    box.store.revoke_rule(box.store.one("SELECT id FROM rules WHERE action='deny'")[0])
    allow(box, "www.example.com")
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    assert box.upstream.seen == ["www.example.com"]
    box.store.revoke_rule(box.store.one("SELECT id FROM rules WHERE action='allow'")[0])
    assert (await box.ask("www.example.com")).rcode() == REFUSED


async def test_nxdomain_is_cached_and_failures_are_not(box):
    box.store.add_rule("example.com", "subtree", "allow")
    assert (await box.ask("missing.example.com")).rcode() == NXDOMAIN
    assert (await box.ask("missing.example.com")).rcode() == NXDOMAIN
    assert box.upstream.seen == ["missing.example.com"]
    start = time.monotonic()
    assert (await box.ask("servfail.example.com")).rcode() == SERVFAIL
    assert (await box.ask("servfail.example.com")).rcode() == SERVFAIL
    assert box.upstream.seen[-2:] == ["servfail.example.com", "servfail.example.com"]
    assert time.monotonic() - start < 2


async def test_clear_keeps_rules_pending_logs_and_upstreams(box, browser):
    allow(box, "www.example.com")
    box.store.add_rule("shop.example.com", "exact", "deny")
    box.store.import_blocks([("ads.example.com", "exact")])
    await box.ask("www.example.com")
    await box.ask("new.example.org")
    box.store.flush()
    before = snapshot(box)
    last_ok = box.dns.last_ok
    await browser.login()
    await browser.post("/diagnostics/cache", page="/diagnostics")
    box.store.flush()
    after = snapshot(box)
    assert after["rules"] == before["rules"]
    assert after["imported"] == before["imported"]
    assert after["pending"] == before["pending"]
    assert after["logs"] == before["logs"]
    assert after["upstreams"] == before["upstreams"]
    assert after["upstreams_saved"] is False and after["mode"] == "strict"
    assert box.dns.last_ok == last_ok
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    assert (await box.ask("shop.example.com")).rcode() == REFUSED
    assert "new.example.org" in {row["name"] for row in after["pending"]}
    audit = box.store.one("SELECT actor, action, detail FROM audit WHERE action='dns cache cleared'")
    assert audit["actor"] == "admin" and "cached answer" in audit["detail"]
    history = await browser.get("/history")
    assert "Dns cache cleared" in history


async def test_cache_clear_needs_sign_in_and_csrf(box, browser):
    allow(box, "www.example.com")
    await box.ask("www.example.com")
    assert len(box.dns.cache) == 1
    await browser.post("/diagnostics/cache", token="x")
    assert len(box.dns.cache) == 1
    await browser.get("/diagnostics", allow_redirects=False)
    assert browser.status == 303
    await browser.login()
    good = await browser.csrf("/diagnostics")
    for token, headers in [("", {}), ("wrong", {}), (good, {"Origin": "http://evil.example"}),
                           (good, {"Sec-Fetch-Site": "cross-site"}), (good, {"Host": "evil.example"})]:
        await browser.post("/diagnostics/cache", token=token, headers=headers)
        assert browser.status == 403 and len(box.dns.cache) == 1
    await browser.get("/diagnostics/cache")
    assert browser.status == 405 and len(box.dns.cache) == 1
    await browser.post("/diagnostics/cache", token=good, headers={"Origin": box.url, "Sec-Fetch-Site": "same-origin"})
    assert browser.status == 200 and len(box.dns.cache) == 0


async def test_inflight_reply_does_not_refill_a_cleared_cache(box, browser, monkeypatch):
    started, release = asyncio.Event(), asyncio.Event()
    real = dns.asyncquery.udp_with_fallback

    async def gated(*args, **kwargs):
        started.set()
        await release.wait()
        return await real(*args, **kwargs)

    monkeypatch.setattr(dns.asyncquery, "udp_with_fallback", gated)
    allow(box, "www.example.com")
    task = asyncio.create_task(box.ask("www.example.com"))
    await asyncio.wait_for(started.wait(), 2)
    await browser.login()
    await browser.post("/diagnostics/cache", page="/diagnostics")
    release.set()
    reply = await task
    assert reply.rcode() == NOERROR and reply.answer[0][0].address == "192.0.2.10"
    assert box.upstream.seen == ["www.example.com"]
    assert len(box.dns.cache) == 0
    monkeypatch.setattr(dns.asyncquery, "udp_with_fallback", real)
    box.upstream.seen.clear()
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    assert box.upstream.seen == ["www.example.com"]


async def test_upstream_change_does_not_reuse_cached_answers(box, browser):
    from mock_upstream import Upstream
    other = await Upstream().start()
    try:
        allow(box, "www.example.com")
        assert (await box.ask("www.example.com")).rcode() == NOERROR
        assert len(box.dns.cache) == 1
        await browser.login()
        await browser.post("/upstreams", page="/settings", servers=f"127.0.0.1:{other.port}")
        box.upstream.seen.clear()
        assert (await box.ask("www.example.com")).rcode() == NOERROR
        assert other.seen == ["www.example.com"] and box.upstream.seen == []
        assert len(box.dns.cache) == 1
    finally:
        other.stop()


async def test_learning_still_forwards_and_learns_with_the_cache(tmp_path):
    async with running(tmp_path) as box:
        browser = Browser(box.url)
        try:
            box.store.set_learning(True)
            box.store.add_rule("shop.example.com", "exact", "deny")
            assert (await box.ask("shop.example.com")).rcode() == NOERROR
            assert (await box.ask("www.example.com")).rcode() == NOERROR
            box.store.flush()
            assert box.store.policy.evaluate("shop.example.com").action == "deny"
            await browser.login()
            await browser.post("/diagnostics/cache", page="/diagnostics")
            box.upstream.seen.clear()
            assert (await box.ask("www.example.com")).rcode() == NOERROR
            assert box.upstream.seen == ["www.example.com"]
            box.store.set_learning(False)
            assert (await box.ask("shop.example.com")).rcode() == REFUSED
        finally:
            await browser.http.close()


async def test_empty_clear_is_audited_and_explained(box, browser):
    await browser.login()
    text = await browser.get("/diagnostics")
    assert "The cache is empty" in text
    assert "does not clear caches on clients" in text
    text = await browser.post("/diagnostics/cache", page="/diagnostics")
    assert "already empty" in text
    assert "Client and upstream caches were not cleared" in text
    assert box.store.one("SELECT count(*) FROM audit WHERE action='dns cache cleared'")[0] == 1

"""DNS response-time metrics: window, percentiles, UDP/TCP, failures, privacy."""

import asyncio
import math
import time

import dns.message
import dns.rcode
import pytest
from conftest import Browser, running

from dnsallow.metrics import SAMPLE_CAP, WINDOW_SECONDS, DnsMetrics, LatencySeries, percentile
from dnsallow.store import SCHEMA

REFUSED, NOERROR, SERVFAIL = dns.rcode.REFUSED, dns.rcode.NOERROR, dns.rcode.SERVFAIL


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


def test_percentile_and_median_definitions():
    assert percentile([], 95) is None
    assert percentile([10], 95) == 10
    assert percentile([1, 2, 3, 4], 50) == 2  # nearest rank: ceil(0.5 * 4) = 2
    values = list(range(1, 21))
    assert percentile(values, 95) == 19
    series = LatencySeries(clock=Clock())
    for value in (10.0, 20.0, 30.0, 40.0):
        series.observe(value)
    summary = series.summary()
    assert summary.count == 4
    assert summary.median_ms == 25.0
    assert summary.p95_ms == 40.0


def test_window_uses_monotonic_time_and_drops_old_samples():
    clock = Clock()
    series = LatencySeries(window=WINDOW_SECONDS, clock=clock)
    series.observe(5.0)
    clock.now += WINDOW_SECONDS - 0.1
    series.observe(9.0)
    assert series.summary().count == 2
    clock.now += 0.2
    summary = series.summary()
    assert summary.count == 1 and summary.median_ms == 9.0
    clock.now += WINDOW_SECONDS
    empty = series.summary()
    assert empty.count == 0 and empty.median_ms is None and empty.p95_ms is None


def test_sample_storage_is_bounded_and_holds_no_identity():
    clock = Clock()
    series = LatencySeries(cap=3, clock=clock)
    for value in (1.0, 2.0, 3.0, 4.0):
        series.observe(value)
    summary = series.summary()
    assert summary.count == 3 and series.capped
    assert summary.median_ms == 3.0
    stored = list(series._samples)
    assert stored == [(1000.0, 2.0), (1000.0, 3.0), (1000.0, 4.0)]
    dumped = repr(stored)
    for forbidden in ("127.0.0.1", "www.example.com", "client"):
        assert forbidden not in dumped
    metrics = DnsMetrics(cap=2, clock=clock)
    metrics.observe_handling(1.5)
    metrics.observe_upstream(4.5)
    snap = metrics.snapshot()
    assert snap.window_seconds == WINDOW_SECONDS and snap.window_label == "Last 5 minutes"
    assert snap.handling.count == 1 and snap.upstream.count == 1
    assert "127." not in repr(metrics.handling._samples) + repr(metrics.upstream._samples)


def test_negative_duration_is_clamped():
    series = LatencySeries(clock=Clock())
    series.observe(-3)
    assert series.summary().median_ms == 0.0


async def test_overview_requires_sign_in_and_shows_empty_window(box, browser):
    await browser.get("/", allow_redirects=False)
    assert browser.status == 303 and browser.headers["Location"] == "/login"
    await browser.login()
    text = await browser.get("/")
    assert "DNS response time" in text
    assert "Last 5 minutes" in text
    assert "No DNS replies in the last 5 minutes" in text
    assert "Median (ms)" not in text


@pytest.mark.parametrize("tcp", [False, True])
async def test_handling_and_upstream_samples_over_udp_and_tcp(box, browser, tcp):
    await browser.login()
    refused = await box.ask("www.example.com", tcp=tcp)
    assert refused.rcode() == REFUSED
    snap = box.dns.metrics.snapshot()
    assert snap.handling.count == 1 and snap.upstream.count == 0
    assert snap.handling.median_ms is not None and snap.handling.p95_ms is not None
    assert snap.handling.median_ms >= 0
    text = await browser.get("/")
    assert "Server-side DNS handling" in text and "Upstream resolution" in text
    assert "No upstream lookups in this window" in text
    assert "Last 5 minutes" in text
    box.store.add_rule("www.example.com", "exact", "allow")
    allowed = await box.ask("www.example.com", tcp=tcp)
    assert allowed.rcode() == NOERROR
    snap = box.dns.metrics.snapshot()
    assert snap.handling.count == 2 and snap.upstream.count == 1
    assert snap.upstream.median_ms >= 0
    text = await browser.get("/")
    assert "No DNS replies in the last 5 minutes" not in text
    assert "No upstream lookups in this window" not in text
    assert "Server-side DNS handling" in text and "{:,}".format(2) in text


async def test_failures_are_samples_and_silent_drops_are_not(box):
    box.store.add_rule("timeout.example.com", "exact", "allow")
    start = time.monotonic()
    reply = await box.ask("timeout.example.com")
    assert reply.rcode() == SERVFAIL
    assert time.monotonic() - start >= 2
    snap = box.dns.metrics.snapshot()
    assert snap.handling.count == 1 and snap.upstream.count == 1
    assert snap.upstream.p95_ms >= 2000
    assert snap.handling.p95_ms >= snap.upstream.median_ms

    before = box.dns.metrics.snapshot()
    handle = box.dns.handle
    assert await handle(b"short", "127.0.0.1", False) is None
    query = dns.message.make_query("www.example.com", "A").to_wire()
    assert await handle(query, "203.0.113.5", False) is None
    assert await handle(query[:2] + b"\x81" + query[3:], "127.0.0.1", False) is None
    after = box.dns.metrics.snapshot()
    assert after.handling.count == before.handling.count
    assert after.upstream.count == before.upstream.count

    formerr = await handle(query[:-3], "127.0.0.1", False)
    assert formerr[3] & 15 == dns.rcode.FORMERR
    notimp = await handle(query[:2] + b"\x28" + query[3:], "127.0.0.1", False)
    assert notimp[3] & 15 == dns.rcode.NOTIMP
    snap = box.dns.metrics.snapshot()
    assert snap.handling.count == before.handling.count + 2
    assert snap.upstream.count == before.upstream.count


async def test_local_refuse_and_busy_cap_are_handling_only(box):
    await box.ask("www.example.com")
    box.dns.inflight = 200
    box.store.add_rule("shop.example.com", "exact", "allow")
    reply = await box.ask("shop.example.com")
    assert reply.rcode() == SERVFAIL
    snap = box.dns.metrics.snapshot()
    assert snap.handling.count == 2 and snap.upstream.count == 0
    box.dns.inflight = 0


async def test_metrics_do_not_write_the_database_or_store_identity(box):
    statements = []
    box.store.db.set_trace_callback(statements.append)
    try:
        await box.ask("www.example.com")
        box.store.add_rule("www.example.com", "exact", "allow")
        statements.clear()
        await box.ask("www.example.com")
    finally:
        box.store.db.set_trace_callback(None)
    assert statements == []
    dump = "\n".join(box.store.db.iterdump())
    assert "median" not in dump.lower() and "latency" not in dump.lower()
    assert "CREATE TABLE" in SCHEMA and "latency" not in SCHEMA.lower()
    samples = list(box.dns.metrics.handling._samples) + list(box.dns.metrics.upstream._samples)
    blob = repr(samples)
    for forbidden in ("www.example.com", "127.0.0.1", "192.0.2"):
        assert forbidden not in blob
    for stamp, duration in samples:
        assert isinstance(stamp, float) and isinstance(duration, float)
        assert math.isfinite(stamp) and math.isfinite(duration)


async def test_blocklist_and_learning_still_resolve_and_are_sampled(tmp_path):
    async with running(tmp_path) as box:
        browser = Browser(box.url)
        try:
            await browser.login()
            box.store.set_mode("blocklist")
            assert (await box.ask("www.example.com")).rcode() == NOERROR
            snap = box.dns.metrics.snapshot()
            assert snap.handling.count == 1 and snap.upstream.count == 1
            box.store.set_mode("learning")
            box.store.add_rule("shop.example.com", "exact", "deny")
            assert (await box.ask("shop.example.com")).rcode() == NOERROR
            snap = box.dns.metrics.snapshot()
            assert snap.handling.count == 2 and snap.upstream.count == 2
            assert "Last 5 minutes" in await browser.get("/")
        finally:
            await browser.http.close()


async def test_tcp_pipeline_counts_each_reply(box):
    reader, writer = await asyncio.open_connection("127.0.0.1", box.cfg.dns_port)
    wire = dns.message.make_query("www.example.com", "A").to_wire()
    writer.write(len(wire).to_bytes(2) + wire + len(wire).to_bytes(2) + wire)
    await writer.drain()
    for _ in range(2):
        size = int.from_bytes(await reader.readexactly(2))
        assert dns.message.from_wire(await reader.readexactly(size)).rcode() == REFUSED
    writer.close()
    snap = box.dns.metrics.snapshot()
    assert snap.handling.count == 2 and snap.upstream.count == 0


def test_sample_cap_constant_is_bounded():
    assert SAMPLE_CAP <= 8192
    assert WINDOW_SECONDS == 300

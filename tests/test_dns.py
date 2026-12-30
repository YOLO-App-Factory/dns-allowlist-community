import asyncio
import struct
import time

import dns.edns
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import pytest
from conftest import running

from dnsallow import config

REFUSED, NOERROR, NXDOMAIN, SERVFAIL = dns.rcode.REFUSED, dns.rcode.NOERROR, dns.rcode.NXDOMAIN, dns.rcode.SERVFAIL


def allow(box, *names, scope="exact"):
    for n in names:
        box.store.add_rule(n, scope, "allow")


def pending(box):
    box.store.flush()
    return {r["name"]: dict(r) for r in box.store.all("SELECT * FROM pending")}


@pytest.mark.parametrize("tcp", [False, True])
async def test_unknown_refused_deduplicated_and_not_forwarded(box, tcp):
    start = time.monotonic()
    for name in ("www.example.com", "WWW.Example.COM", "www.example.com"):
        reply = await box.ask(name, tcp=tcp, use_edns=0)
        assert reply.rcode() == REFUSED and not reply.answer
    assert time.monotonic() - start < 1
    assert reply.options[0].code == dns.edns.EDECode.BLOCKED
    assert pending(box)["www.example.com"]["hits"] == 3 and len(pending(box)) == 1
    assert box.upstream.seen == []


@pytest.mark.parametrize("tcp", [False, True])
async def test_allowed_is_forwarded_with_clamped_ttl_and_no_extra_sections(box, tcp):
    allow(box, "www.example.com")
    reply = await box.ask("wWw.example.com", tcp=tcp)
    assert reply.rcode() == NOERROR and reply.answer[0][0].address == "192.0.2.10"
    assert reply.answer[0].ttl == 300 and not reply.additional and not reply.authority
    assert box.upstream.seen == ["www.example.com"]


async def test_exact_by_default_subtree_on_purpose_and_deny_wins(box):
    allow(box, "example.com")
    assert (await box.ask("www.example.com")).rcode() == REFUSED
    allow(box, "example.com", scope="subtree")
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    assert (await box.ask("notexample.com")).rcode() == REFUSED
    box.store.add_rule("www.example.com", "exact", "deny")
    assert (await box.ask("www.example.com")).rcode() == REFUSED
    with pytest.raises(ValueError):
        allow(box, "www.example.com")
    with pytest.raises(ValueError):
        allow(box, "com", scope="subtree")
    box.store.add_rule("example.com", "subtree", "deny")
    assert (await box.ask("shop.example.com")).rcode() == REFUSED


async def test_revoke_takes_effect_immediately(box):
    allow(box, "www.example.com")
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    box.store.revoke_rule(box.store.one("SELECT id FROM rules")[0])
    assert (await box.ask("www.example.com")).rcode() == REFUSED
    assert "www.example.com" in pending(box)


async def test_cname_chain_every_target_needs_approval(box):
    allow(box, "deep.example.com")
    reply = await box.ask("deep.example.com")
    assert reply.rcode() == REFUSED and not reply.answer
    queue = pending(box)
    assert set(queue) == {"mid.example.net", "end.example.org"}
    assert queue["mid.example.net"]["via"] == "deep.example.com"
    allow(box, "mid.example.net")
    assert (await box.ask("deep.example.com")).rcode() == REFUSED
    allow(box, "end.example.org")
    reply = await box.ask("deep.example.com")
    assert [r.rdtype for r in reply.answer] == [dns.rdatatype.CNAME, dns.rdatatype.CNAME, dns.rdatatype.A]
    box.store.add_rule("end.example.org", "exact", "deny")
    assert (await box.ask("deep.example.com")).rcode() == REFUSED


async def test_cname_question_and_aaaa_also_check_targets(box):
    allow(box, "app.example.com")
    for qtype in ("CNAME", "AAAA", "HTTPS"):
        assert (await box.ask("app.example.com", qtype)).rcode() == REFUSED
    allow(box, "edge.example.net")
    assert (await box.ask("app.example.com", "CNAME")).rcode() == NOERROR


@pytest.mark.parametrize("name", ["loop.example.com", "smuggled.example.com", "twocname.example.com",
                                  "conflict.example.com", "x.dname.example.com"])
async def test_unverifiable_answers_fail_closed_even_if_everything_is_allowed(box, name):
    allow(box, "example.com", "example.net", "example.org", scope="subtree")
    reply = await box.ask(name)
    assert reply.rcode() == REFUSED and not reply.answer


async def test_https_records(box):
    allow(box, "svc.example.com", "svcalias.example.com", "svctarget.example.com", "svcmandatory.example.com")
    rdata = (await box.ask("svc.example.com", "HTTPS")).answer[0][0]
    assert "alpn" in rdata.to_text() and "hint" not in rdata.to_text()
    for name in ("svcalias", "svctarget", "svcmandatory"):
        assert (await box.ask(f"{name}.example.com", "HTTPS")).rcode() == REFUSED, name
    assert "edge.example.net" in pending(box)
    allow(box, "edge.example.net")
    assert (await box.ask("svcalias.example.com", "HTTPS")).rcode() == NOERROR
    assert (await box.ask("svctarget.example.com", "HTTPS")).rcode() == NOERROR
    assert (await box.ask("svcmandatory.example.com", "HTTPS")).rcode() == REFUSED


async def test_unsupported_types_and_discovery_are_refused(box):
    allow(box, "www.example.com")
    allow(box, "resolver.arpa.example.com")
    for qtype in ("ANY", "DNAME", "RRSIG", "NULL"):
        assert (await box.ask("www.example.com", qtype)).rcode() == REFUSED
    assert (await box.ask("_dns.resolver.arpa", "SVCB")).rcode() == REFUSED
    assert (await box.ask("use-application-dns.net")).rcode() == NXDOMAIN
    assert box.upstream.seen == [] and pending(box) == {}


async def test_nxdomain_and_upstream_failures(box):
    allow(box, "example.com", scope="subtree")
    assert (await box.ask("missing.example.com")).rcode() == NXDOMAIN
    assert (await box.ask("servfail.example.com")).rcode() == SERVFAIL
    assert (await box.ask("timeout.example.com")).rcode() == SERVFAIL


async def test_large_answers_truncate_on_udp_and_work_on_tcp(box):
    allow(box, "big.example.com")
    reply = await box.ask("big.example.com", "TXT")
    assert reply.flags & dns.flags.TC and not reply.answer
    assert len((await box.ask("big.example.com", "TXT", tcp=True)).answer[0][0].strings) == 12


async def test_client_edns_data_is_not_forwarded(box):
    allow(box, "www.example.com")
    ecs = dns.edns.ECSOption("198.51.100.7", 32)
    await box.ask("www.example.com", use_edns=0, options=[ecs])
    assert dns.message.from_wire(box.upstream.wires[0]).options == ()


async def test_malformed_and_odd_messages(box):
    h = box.dns.handle
    assert await h(b"short", "127.0.0.1", False) is None
    query = dns.message.make_query("www.example.com", "A").to_wire()
    assert await h(query, "203.0.113.5", False) is None  # public client: silence
    assert await h(query[:2] + b"\x81" + query[3:], "127.0.0.1", False) is None  # a response
    rcode = lambda wire: wire[3] & 15  # noqa: E731
    assert rcode(await h(query[:-3], "127.0.0.1", False)) == dns.rcode.FORMERR
    assert rcode(await h(struct.pack("!HHHHHH", 1, 0x0100, 0, 0, 0, 0), "127.0.0.1", False)) == dns.rcode.FORMERR
    assert rcode(await h(query[:2] + b"\x28" + query[3:], "127.0.0.1", False)) == dns.rcode.NOTIMP
    binary = dns.message.make_query(dns.name.Name([b"a.b", b"example", b"com", b""]), "A").to_wire()
    assert rcode(await h(binary, "127.0.0.1", False)) == REFUSED
    assert pending(box) == {}


async def test_tcp_pipelines_and_partial_writes(box):
    reader, writer = await asyncio.open_connection("127.0.0.1", box.cfg.dns_port)
    wire = dns.message.make_query("www.example.com", "A").to_wire()
    framed = len(wire).to_bytes(2) + wire
    writer.write(framed + framed[:7])
    await asyncio.sleep(0.05)
    writer.write(framed[7:])
    for _ in range(2):
        size = int.from_bytes(await reader.readexactly(2))
        assert dns.message.from_wire(await reader.readexactly(size)).rcode() == REFUSED
    writer.close()


async def test_rate_limit_and_bounded_queue(tmp_path):
    async with running(tmp_path, CLIENT_QPS="20", MAX_PENDING="10") as box:
        for i in range(60):
            assert (await box.ask(f"n{i}.example.com")).rcode() == REFUSED
        assert len(pending(box)) == 10
        assert box.store.dropped_pending > 0
        assert box.store.one("SELECT sum(count) FROM stats WHERE outcome='limited'")[0] > 0


async def test_log_is_pruned(tmp_path):
    async with running(tmp_path, LOG_MAX_ROWS="100") as box:
        for i in range(500):
            box.store.record(f"n{i}.example.com", "A", "unknown")
        box.store.flush()
        box.store.prune()
        assert box.store.one("SELECT count(*) FROM query_log")[0] == 100


async def test_persistence_across_restart(tmp_path):
    async with running(tmp_path) as box:
        allow(box, "www.example.com")
        box.store.add_rule("shop.example.com", "exact", "deny")
        await box.ask("new.example.org")
    async with running(tmp_path) as box:
        assert (await box.ask("www.example.com")).rcode() == NOERROR
        assert (await box.ask("shop.example.com")).rcode() == REFUSED
        assert set(pending(box)) == {"new.example.org"}


@pytest.mark.parametrize("env", [
    {}, {"UPSTREAM_DNS": "dns.example.com"}, {"UPSTREAM_DNS": "127.0.0.1:5300"}, {"UPSTREAM_DNS": "0.0.0.0"},
    {"ALLOWED_CLIENTS": "0.0.0.0/0"}, {"AI_MODE": "yes"}, {"AUTO_APPROVE": "true"}, {"MAX_TTL": "-1"},
    {"OPENAI_BASE_URL": "http://api.example.com"}])
def test_bad_configuration_is_rejected(env):
    base = {} if not env or "UPSTREAM_DNS" in env else {"UPSTREAM_DNS": "192.0.2.1"}
    with pytest.raises(config.ConfigError):
        config.load({**base, **env})


def test_upstream_forms():
    assert config.load({"UPSTREAM_DNS": "[2001:db8::1]:5353"}).upstream_port == 5353
    assert config.load({"UPSTREAM_DNS": "2001:db8::1"}).upstream_ip == "2001:db8::1"

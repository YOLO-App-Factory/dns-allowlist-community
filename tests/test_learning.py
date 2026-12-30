"""Learning mode: observation-only forwarding, learned allows, no pending approvals, and how it is switched and stored."""

import asyncio
import sqlite3
import time

import dns.edns
import dns.message
import dns.rcode
import mock_upstream
import pytest
from conftest import Browser, running

from dnsallow import config
from dnsallow.store import BUFFER_MAX, SCHEMA, Store

REFUSED, NOERROR, NXDOMAIN, SERVFAIL = dns.rcode.REFUSED, dns.rcode.NOERROR, dns.rcode.NXDOMAIN, dns.rcode.SERVFAIL


def pending(box):
    box.store.flush()
    return {r["name"]: dict(r) for r in box.store.all("SELECT * FROM pending")}


def log(box, name):
    box.store.flush()
    return [(r["outcome"], r["reason"]) for r in
            box.store.all("SELECT * FROM query_log WHERE name=? ORDER BY id", name)]


def rules(box):
    box.store.flush()
    return {(r["name"], r["scope"], r["action"], r["source"]) for r in box.store.all("SELECT * FROM rules")}


async def test_strict_is_the_default(box):
    assert box.store.learning is False
    assert (await box.ask("www.example.com")).rcode() == REFUSED
    assert box.upstream.seen == [] and log(box, "www.example.com") == [("unknown", "Not on the allowlist")]
    assert pending(box)["www.example.com"]["forwarded"] == 0


@pytest.mark.parametrize("tcp", [False, True])
async def test_unknown_is_forwarded_then_learned_as_an_exact_allow(box, tcp):
    box.store.set_learning(True)
    for i in range(2):
        reply = await box.ask("www.example.com", tcp=tcp)
        assert reply.rcode() == NOERROR and reply.answer[0][0].address == "192.0.2.10"
        if i == 0:
            assert reply.answer[0].ttl == 300 and not reply.additional
        else:
            assert 1 <= reply.answer[0].ttl <= 300 and not reply.additional
        assert box.store.policy.evaluate("www.example.com").action == "unknown"
    assert box.store.one("SELECT count(*) FROM rules")[0] == 0  # the query itself does not write a rule
    row_log = log(box, "www.example.com")
    assert [o for o, _ in row_log] == ["forwarded", "forwarded"]
    assert all("would refuse in strict mode" in reason and "exact-name allow queued" in reason
               for _, reason in row_log)
    assert ("www.example.com", "exact", "allow", "learn") in rules(box)
    assert pending(box) == {}
    audit = box.store.one("SELECT actor, action, scope, detail FROM audit WHERE name=?", "www.example.com")
    assert (audit["actor"], audit["action"], audit["scope"]) == ("system", "allow", "exact")
    assert "learning mode" in audit["detail"]
    box.store.set_learning(False)
    assert (await box.ask("www.example.com", tcp=tcp)).rcode() == NOERROR
    assert (await box.ask("shop.example.com", tcp=tcp)).rcode() == REFUSED


async def test_saved_denies_are_observed_and_enforced_again_in_strict_mode(box):
    box.store.set_learning(True)
    box.store.add_rule("shop.example.com", "exact", "deny")
    box.store.add_rule("example.org", "subtree", "deny")
    reply = await box.ask("shop.example.com")
    assert reply.rcode() == NOERROR and reply.answer[0][0].address == "192.0.2.20"
    assert (await box.ask("a.b.example.org")).rcode() == NXDOMAIN
    assert box.upstream.seen == ["shop.example.com", "a.b.example.org"]
    assert pending(box) == {}
    shop = log(box, "shop.example.com")[0]
    assert shop[0] == "would-block" and "rule shop.example.com (exact)" in shop[1]
    subtree = log(box, "a.b.example.org")[0]
    assert subtree[0] == "would-block" and "rule example.org (subtree)" in subtree[1]
    box.store.flush()
    assert box.store.policy.evaluate("shop.example.com").action == "deny"
    assert rules(box) == {("shop.example.com", "exact", "deny", "manual"),
                          ("example.org", "subtree", "deny", "manual")}
    box.store.set_learning(False)
    assert (await box.ask("shop.example.com")).rcode() == REFUSED
    assert (await box.ask("a.b.example.org")).rcode() == REFUSED
    assert box.store.one("SELECT count(*) FROM rules")[0] == 2


async def test_canaries_unsupported_types_still_skip_upstream(box):
    box.store.set_learning(True)
    assert (await box.ask("_dns.resolver.arpa")).rcode() == REFUSED
    assert (await box.ask("use-application-dns.net")).rcode() == NXDOMAIN
    assert (await box.ask("www.example.com", "ANY")).rcode() == REFUSED
    assert box.upstream.seen == []
    assert pending(box) == {}
    assert log(box, "www.example.com")[0][0] == "blocked"
    assert log(box, "use-application-dns.net")[0] == ("denied", "Firefox DoH canary answered NXDOMAIN")


@pytest.mark.parametrize("approved", [False, True])
async def test_unknown_alias_targets_are_learned_so_strict_mode_works(box, approved):
    box.store.set_learning(True)
    if approved:
        box.store.add_rule("deep.example.com", "exact", "allow")
    reply = await box.ask("deep.example.com")
    assert reply.rcode() == NOERROR and len(reply.answer) == 3
    outcome, reason = log(box, "deep.example.com")[0]
    assert "exact-name allow queued" in reason and "mid.example.net" in reason
    learned = {("mid.example.net", "exact", "allow", "learn"), ("end.example.org", "exact", "allow", "learn")}
    if not approved:
        learned.add(("deep.example.com", "exact", "allow", "learn"))
    else:
        learned.add(("deep.example.com", "exact", "allow", "manual"))
    assert outcome == "forwarded"
    assert rules(box) == learned and pending(box) == {}
    assert (await box.ask("svctarget.example.com", "HTTPS")).rcode() == NOERROR
    assert ("svctarget.example.com", "exact", "allow", "learn") in rules(box)
    assert ("edge.example.net", "exact", "allow", "learn") in rules(box)
    box.store.set_learning(False)
    assert (await box.ask("deep.example.com")).rcode() == NOERROR
    assert (await box.ask("svctarget.example.com", "HTTPS")).rcode() == NOERROR


async def test_denied_alias_target_is_observed_and_other_targets_are_queued(box):
    box.store.set_learning(True)
    box.store.add_rule("end.example.org", "exact", "deny")
    reply = await box.ask("deep.example.com")
    assert reply.rcode() == NOERROR and len(reply.answer) == 3
    assert pending(box) == {}
    outcome, reason = log(box, "deep.example.com")[0]
    assert outcome == "would-block" and "alias target end.example.org is denied" in reason
    assert "exact-name allow queued" not in reason
    assert rules(box) == {("end.example.org", "exact", "deny", "manual")}
    box.store.set_learning(False)
    assert (await box.ask("deep.example.com")).rcode() == REFUSED


@pytest.mark.parametrize("target", ["nas.lan", "wiki.secret.example.org"])
@pytest.mark.parametrize("action", [None, "deny"])
async def test_internal_alias_target_still_needs_approval(tmp_path, monkeypatch, target, action):
    monkeypatch.setitem(mock_upstream.ZONE, "inward.example.com",
                        [("inward.example.com", "CNAME", target), (target, "A", "192.0.2.60")])
    async with running(tmp_path, INTERNAL_SUFFIXES="secret.example.org") as box:
        box.store.set_learning(True)
        if action:
            box.store.add_rule(target, "exact", action)
        assert (await box.ask("inward.example.com")).rcode() == REFUSED
        assert pending(box) == {}
        assert (target, "exact", "allow", "learn") not in rules(box)
        if action:
            assert (target, "exact", "deny", "manual") in rules(box)
        else:
            assert rules(box) == set()
        assert log(box, "inward.example.com")[0][0] == "blocked"
        if action:
            box.store.revoke_rule(box.store.one("SELECT id FROM rules WHERE action='deny'")[0])
        box.store.add_rule(target, "exact", "allow")
        assert (await box.ask("inward.example.com")).rcode() == NOERROR


@pytest.mark.parametrize("name", ["loop.example.com", "smuggled.example.com", "twocname.example.com",
                                  "conflict.example.com", "x.dname.example.com"])
async def test_answer_checks_still_fail_closed(box, name):
    box.store.set_learning(True)
    reply = await box.ask(name)
    assert reply.rcode() == REFUSED and not reply.answer
    assert log(box, name)[0][0] == "blocked"
    assert box.store.one("SELECT count(*) FROM rules")[0] == 0


async def test_service_records_are_still_cleaned(box):
    box.store.set_learning(True)
    assert "hint" not in (await box.ask("svc.example.com", "HTTPS")).answer[0][0].to_text()
    assert (await box.ask("svcmandatory.example.com", "HTTPS")).rcode() == REFUSED


async def test_nxdomain_and_upstream_errors(box):
    box.store.set_learning(True)
    assert (await box.ask("missing.example.com")).rcode() == NXDOMAIN
    assert (await box.ask("servfail.example.com")).rcode() == SERVFAIL
    outcome, reason = log(box, "missing.example.com")[0]
    assert outcome == "forwarded" and reason.startswith("NXDOMAIN")
    assert "not queued for review" in reason
    servfail = log(box, "servfail.example.com")[0]
    assert servfail[0] == "error" and "not queued for review" in servfail[1]
    assert pending(box) == {}
    assert "missing.example.com" not in {name for name, *_ in rules(box)}
    assert box.store.policy.evaluate("missing.example.com").action == "unknown"
    assert box.store.policy.evaluate("servfail.example.com").action == "unknown"
    box.store.set_learning(False)
    assert (await box.ask("missing.example.com")).rcode() == REFUSED
    assert "missing.example.com" in pending(box)


async def test_client_and_rate_limits_and_query_privacy(tmp_path):
    async with running(tmp_path, CLIENT_QPS="20", MAX_PENDING="10") as box:
        box.store.set_learning(True)
        wire = dns.message.make_query("www.example.com", "A").to_wire()
        assert await box.dns.handle(wire, "203.0.113.5", False) is None
        assert box.upstream.seen == []
        await box.ask("www.example.com", use_edns=0, options=[dns.edns.ECSOption("198.51.100.7", 32)])
        assert dns.message.from_wire(box.upstream.wires[0]).options == ()
        codes = [(await box.ask(f"n{i}.example.com")).rcode() for i in range(60)]
        assert REFUSED in codes and len(box.upstream.seen) < 61
        assert pending(box) == {}
        assert ("www.example.com", "exact", "allow", "learn") in rules(box)
        assert any(outcome == "forwarded" for outcome, _ in log(box, "n0.example.com"))


async def test_switch_to_strict_during_a_forwarded_query_applies(box, monkeypatch):
    box.store.set_learning(True)
    forward = box.dns._forward

    async def slow(name, qtype):
        response = await forward(name, qtype)
        box.store.set_learning(False)
        return response
    monkeypatch.setattr(box.dns, "_forward", slow)
    reply = await box.ask("www.example.com")
    assert reply.rcode() == REFUSED and not reply.answer


async def test_deny_during_a_forwarded_query_is_observed_until_strict(box, monkeypatch):
    box.store.set_learning(True)
    forward = box.dns._forward

    async def slow(name, qtype):
        response = await forward(name, qtype)
        box.store.add_rule(name, "exact", "deny")
        return response
    monkeypatch.setattr(box.dns, "_forward", slow)
    reply = await box.ask("www.example.com")
    assert reply.rcode() == NOERROR and reply.answer
    outcome, reason = log(box, "www.example.com")[0]
    assert outcome == "would-block" and "rule www.example.com (exact)" in reason
    assert rules(box) == {("www.example.com", "exact", "deny", "manual")}
    box.store.set_learning(False)
    assert (await box.ask("www.example.com")).rcode() == REFUSED


async def test_queries_wait_for_neither_database_nor_ai(tmp_path, monkeypatch):
    env = {"AI_MODE": "background", "OPENAI_API_KEY": "sk-synthetic", "OPENAI_MODEL": "m",
           "OPENAI_BASE_URL": "http://127.0.0.1:9/v1"}
    async with running(tmp_path, **env) as box:
        called = asyncio.Event()

        async def hang(name):
            called.set()
            await asyncio.Event().wait()
        monkeypatch.setattr(box.reviewer, "_call", hang)
        box.store.set_learning(True)
        await box.ask("www.example.com")
        assert box.store.policy.evaluate("www.example.com").action == "unknown"
        box.store.flush()
        statements = []
        box.store.db.set_trace_callback(statements.append)
        start = time.monotonic()
        assert (await box.ask("shop.example.com")).rcode() == NOERROR
        assert time.monotonic() - start < 1
        box.store.db.set_trace_callback(None)
        assert statements == []
        assert box.store.policy.evaluate("shop.example.com").action == "unknown"
        assert not called.is_set()  # learning does not queue names, so background AI is not started by a lookup


async def test_forwarding_survives_a_failing_database(box):
    box.store.set_learning(True)
    box.store.db.execute("PRAGMA query_only=1")
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    with pytest.raises(sqlite3.Error):
        box.store.flush()
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    box.store.db.execute("PRAGMA query_only=0")
    assert pending(box) == {}
    assert ("www.example.com", "exact", "allow", "learn") in rules(box)


async def test_mode_and_counts_persist_across_restart(tmp_path):
    async with running(tmp_path) as box:
        box.store.set_learning(True)
        await box.ask("www.example.com")
    async with running(tmp_path) as box:
        assert box.store.learning is True
        assert (await box.ask("www.example.com")).rcode() == NOERROR
        assert pending(box) == {}
        assert ("www.example.com", "exact", "allow", "learn") in rules(box)
        box.store.add_rule("shop.example.com", "exact", "deny")
        assert (await box.ask("shop.example.com")).rcode() == NOERROR
        box.store.set_learning(False)
    async with running(tmp_path) as box:
        assert box.store.learning is False
        assert (await box.ask("www.example.com")).rcode() == NOERROR
        assert (await box.ask("shop.example.com")).rcode() == REFUSED
        assert box.store.policy.evaluate("shop.example.com").action == "deny"


def test_version_1_database_is_upgraded_in_strict_mode(tmp_path):
    old = SCHEMA.replace(", forwarded INTEGER NOT NULL DEFAULT 0,\n    requests INTEGER NOT NULL DEFAULT 0", "")
    assert old != SCHEMA
    db = sqlite3.connect(tmp_path / "dnsallow.db")
    db.executescript(old + "INSERT INTO pending VALUES('www.example.com',1,2,3,'A','');"
                           "INSERT INTO rules(name,scope,action,source,created_at)"
                           " VALUES('shop.example.com','exact','deny','manual',1); PRAGMA user_version=1;")
    db.close()
    cfg = config.load({"UPSTREAM_DNS": "192.0.2.1", "DATA_DIR": str(tmp_path)})
    for _ in range(2):  # the second start finds an already upgraded database
        store = Store(cfg)
        row = store.one("SELECT * FROM pending")
        assert (row["name"], row["hits"], row["forwarded"]) == ("www.example.com", 3, 0)
        assert store.policy.evaluate("shop.example.com").action == "deny" and store.learning is False
        assert store.one("PRAGMA user_version")[0] == 6
        assert store.blocklist is False
        store.close()


async def test_toggle_needs_sign_in_and_csrf(box, browser):
    await browser.post("/learning", token="x", mode="on")
    assert box.store.learning is False
    await browser.login()
    good = await browser.csrf("/settings")
    for token, headers in [("", {}), ("wrong", {}), (good, {"Origin": "http://evil.example"}),
                           (good, {"Sec-Fetch-Site": "cross-site"}), (good, {"Host": "evil.example"})]:
        await browser.post("/learning", token=token, headers=headers, mode="on")
        assert browser.status == 403 and box.store.learning is False
    await browser.get("/learning")
    assert browser.status == 405 and box.store.learning is False
    assert "Unknown mode" in await browser.post("/learning", token=good, mode="maybe")
    assert box.store.learning is False
    await browser.post("/learning", token=good, mode="on")
    assert browser.status == 200 and box.store.learning is True


async def test_dashboard_shows_the_mode_and_tells_outcomes_apart(tmp_path):
    async with running(tmp_path) as box:
        browser = Browser(box.url)
        try:
            await browser.login()
            assert "Learning mode is on" not in await browser.get("/")
            await box.ask("shop.example.com")
            for _ in range(2):  # repeating the request is harmless and logged once
                await browser.post("/learning", page="/settings", mode="on")
            await box.ask("www.example.com")
            await box.ask("missing.example.com")
            for path in ("/", "/pending", "/rules", "/queries", "/history", "/settings", "/review?name=www.example.com"):
                assert "Learning mode is on" in await browser.get(path), path
                assert browser.status == 200
            assert 'class="bar forwarded"' in await browser.get("/")
            text = await browser.get("/pending")
            assert "no pending approvals" in text and "shop.example.com" not in text
            assert "missing.example.com" not in text and "www.example.com" not in text
            text = await browser.get("/rules")
            assert "www.example.com" in text and "shop.example.com" in text and "Learned" in text
            text = await browser.get("/review?name=www.example.com")
            assert "not a safety or reputation check" in text
            text = await browser.get("/queries?outcome=forwarded")
            assert "www.example.com" in text and "missing.example.com" in text
            assert "not queued for review" in text
            text = await browser.get("/queries?outcome=unknown")
            assert "shop.example.com" in text and "www.example.com" not in text
            box.store.add_rule("denied.example.com", "exact", "deny")
            await box.ask("denied.example.com")
            assert 'class="bar would-block"' in await browser.get("/")
            text = await browser.get("/queries?outcome=would-block")
            assert "denied.example.com" in text and "Would refuse in strict mode" in text
            await browser.post("/learning", page="/settings", mode="off")
            assert "Learning mode is on" not in await browser.get("/")
            assert (await box.ask("www.example.com")).rcode() == NOERROR
            assert (await box.ask("shop.example.com")).rcode() == NOERROR
            assert (await box.ask("denied.example.com")).rcode() == REFUSED
            assert (await box.ask("missing.example.com")).rcode() == REFUSED
            actions = [r["action"] for r in box.store.all("SELECT action FROM audit WHERE action LIKE 'learning%' ORDER BY id")]
            assert actions == ["learning mode on", "learning mode off"]
        finally:
            await browser.http.close()


async def test_administrator_deny_before_flush_is_not_overwritten(box):
    box.store.set_learning(True)
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    box.store.add_rule("www.example.com", "exact", "deny")
    box.store.flush()
    assert rules(box) == {("www.example.com", "exact", "deny", "manual")}
    box.store.set_learning(False)
    assert (await box.ask("www.example.com")).rcode() == REFUSED


async def test_revoke_and_dismiss_are_promoted_again_in_learning(box):
    box.store.set_learning(True)
    await box.ask("www.example.com")
    box.store.flush()
    rule_id = box.store.one("SELECT id FROM rules WHERE name=?", "www.example.com")[0]
    box.store.revoke_rule(rule_id)
    await box.ask("www.example.com")
    box.store.flush()
    assert ("www.example.com", "exact", "allow", "learn") in rules(box)
    assert pending(box) == {}
    await box.ask("shop.example.com")
    box.store.dismiss("shop.example.com")
    await box.ask("shop.example.com")
    box.store.flush()
    assert ("shop.example.com", "exact", "allow", "learn") in rules(box)
    assert pending(box) == {}


async def test_private_reserved_and_internal_names_are_not_learned(tmp_path, monkeypatch):
    monkeypatch.setitem(mock_upstream.ZONE, "nas.lan", [("nas.lan", "A", "192.0.2.70")])
    monkeypatch.setitem(mock_upstream.ZONE, "wiki.secret.example.org",
                        [("wiki.secret.example.org", "A", "192.0.2.71")])
    monkeypatch.setitem(mock_upstream.ZONE, "printer.example", [("printer.example", "A", "192.0.2.72")])
    async with running(tmp_path, INTERNAL_SUFFIXES="secret.example.org") as box:
        box.store.set_learning(True)
        for name in ("nas.lan", "wiki.secret.example.org", "printer.example"):
            assert (await box.ask(name)).rcode() == NOERROR
        box.store.flush()
        assert rules(box) == set()
        assert pending(box) == {}
        for name in ("nas.lan", "wiki.secret.example.org", "printer.example"):
            assert "not eligible for a learned allow" in log(box, name)[0][1]
        box.store.set_learning(False)
        for name in ("nas.lan", "wiki.secret.example.org", "printer.example"):
            assert (await box.ask(name)).rcode() == REFUSED


async def test_user_requested_names_are_learned_when_entering_learning(tmp_path):
    async with running(tmp_path, REQUEST_PORTAL="true") as box:
        assert box.store.request_access("www.example.com") == "queued"
        box.store.set_learning(True)
        assert pending(box) == {}
        assert ("www.example.com", "exact", "allow", "learn") in rules(box)
        assert (await box.ask("www.example.com")).rcode() == NOERROR
        assert box.store.request_access("shop.example.com") == "allowed"
        assert ("shop.example.com", "exact", "allow", "learn") in rules(box)
        assert pending(box) == {}


async def test_learn_queue_is_bounded_and_does_not_block_dns(box):
    box.store.set_learning(True)
    box.store._learn = {f"n{i}.lan": "" for i in range(BUFFER_MAX)}
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    assert box.store.dropped_learn == 1
    box.store.flush()
    assert rules(box) == set()
    assert pending(box) == {}
    assert "was not queued" in log(box, "www.example.com")[0][1]


async def test_learning_does_not_need_ai(box):
    assert box.cfg.ai_mode == "off" and box.cfg.auto_approve is False
    box.store.set_learning(True)
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    box.store.flush()
    assert ("www.example.com", "exact", "allow", "learn") in rules(box)


def test_version_4_database_accepts_learned_rules(tmp_path):
    cfg = config.load({"UPSTREAM_DNS": "192.0.2.1", "DATA_DIR": str(tmp_path)})
    store = Store(cfg)
    store.add_rule("shop.example.com", "exact", "deny")
    store.close()
    db = sqlite3.connect(tmp_path / "dnsallow.db")
    db.executescript(
        """CREATE TABLE rules_old(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
        scope TEXT NOT NULL CHECK(scope IN ('exact','subtree')),
        action TEXT NOT NULL CHECK(action IN ('allow','deny')),
        source TEXT NOT NULL CHECK(source IN ('manual','auto')),
        note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
        UNIQUE(name, scope, action));
        INSERT INTO rules_old SELECT * FROM rules;
        DROP TABLE rules;
        ALTER TABLE rules_old RENAME TO rules;
        PRAGMA user_version=4;"""
    )
    db.close()
    store = Store(cfg)
    assert store.one("PRAGMA user_version")[0] == 6
    assert store.blocklist is False
    assert store.policy.evaluate("shop.example.com").action == "deny"
    store.add_rule("www.example.com", "exact", "allow", source="learn", actor="system")
    assert store.policy.evaluate("www.example.com").action == "allow"
    store.close()


async def test_existing_pending_backlog_is_promoted_when_entering_learning(box):
    await box.ask("www.example.com")
    await box.ask("shop.example.com")
    box.store.flush()
    assert set(pending(box)) == {"www.example.com", "shop.example.com"}
    box.store.add_rule("example.org", "subtree", "deny")
    box.store.db.execute(
        "INSERT INTO pending(name,first_seen,last_seen,hits,qtypes) VALUES('end.example.org',1,1,1,'A')")
    box.store.set_learning(True)
    assert pending(box) == {}
    learned = rules(box)
    assert ("www.example.com", "exact", "allow", "learn") in learned
    assert ("shop.example.com", "exact", "allow", "learn") in learned
    assert ("example.org", "subtree", "deny", "manual") in learned
    assert ("end.example.org", "exact", "allow", "learn") not in learned
    audit = box.store.one("SELECT actor, action, scope, detail FROM audit WHERE name=?", "www.example.com")
    assert (audit["actor"], audit["action"], audit["scope"]) == ("system", "allow", "exact")
    assert "waiting name" in audit["detail"]
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    box.store.set_learning(False)
    assert (await box.ask("shop.example.com")).rcode() == NOERROR
    assert (await box.ask("end.example.org")).rcode() == REFUSED
    assert (await box.ask("missing.example.com")).rcode() == REFUSED
    assert "missing.example.com" in pending(box)


def test_startup_promotes_holds_portal_requests_and_skips_unsafe_names(tmp_path):
    cfg = config.load({"UPSTREAM_DNS": "192.0.2.1", "DATA_DIR": str(tmp_path),
                       "INTERNAL_SUFFIXES": "secret.example.org"})
    store = Store(cfg)
    store.add_rule("kept.example.com", "exact", "allow")
    store.add_rule("denied.example.com", "exact", "deny")
    store.set_learning(True)
    store.close()
    db = sqlite3.connect(tmp_path / "dnsallow.db")
    now = 1
    db.executemany(
        "INSERT INTO pending(name,first_seen,last_seen,hits,qtypes,requests) VALUES(?,?,?,?,?,?)",
        [("www.example.com", now, now, 1, "A", 0),
         ("shop.example.com", now, now, 1, "A", 0),
         ("portal.example.com", now, now, 0, "", 2),
         ("kept.example.com", now, now, 1, "A", 0),
         ("denied.example.com", now, now, 1, "A", 0),
         ("nas.lan", now, now, 1, "A", 0),
         ("wiki.secret.example.org", now, now, 1, "A", 0),
         ("not a host", now, now, 1, "A", 0),
         ("WWW.Example.com", now, now, 1, "A", 0)],
    )
    db.execute("INSERT INTO auto_hold VALUES('shop.example.com', ?)", (now,))
    db.commit()
    db.close()
    store = Store(cfg)
    assert store.learning is True
    assert store.one("SELECT count(*) FROM pending")[0] == 0
    sources = {(r["name"], r["action"], r["source"]) for r in store.all("SELECT name, action, source FROM rules")}
    assert ("www.example.com", "allow", "learn") in sources
    assert ("shop.example.com", "allow", "learn") in sources
    assert ("portal.example.com", "allow", "learn") in sources
    assert ("kept.example.com", "allow", "manual") in sources
    assert ("denied.example.com", "deny", "manual") in sources
    assert ("denied.example.com", "allow", "learn") not in sources
    assert not any(name in {"nas.lan", "wiki.secret.example.org", "not a host", "WWW.Example.com"}
                   for name, *_ in sources)
    audit = store.one("SELECT detail FROM audit WHERE name=?", "shop.example.com")
    assert audit and "waiting name" in audit["detail"]
    store.close()


async def test_strict_mode_still_queues_unknown_names_and_keeps_holds(box):
    assert (await box.ask("www.example.com")).rcode() == REFUSED
    assert "www.example.com" in pending(box)
    box.store.dismiss("www.example.com")
    await box.ask("www.example.com")
    assert "www.example.com" in pending(box)
    box.store.set_learning(True)
    assert ("www.example.com", "exact", "allow", "learn") in rules(box)
    box.store.set_learning(False)
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    assert (await box.ask("shop.example.com")).rcode() == REFUSED
    assert "shop.example.com" in pending(box)

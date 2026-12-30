"""Blocklist mode, imported lists, precedence, auth and migration."""

import sqlite3

import dns.edns
import dns.message
import dns.rcode
import mock_upstream
import pytest
from conftest import Browser, running

from dnsallow import blocklist, config
from dnsallow.store import SCHEMA_VERSION, Store

REFUSED, NOERROR, NXDOMAIN, SERVFAIL = dns.rcode.REFUSED, dns.rcode.NOERROR, dns.rcode.NXDOMAIN, dns.rcode.SERVFAIL


def pending(box):
    box.store.flush()
    return {r["name"]: dict(r) for r in box.store.all("SELECT * FROM pending")}


def log(box, name):
    box.store.flush()
    return [(r["outcome"], r["reason"]) for r in
            box.store.all("SELECT * FROM query_log WHERE name=? ORDER BY id", name)]


def imported(box):
    return {(r["name"], r["scope"]) for r in box.store.all("SELECT name, scope FROM imported_blocks")}


def test_parse_hosts_and_domain_lists():
    entries = blocklist.parse_blocklist("""
        # hosts
        0.0.0.0 ads.example.com tracker.example.com
        127.0.0.1 localhost
        ::1 ip6-localhost
        shop.example.com
        ||metrics.example.net^
        *.cdn.example.org
        ! adblock comment
    """)
    assert set(entries) == {
        ("ads.example.com", "exact"), ("tracker.example.com", "exact"),
        ("shop.example.com", "exact"), ("metrics.example.net", "subtree"),
        ("cdn.example.org", "subtree"),
    }


@pytest.mark.parametrize("raw, message", [
    ("", "No blocklist names"),
    ("# only comments\n", "No blocklist names"),
    ("https://lists.example/block.txt", "does not fetch"),
    ("foo..example.com", "Line 1"),
    ("0.0.0.0", "No blocklist names"),
    ("||localhost^", "local hosts-file"),
    ("x" * 60_001, "too large"),
])
def test_import_validation_rejects_bad_pastes(raw, message):
    with pytest.raises(blocklist.BlocklistError, match=message):
        blocklist.parse_blocklist(raw)


async def test_strict_stays_the_default(box):
    assert box.store.blocklist is False and box.store.learning is False and box.store.dns_mode == "strict"
    assert (await box.ask("www.example.com")).rcode() == REFUSED
    assert log(box, "www.example.com") == [("unknown", "Not on the allowlist")]


@pytest.mark.parametrize("tcp", [False, True])
async def test_unknown_names_resolve_and_are_not_queued(box, tcp):
    box.store.set_mode("blocklist")
    reply = await box.ask("www.example.com", tcp=tcp)
    assert reply.rcode() == NOERROR and reply.answer[0][0].address == "192.0.2.10"
    assert reply.answer[0].ttl == 300 and not reply.additional
    assert pending(box) == {}
    outcome, reason = log(box, "www.example.com")[0]
    assert outcome == "forwarded" and "resolved by default" in reason
    assert box.store.one("SELECT count(*) FROM rules")[0] == 0


async def test_explicit_deny_blocks_direct_and_alias_matches(box):
    box.store.set_mode("blocklist")
    box.store.add_rule("shop.example.com", "exact", "deny")
    box.store.add_rule("example.org", "subtree", "deny")
    box.store.add_rule("end.example.org", "exact", "deny")
    assert (await box.ask("shop.example.com")).rcode() == REFUSED
    assert (await box.ask("a.example.org")).rcode() == REFUSED
    assert (await box.ask("deep.example.com")).rcode() == REFUSED
    assert log(box, "shop.example.com")[0][0] == "denied"
    assert "Alias target" in log(box, "deep.example.com")[0][1]
    assert box.upstream.seen == ["deep.example.com"]


async def test_imported_blocks_are_separate_and_cover_aliases(box):
    box.store.set_mode("blocklist")
    added, present = box.store.import_blocks(blocklist.parse_blocklist(
        "0.0.0.0 shop.example.com\n||example.net^\nend.example.org\n"))
    assert (added, present) == (3, 0) and imported(box) == {
        ("shop.example.com", "exact"), ("example.net", "subtree"), ("end.example.org", "exact")}
    assert box.store.one("SELECT count(*) FROM rules")[0] == 0
    assert (await box.ask("shop.example.com")).rcode() == REFUSED
    assert (await box.ask("app.example.com")).rcode() == REFUSED
    assert (await box.ask("deep.example.com")).rcode() == REFUSED
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    outcome, reason = log(box, "shop.example.com")[0]
    assert outcome == "denied" and "imported shop.example.com (exact)" in reason
    text_rules = {(r["name"], r["source"]) for r in box.store.all("SELECT name, source FROM rules")}
    assert text_rules == set()


async def test_administrator_allow_is_an_exception_learned_allow_is_not(box):
    box.store.set_learning(True)
    assert (await box.ask("shop.example.com")).rcode() == NOERROR
    box.store.flush()
    assert box.store.one("SELECT source FROM rules WHERE name=?", "shop.example.com")[0] == "learn"
    box.store.import_blocks([("shop.example.com", "exact"), ("www.example.com", "exact")])
    box.store.set_mode("blocklist")
    assert (await box.ask("shop.example.com")).rcode() == REFUSED
    box.store.add_rule("www.example.com", "exact", "allow")
    reply = await box.ask("www.example.com")
    assert reply.rcode() == NOERROR
    assert "administrator allow exception" in log(box, "www.example.com")[0][1]
    box.store.add_rule("shop.example.com", "exact", "allow")
    assert (await box.ask("shop.example.com")).rcode() == NOERROR


async def test_administrator_deny_still_beats_an_allow_exception(box):
    box.store.set_mode("blocklist")
    box.store.import_blocks([("www.example.com", "exact")])
    box.store.add_rule("www.example.com", "exact", "allow")
    box.store.add_rule("example.com", "subtree", "deny")
    assert (await box.ask("www.example.com")).rcode() == REFUSED


async def test_learning_semantics_are_unchanged_after_leaving_blocklist(box):
    box.store.set_mode("blocklist")
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    box.store.set_learning(True)
    assert box.store.blocklist is False and box.store.learning is True
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    box.store.add_rule("shop.example.com", "exact", "deny")
    assert (await box.ask("shop.example.com")).rcode() == NOERROR
    box.store.flush()
    assert ("www.example.com", "exact", "allow", "learn") in {
        (r["name"], r["scope"], r["action"], r["source"]) for r in box.store.all("SELECT * FROM rules")}
    box.store.set_learning(False)
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    assert (await box.ask("shop.example.com")).rcode() == REFUSED
    assert (await box.ask("missing-from-list.example.com")).rcode() == REFUSED


async def test_canaries_integrity_rebinding_acl_and_rate_limits(tmp_path, monkeypatch):
    monkeypatch.setitem(mock_upstream.ZONE, "inward.example.com",
                        [("inward.example.com", "CNAME", "nas.lan"), ("nas.lan", "A", "192.0.2.60")])
    async with running(tmp_path, CLIENT_QPS="20") as box:
        box.store.set_mode("blocklist")
        assert (await box.ask("_dns.resolver.arpa")).rcode() == REFUSED
        assert (await box.ask("use-application-dns.net")).rcode() == NXDOMAIN
        assert (await box.ask("www.example.com", "ANY")).rcode() == REFUSED
        assert (await box.ask("loop.example.com")).rcode() == REFUSED
        assert (await box.ask("smuggled.example.com")).rcode() == REFUSED
        assert (await box.ask("x.dname.example.com")).rcode() == REFUSED
        assert "hint" not in (await box.ask("svc.example.com", "HTTPS")).answer[0][0].to_text()
        assert (await box.ask("inward.example.com")).rcode() == REFUSED
        assert "nas.lan" in pending(box)
        box.store.add_rule("nas.lan", "exact", "allow")
        assert (await box.ask("inward.example.com")).rcode() == NOERROR
        wire = dns.message.make_query("www.example.com", "A").to_wire()
        assert await box.dns.handle(wire, "203.0.113.5", False) is None
        await box.ask("www.example.com", use_edns=0, options=[dns.edns.ECSOption("198.51.100.7", 32)])
        assert dns.message.from_wire(box.upstream.wires[-1]).options == ()
        codes = [(await box.ask(f"n{i}.example.com")).rcode() for i in range(50)]
        assert REFUSED in codes


async def test_nxdomain_and_upstream_errors_in_blocklist_mode(box):
    box.store.set_mode("blocklist")
    assert (await box.ask("missing.example.com")).rcode() == NXDOMAIN
    assert (await box.ask("servfail.example.com")).rcode() == SERVFAIL
    assert log(box, "missing.example.com")[0][0] == "forwarded"
    assert pending(box) == {}


async def test_switch_to_strict_during_a_forwarded_query_applies(box, monkeypatch):
    box.store.set_mode("blocklist")
    forward = box.dns._forward

    async def slow(name, qtype):
        response = await forward(name, qtype)
        box.store.set_mode("strict")
        return response
    monkeypatch.setattr(box.dns, "_forward", slow)
    reply = await box.ask("www.example.com")
    assert reply.rcode() == REFUSED and not reply.answer


async def test_mode_and_imports_persist_across_restart(tmp_path):
    async with running(tmp_path) as box:
        box.store.import_blocks([("shop.example.com", "exact")])
        box.store.set_mode("blocklist")
        assert (await box.ask("www.example.com")).rcode() == NOERROR
        assert (await box.ask("shop.example.com")).rcode() == REFUSED
    async with running(tmp_path) as box:
        assert box.store.blocklist is True and box.store.learning is False
        assert imported(box) == {("shop.example.com", "exact")}
        assert (await box.ask("www.example.com")).rcode() == NOERROR
        assert (await box.ask("shop.example.com")).rcode() == REFUSED
        box.store.set_mode("strict")
    async with running(tmp_path) as box:
        assert box.store.dns_mode == "strict" and box.store.blocklist is False
        assert (await box.ask("www.example.com")).rcode() == REFUSED
        assert (await box.ask("shop.example.com")).rcode() == REFUSED


def test_version_5_database_upgrades_without_enabling_blocklist(tmp_path):
    cfg = config.load({"UPSTREAM_DNS": "192.0.2.1", "DATA_DIR": str(tmp_path)})
    store = Store(cfg)
    store.add_rule("shop.example.com", "exact", "deny")
    store.set_learning(True)
    store.close()
    db = sqlite3.connect(tmp_path / "dnsallow.db")
    db.execute("DROP TABLE imported_blocks")
    db.execute("DELETE FROM meta WHERE key='dns_mode'")
    db.execute("PRAGMA user_version=5")
    db.commit()
    db.close()
    store = Store(cfg)
    assert store.one("PRAGMA user_version")[0] == SCHEMA_VERSION
    assert store.learning is True and store.blocklist is False
    assert store.policy.evaluate("shop.example.com").action == "deny"
    assert store.one("SELECT count(*) FROM imported_blocks")[0] == 0
    store.close()
    db = sqlite3.connect(tmp_path / "dnsallow.db")
    db.execute("INSERT INTO meta VALUES('learning','off') ON CONFLICT(key) DO UPDATE SET value='off'")
    db.execute("DELETE FROM meta WHERE key='dns_mode'")
    db.execute("PRAGMA user_version=5")
    db.commit()
    db.close()
    store = Store(cfg)
    assert store.learning is False and store.blocklist is False and store.dns_mode == "strict"
    store.close()


async def test_settings_import_needs_sign_in_and_csrf(box, browser):
    await browser.post("/mode", token="x", mode="blocklist")
    assert box.store.blocklist is False
    await browser.post("/blocklist/import", token="x", list="shop.example.com")
    assert imported(box) == set()
    await browser.login()
    good = await browser.csrf("/settings")
    for path, data in (("/mode", {"mode": "blocklist"}), ("/blocklist/import", {"list": "shop.example.com"}),
                       ("/blocklist/clear", {})):
        for token, headers in [("", {}), ("wrong", {}), (good, {"Origin": "http://evil.example"}),
                               (good, {"Sec-Fetch-Site": "cross-site"}), (good, {"Host": "evil.example"})]:
            await browser.post(path, token=token, headers=headers, **data)
            assert browser.status == 403
        assert box.store.blocklist is False and imported(box) == set()
    await browser.get("/mode")
    assert browser.status == 405
    assert "Unknown mode" in await browser.post("/mode", token=good, mode="maybe")
    assert "does not fetch" in await browser.post("/blocklist/import", page="/settings",
                                                 list="https://lists.example/hosts")
    assert imported(box) == set()
    await browser.post("/blocklist/import", page="/settings", list="0.0.0.0 shop.example.com\n||ads.example.net^")
    assert imported(box) == {("shop.example.com", "exact"), ("ads.example.net", "subtree")}
    await browser.post("/mode", page="/settings", mode="blocklist")
    assert browser.status == 200 and box.store.blocklist is True
    actions = [r["action"] for r in box.store.all("SELECT action FROM audit ORDER BY id")]
    assert "blocklist import" in actions and "blocklist mode on" in actions


async def test_dashboard_shows_blocklist_mode_and_imported_labels(tmp_path):
    async with running(tmp_path) as box:
        browser = Browser(box.url)
        try:
            await browser.login()
            assert "Blocklist mode is on" not in await browser.get("/")
            await browser.post("/blocklist/import", page="/settings", list="shop.example.com")
            await browser.post("/mode", page="/settings", mode="blocklist")
            await box.ask("www.example.com")
            await box.ask("shop.example.com")
            for path in ("/", "/pending", "/rules", "/queries", "/history", "/settings",
                         "/review?name=www.example.com", "/rules?source=imported"):
                text = await browser.get(path)
                assert "Blocklist mode is on" in text, path
                assert browser.status == 200
            text = await browser.get("/rules?source=imported")
            assert "shop.example.com" in text and "Imported" in text
            text = await browser.get("/queries?outcome=forwarded")
            assert "www.example.com" in text and "resolved by default" in text
            text = await browser.get("/queries?outcome=denied")
            assert "shop.example.com" in text and "imported shop.example.com" in text
            await browser.post("/mode", page="/settings", mode="strict")
            assert "Blocklist mode is on" not in await browser.get("/")
            assert (await box.ask("www.example.com")).rcode() == REFUSED
        finally:
            await browser.http.close()


async def test_import_does_not_override_an_administrator_deny_or_allow_rule(box):
    box.store.add_rule("www.example.com", "exact", "allow")
    box.store.add_rule("shop.example.com", "exact", "deny")
    box.store.import_blocks([("www.example.com", "exact"), ("shop.example.com", "exact")])
    box.store.set_mode("blocklist")
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    assert (await box.ask("shop.example.com")).rcode() == REFUSED
    box.store.clear_imported()
    assert imported(box) == set()
    assert (await box.ask("www.example.com")).rcode() == NOERROR
    assert {r["name"] for r in box.store.all("SELECT name FROM rules")} == {"www.example.com", "shop.example.com"}

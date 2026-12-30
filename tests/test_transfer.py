"""Versioned JSON export and merge-import of rules, pending names and imported blocks."""

import json

import aiohttp
import pytest
from conftest import Browser, running

from dnsallow import transfer
from dnsallow.store import Store


def document(**sections):
    body = {"format": transfer.FORMAT, "version": transfer.VERSION, **sections}
    return json.dumps(body)


def parse(raw, max_pending=5000):
    return transfer.parse_document(raw, max_pending=max_pending)


def rules_of(store):
    return [dict(row) for row in store.all(
        "SELECT name, scope, action, source, note, created_at FROM rules ORDER BY name, scope, action")]


def pending_of(store):
    store.flush()
    return [dict(row) for row in store.all(
        "SELECT name, first_seen, last_seen, hits, qtypes, via, forwarded, requests FROM pending ORDER BY name")]


def imported_of(store):
    return [dict(row) for row in store.all(
        "SELECT name, scope, note, created_at FROM imported_blocks ORDER BY name, scope")]


async def preview(browser, raw, page="/transfer"):
    token = await browser.csrf(page)
    async with browser.http.post(browser.url + "/transfer/preview",
                                 data={"csrf": token, "document": raw}) as response:
        browser.status, browser.headers, browser.text = response.status, response.headers, await response.text()
    return browser.text


async def upload(browser, raw, filename="dnsallow-policy.json"):
    token = await browser.csrf("/transfer")
    data = aiohttp.FormData()
    data.add_field("csrf", token)
    data.add_field("file", raw.encode() if isinstance(raw, str) else raw,
                   filename=filename, content_type="application/json")
    async with browser.http.post(browser.url + "/transfer/preview", data=data) as response:
        browser.status, browser.headers, browser.text = response.status, response.headers, await response.text()
    return browser.text


def preview_token(html):
    import re
    match = re.search(r'name="preview" value="([^"]+)"', html)
    assert match, html
    return match.group(1)


async def confirm(browser, html, confirm_box=True):
    token = preview_token(html)
    data = {"preview": token}
    if confirm_box:
        data["confirm"] = "yes"
    return await browser.post("/transfer/apply", page="/transfer?preview=" + token, **data)


def test_schema_rejects_unknown_fields_versions_and_duplicates():
    good = document(rules=[{"name": "www.example.com", "scope": "exact", "action": "allow"}])
    parsed = parse(good)
    assert parsed["rules"][0]["source"] == "manual"
    with pytest.raises(transfer.TransferError, match="not a DNS Allowlist"):
        parse(document(format="other", rules=[]))
    with pytest.raises(transfer.TransferError, match="version"):
        parse(json.dumps({"format": transfer.FORMAT, "version": 2, "rules": []}))
    with pytest.raises(transfer.TransferError, match="does not import"):
        parse(document(rules=[], settings={"learning": True}))
    with pytest.raises(transfer.TransferError, match="does not import"):
        parse(document(rules=[{"name": "www.example.com", "scope": "exact", "action": "allow",
                               "client": "192.0.2.1"}]))
    with pytest.raises(transfer.TransferError, match="repeats a JSON key"):
        parse('{"format":"dnsallow-policy-transfer","version":1,"rules":[],"rules":[]}')
    with pytest.raises(transfer.TransferError, match="whole number"):
        parse(document(pending=[{"name": "www.example.com", "hits": True}]))
    with pytest.raises(transfer.TransferError, match="both allows and denies"):
        parse(document(rules=[
            {"name": "www.example.com", "scope": "exact", "action": "allow"},
            {"name": "www.example.com", "scope": "exact", "action": "deny"},
        ]))
    with pytest.raises(transfer.TransferError, match="top-level"):
        parse(document(rules=[{"name": "com", "scope": "subtree", "action": "allow"}]))
    with pytest.raises(transfer.TransferError, match="UTF-8"):
        parse(b"\xff\xfe")
    with pytest.raises(transfer.TransferError, match="larger"):
        parse("{" + (" " * transfer.MAX_BYTES) + "}")
    with pytest.raises(transfer.TransferError, match="pending names"):
        parse(document(pending=[{"name": f"n{i}.example.com"} for i in range(3)]), max_pending=2)
    with pytest.raises(transfer.TransferError, match="Choose rules"):
        transfer.parse_include({})


def test_round_trip_rules_pending_and_imported_separately(tmp_path):
    from dnsallow import config
    cfg = config.load({"UPSTREAM_DNS": "192.0.2.53", "DATA_DIR": str(tmp_path / "src")})
    store = Store(cfg)
    store.add_rule("www.example.com", "exact", "allow", note="site")
    store.add_rule("cdn.example.net", "exact", "allow", source="learn", note="Learned")
    store.add_rule("shop.example.com", "exact", "deny")
    store.import_blocks([("ads.example.com", "exact"), ("tracker.example.net", "subtree")])
    store.enqueue("wait.example.org", "A")
    store.enqueue("wait.example.org", "AAAA")
    store.flush()
    exported = transfer.export_document(store, transfer.SECTIONS)
    text = transfer.dumps(exported)
    for banned in ("password", "OPENAI", "client", "ai_reviews", "query_log", "upstreams", "learning"):
        assert banned not in text
    assert {row["name"]: row["source"] for row in exported["rules"]}["cdn.example.net"] == "learn"
    assert exported["pending"][0]["hits"] == 2
    assert {row["name"] for row in exported["imported"]} == {"ads.example.com", "tracker.example.net"}

    dest = Store(config.load({"UPSTREAM_DNS": "192.0.2.53", "DATA_DIR": str(tmp_path / "dst")}))
    parsed = parse(text)
    plan = transfer.apply_merge(dest, parsed)
    assert plan.added == {"rules": 3, "pending": 1, "imported": 2}
    assert [(r["name"], r["scope"], r["action"], r["source"], r["note"]) for r in rules_of(dest)] == [
        (r["name"], r["scope"], r["action"], r["source"], r["note"]) for r in rules_of(store)]
    assert pending_of(dest)[0]["hits"] == 2 and pending_of(dest)[0]["qtypes"] == "A,AAAA"
    assert [(r["name"], r["scope"]) for r in imported_of(dest)] == [
        (r["name"], r["scope"]) for r in imported_of(store)]

    only_pending = parse(transfer.dumps(transfer.export_document(store, ("pending",))))
    empty = Store(config.load({"UPSTREAM_DNS": "192.0.2.53", "DATA_DIR": str(tmp_path / "pending")}))
    transfer.apply_merge(empty, only_pending)
    assert rules_of(empty) == [] and imported_of(empty) == []
    assert pending_of(empty)[0]["name"] == "wait.example.org"
    store.close()
    dest.close()
    empty.close()


def test_merge_keeps_conflicts_and_does_not_escalate_source(tmp_path):
    from dnsallow import config
    store = Store(config.load({"UPSTREAM_DNS": "192.0.2.53", "DATA_DIR": str(tmp_path)}))
    store.add_rule("shop.example.com", "exact", "deny")
    store.add_rule("cdn.example.net", "exact", "allow", source="learn", note="Learned")
    store.enqueue("wait.example.org", "A")
    store.flush()
    before_pending = pending_of(store)[0]
    parsed = parse(document(
        rules=[
            {"name": "shop.example.com", "scope": "exact", "action": "allow", "source": "manual"},
            {"name": "cdn.example.net", "scope": "exact", "action": "allow", "source": "manual"},
            {"name": "ok.example.com", "scope": "exact", "action": "allow", "source": "learn"},
        ],
        pending=[{"name": "wait.example.org", "hits": 99, "first_seen": 10, "last_seen": 11}],
        imported=[{"name": "ads.example.com", "scope": "exact"}],
    ))
    plan = transfer.apply_merge(store, parsed)
    assert plan.conflict["rules"] == 1
    assert plan.present["rules"] == 1 and plan.present["pending"] == 1
    assert plan.added["rules"] == 1 and plan.added["imported"] == 1
    shop = store.one("SELECT action FROM rules WHERE name='shop.example.com'")
    assert shop["action"] == "deny"
    cdn = store.one("SELECT source FROM rules WHERE name='cdn.example.net'")
    assert cdn["source"] == "learn"
    assert store.one("SELECT source FROM rules WHERE name='ok.example.com'")["source"] == "learn"
    after = pending_of(store)[0]
    assert after["hits"] == before_pending["hits"] and after["first_seen"] == before_pending["first_seen"]
    store.close()


def test_learning_skips_pending_import(tmp_path):
    from dnsallow import config
    store = Store(config.load({"UPSTREAM_DNS": "192.0.2.53", "DATA_DIR": str(tmp_path)}))
    store.set_learning(True)
    parsed = parse(document(
        rules=[{"name": "www.example.com", "scope": "exact", "action": "deny"}],
        pending=[{"name": "wait.example.org", "hits": 4, "first_seen": 10, "last_seen": 11}],
    ))
    plan = transfer.apply_merge(store, parsed)
    assert plan.learning_pending_skipped and plan.skipped["pending"] == 1
    assert store.one("SELECT count(*) FROM pending")[0] == 0
    assert store.one("SELECT action FROM rules WHERE name='www.example.com'")["action"] == "deny"
    store.close()


async def test_transfer_ui_round_trip_preview_and_confirm(box, browser):
    box.store.add_rule("www.example.com", "exact", "allow", note="<script>alert(1)</script>")
    box.store.add_rule("shop.example.com", "exact", "deny")
    box.store.import_blocks([("ads.example.com", "exact")])
    await box.ask("wait.example.org")
    box.store.flush()
    await browser.login()
    page = await browser.get("/transfer")
    assert "Learning mode has no pending approvals" not in page
    assert "never includes settings" in page
    exported = await browser.get("/transfer/export?rules=1&pending=1&imported=1")
    payload = json.loads(exported)
    assert payload["format"] == transfer.FORMAT and payload["version"] == 1
    assert {row["name"] for row in payload["rules"]} >= {"www.example.com", "shop.example.com"}
    assert payload["pending"][0]["name"] == "wait.example.org"
    assert payload["imported"][0]["name"] == "ads.example.com"
    assert "<script>alert(1)</script>" in exported
    assert "password" not in exported and "ai_reviews" not in exported

    async with running(box.cfg.data_dir.parent / "other") as other:
        guest = Browser(other.url)
        try:
            await guest.login()
            html = await preview(guest, exported)
            assert "Import preview" in html and "Nothing has been written yet" in html
            assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html or "www.example.com" in html
            assert other.store.one("SELECT count(*) FROM rules")[0] == 0
            text = await confirm(guest, html)
            assert "Merged" in text
            assert other.store.one("SELECT count(*) FROM rules")[0] == 2
            assert other.store.one("SELECT count(*) FROM pending")[0] == 1
            assert other.store.one("SELECT count(*) FROM imported_blocks")[0] == 1
            assert (await other.ask("www.example.com")).rcode() == 0
            assert (await other.ask("shop.example.com")).rcode() == 5
            history = await guest.get("/history")
            assert "Policy export" in await browser.get("/history")
            assert "Policy import" in history
        finally:
            await guest.http.close()


async def test_import_does_not_change_settings_logs_or_auto_approve(tmp_path):
    env = {"AUTO_APPROVE": "true", "AI_MODE": "manual", "OPENAI_API_KEY": "sk-test",
           "OPENAI_MODEL": "test", "OPENAI_BASE_URL": "http://127.0.0.1:9/v1"}
    async with running(tmp_path, **env) as box:
        browser = Browser(box.url)
        try:
            box.store.add_inventory("example.com", "subtree", "trusted")
            box.store.save_review("www.example.com", "ok", category="benign", confidence="high")
            box.store.set_upstreams((("192.0.2.53", 53),))
            await box.ask("logged.example.com")
            box.store.flush()
            logs = box.store.one("SELECT count(*) FROM query_log")[0]
            await browser.login()
            html = await preview(browser, document(
                rules=[{"name": "keep.example.com", "scope": "exact", "action": "deny"}],
                pending=[{"name": "www.example.com", "hits": 3, "first_seen": 10, "last_seen": 20,
                          "requests": 0}],
            ))
            await confirm(browser, html)
            assert box.store.dns_mode == "strict" and box.store.upstreams_saved
            assert box.store.one("SELECT count(*) FROM query_log")[0] == logs
            assert box.store.one("SELECT count(*) FROM inventory")[0] == 1
            assert box.store.one("SELECT action FROM rules WHERE name='www.example.com'") is None
            assert box.store.one("SELECT name FROM pending WHERE name='www.example.com'")
            assert box.store.review("www.example.com")["category"] == "benign"
        finally:
            await browser.http.close()


async def test_learning_ui_skips_pending_and_explains(tmp_path):
    async with running(tmp_path) as box:
        browser = Browser(box.url)
        try:
            box.store.set_learning(True)
            await browser.login()
            page = await browser.get("/transfer")
            assert "Learning mode is on" in page and "Pending names in the file are skipped" in page
            html = await preview(browser, document(
                pending=[{"name": "wait.example.org", "hits": 1, "first_seen": 10, "last_seen": 10}],
                rules=[{"name": "www.example.com", "scope": "exact", "action": "allow"}],
            ))
            assert "pending approvals" in html and "will be skipped" in html
            text = await confirm(browser, html)
            assert "pending names in the file were skipped" in text
            assert box.store.one("SELECT count(*) FROM pending")[0] == 0
            assert box.store.one("SELECT source FROM rules WHERE name='www.example.com'")["source"] == "manual"
        finally:
            await browser.http.close()


async def test_preview_required_csrf_auth_and_limits(box, browser):
    raw = document(rules=[{"name": "www.example.com", "scope": "exact", "action": "allow"}])
    await preview(browser, raw)
    assert box.store.one("SELECT count(*) FROM rules")[0] == 0
    await browser.get("/transfer", allow_redirects=False)
    assert browser.status == 303 and browser.headers["Location"] == "/login"
    await browser.login()
    html = await preview(browser, raw)
    assert box.store.one("SELECT count(*) FROM rules")[0] == 0
    text = await confirm(browser, html, confirm_box=False)
    assert "confirmation box" in text
    assert box.store.one("SELECT count(*) FROM rules")[0] == 0
    good = await browser.csrf("/transfer")
    for token, headers in [("", {}), ("wrong", {}), (good, {"Origin": "http://evil.example"}),
                           (good, {"Sec-Fetch-Site": "cross-site"})]:
        await browser.post("/transfer/preview", token=token, headers=headers, document=raw)
        assert browser.status == 403
    html = await upload(browser, raw)
    assert "Import preview" in html
    bad = await preview(browser, document(rules=[], inventory=[{"name": "example.com"}]))
    assert "does not import" in bad
    huge = await preview(browser, "x" * (transfer.MAX_BYTES + 10))
    assert browser.status in (200, 413) or "larger" in huge
    await browser.get("/transfer/export")
    assert "Choose rules" in browser.text
    only_rules = json.loads(await browser.get("/transfer/export?rules=1"))
    assert "pending" not in only_rules and "imported" not in only_rules
    diag = await browser.get("/diagnostics")
    assert "Open Transfer" in diag and "Clear DNS cache" in diag


async def test_imported_learned_allow_does_not_override_imported_block(tmp_path):
    async with running(tmp_path) as box:
        box.store.set_mode("blocklist")
        parsed = parse(document(
            rules=[{"name": "ads.example.com", "scope": "exact", "action": "allow", "source": "learn"}],
            imported=[{"name": "ads.example.com", "scope": "exact"}],
        ))
        transfer.apply_merge(box.store, parsed)
        assert box.store.one("SELECT source FROM rules WHERE name='ads.example.com'")["source"] == "learn"
        assert (await box.ask("ads.example.com")).rcode() == 5
        transfer.apply_merge(box.store, parse(document(
            rules=[{"name": "ads.example.com", "scope": "exact", "action": "allow", "source": "manual"}])))
        assert box.store.one("SELECT source FROM rules WHERE name='ads.example.com'")["source"] == "learn"
        assert (await box.ask("ads.example.com")).rcode() == 5


async def test_existing_policy_conflict_is_not_overwritten_from_ui(box, browser):
    box.store.add_rule("www.example.com", "exact", "deny")
    await browser.login()
    html = await preview(browser, document(
        rules=[{"name": "www.example.com", "scope": "exact", "action": "allow", "source": "manual"}]))
    assert "Rule conflicts kept" in html and "existing deny" in html
    await confirm(browser, html)
    assert box.store.one("SELECT action FROM rules WHERE name='www.example.com'")["action"] == "deny"
    assert (await box.ask("www.example.com")).rcode() == 5

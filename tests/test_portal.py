"""Request portal: who may use it, what it accepts and stores, and what it must never decide."""

import asyncio
import sqlite3
from types import SimpleNamespace

import pytest
from conftest import Browser, running
from multidict import CIMultiDict

from dnsallow import config, names
from dnsallow.ai import approval_blockers
from dnsallow.limits import Buckets
from dnsallow.store import SCHEMA, Store
from dnsallow.web import Admin

PORTAL = "/request-access"


@pytest.fixture
async def portal(tmp_path):
    async with running(tmp_path, REQUEST_PORTAL="true", INTERNAL_SUFFIXES="corp.example.org") as box:
        yield box


@pytest.fixture
async def user(portal):
    b = Browser(portal.url)
    yield b
    await b.http.close()


def submit(browser, name, **kw):
    return browser.post(PORTAL, page=PORTAL, name=name, **kw)


def pending(box):
    box.store.flush()
    return {r["name"]: dict(r) for r in box.store.all("SELECT * FROM pending")}


async def test_off_by_default(box, browser):
    assert box.cfg.request_portal is False
    await browser.get(PORTAL, allow_redirects=False)
    assert browser.status == 303 and browser.headers["Location"] == "/login"
    await browser.post(PORTAL, token="x", name="www.example.com")
    assert pending(box) == {}
    await browser.login()
    await browser.get(PORTAL)
    assert browser.status == 404


async def test_request_without_sign_in_is_queued_and_changes_nothing(portal, user):
    text = await submit(user, " WWW.Example.com. ")
    assert user.status == 200 and "www.example.com is waiting for an administrator" in text
    row = pending(portal)["www.example.com"]
    assert (row["requests"], row["hits"], row["qtypes"]) == (1, 0, "")
    assert portal.store.one("SELECT count(*) FROM rules")[0] == 0
    assert (await portal.ask("www.example.com")).rcode() == 5
    await submit(user, "www.example.com")
    row = pending(portal)["www.example.com"]
    assert (row["requests"], row["hits"], row["qtypes"]) == (2, 1, "A")


async def test_portal_gives_no_access_to_the_dashboard(portal, user):
    await submit(user, "www.example.com")
    for path in ("/", "/pending", "/settings", PORTAL + "/", PORTAL + "/x"):
        await user.get(path, allow_redirects=False)
        assert user.status == 303 and user.headers["Location"] == "/login", path
    token = await user.csrf(PORTAL)
    for path, data in (("/pending", {"one": "allow:www.example.com"}), ("/login", {"password": "x"}),
                       ("/rules/add", {"name": "www.example.com", "action": "allow"})):
        await user.post(path, token=token, **data)
    assert portal.store.one("SELECT count(*) FROM rules")[0] == 0


async def test_host_and_csrf_defences(portal, user):
    good = await user.csrf(PORTAL)
    for token, headers in [("", {}), ("wrong", {}), (good, {"Origin": "http://evil.example"}), (good, {"Origin": "null"}),
                           (good, {"Sec-Fetch-Site": "cross-site"}), (good, {"Host": "evil.example"})]:
        await submit(user, "www.example.com", token=token, headers=headers)
        assert user.status == 403
    await user.get(PORTAL, headers={"Host": "rebound.example"})
    assert user.status == 403 and pending(portal) == {}
    # A signed-in administrator uses the portal's own token there, and the session token everywhere else.
    await user.login()
    session = await user.csrf("/pending")
    await submit(user, "www.example.com", token=session)
    assert user.status == 403
    await submit(user, "www.example.com")
    assert user.status == 200
    await user.post("/pending", token=await user.csrf(PORTAL), one="allow:www.example.com")
    assert user.status == 403 and portal.store.one("SELECT count(*) FROM rules")[0] == 0


async def test_cookie_and_headers(portal, user):
    first = await user.csrf(PORTAL)
    cookie = next(c for c in user.http.cookie_jar if c.key == "dnsallow-request")
    assert cookie["httponly"] and cookie["samesite"] == "Strict"
    assert user.headers["Cache-Control"] == "no-store" and "default-src 'none'" in user.headers["Content-Security-Policy"]
    assert await user.csrf(PORTAL) == first  # a second tab does not invalidate the first


@pytest.mark.parametrize("name", [
    "", "localhost", "printer", "nas.lan", "x.home.arpa", "wiki.corp.example.org", "corp.example.org", "192.0.2.1",
    "[::1]", "*.example.com", "https://www.example.com", "www.example.com/path", "www.example.com:443", "a@example.com",
    "www..example.com", ".example.com", "-a.example.com", "a-.example.com", "www.example.com..", "_dmarc.example.com",
    "a b.example.com", "www\n.example.com", "www.example.c0m", "www.example.c", "bücher.example.com", "example.com,b.com",
    "a" * 64 + ".example.com", "a." * 125 + "example.com", "<b>.example.com", "www.example.com\x00"])
def test_only_exact_public_names_are_accepted(name):
    with pytest.raises(names.InvalidName):
        names.parse_public(name, ("corp.example.org",))


@pytest.mark.parametrize("name", ["example.com", "a-b.example.co.uk", "xn--bcher-kva.example.com", "example.xn--p1ai"])
def test_valid_public_names(name):
    assert names.parse_public(name) == name


async def test_invalid_input_is_escaped_and_not_stored(portal, user):
    text = await submit(user, '"><script>alert(1)</script>')
    assert user.status == 400 and "<script>" not in text and 'role="alert"' in text
    async with user.http.post(portal.url + PORTAL, data={"csrf": await user.csrf(PORTAL)}) as r:
        assert r.status == 400
    assert pending(portal) == {}


async def test_existing_decisions_are_preserved(portal, user):
    portal.store.add_rule("www.example.com", "exact", "allow")
    portal.store.add_rule("example.net", "subtree", "deny")
    before = [tuple(r) for r in portal.store.all("SELECT * FROM rules")]
    assert "already allowed" in await submit(user, "www.example.com")
    assert "already blocked" in await submit(user, "shop.example.net")
    assert [tuple(r) for r in portal.store.all("SELECT * FROM rules")] == before
    assert pending(portal) == {}


async def test_client_rate_limit(portal, user):
    codes = []
    for i in range(12):
        await submit(user, f"n{i}.example.com")
        codes.append(user.status)
    assert codes == [200] * 10 + [429] * 2 and len(pending(portal)) == 10


async def test_global_rate_limit(tmp_path, monkeypatch):
    cfg = config.load({"UPSTREAM_DNS": "192.0.2.1", "DATA_DIR": str(tmp_path), "REQUEST_PORTAL": "true"})
    store = Store(cfg)
    admin = Admin(cfg, store, None, SimpleNamespace(problem=""))
    admin.all_requests = Buckets(0, 3)
    seen = []

    async def page(request, kind="", message="", name="", status=200):
        seen.append(status)
    monkeypatch.setattr(admin, "portal_page", page)
    for i in range(5):
        async def post(i=i):
            return {"name": f"n{i}.example.com"}
        await admin.portal_submit(SimpleNamespace(remote=f"192.168.1.{i}", headers=CIMultiDict(), post=post))
    assert seen == [200] * 3 + [429] * 2
    store.close()


async def test_storage_caps(tmp_path):
    async with running(tmp_path, REQUEST_PORTAL="true", REQUEST_PORTAL_MAX="2", MAX_PENDING="10") as box:
        user = Browser(box.url)
        try:
            await box.ask("seen.example.com")
            box.store.flush()
            for name in ("a.example.com", "b.example.com"):
                await submit(user, name)
                assert user.status == 200
            for name in ("c.example.com", "seen.example.com"):
                assert "not saved" in await submit(user, name)
                assert user.status == 503
            await submit(user, "a.example.com")  # repeating a waiting request needs no room
            assert user.status == 200
            assert {n: r["requests"] for n, r in pending(box).items()} == {
                "seen.example.com": 0, "a.example.com": 2, "b.example.com": 1}
            box.store.dismiss("a.example.com")
            for i in range(20):
                box.store.enqueue(f"n{i}.example.com", "A")
            box.store.flush()
            await submit(user, "d.example.com")
            assert user.status == 503 and len(pending(box)) == 10
        finally:
            await user.http.close()


async def test_database_failure_is_reported(portal, user):
    token = await user.csrf(PORTAL)
    portal.store.db.execute("PRAGMA query_only=1")
    text = await submit(user, "www.example.com", token=token)
    portal.store.db.execute("PRAGMA query_only=0")
    assert user.status == 503 and "could not be saved" in text


@pytest.mark.parametrize("remote, forwarded, allowed", [
    ("192.168.1.5", None, True), ("127.0.0.1", None, True), ("fe80::1", None, True), ("::ffff:192.168.1.5", None, True),
    ("203.0.113.5", None, False), ("198.51.100.7", None, False), ("2001:db8::1", None, False),
    ("::ffff:203.0.113.5", None, False), (None, None, False), ("10.0.0.1", None, False),
    ("192.168.1.5", "192.168.1.9", True), ("192.168.1.5", "203.0.113.5", False),
    ("192.168.1.5", "192.168.1.9, 203.0.113.5", False), ("192.168.1.5", "unknown", False),
    ("203.0.113.5", "192.168.1.9", False)])
def test_lan_only(remote, forwarded, allowed):
    # 198.51.100.0/24 may use DNS here, but a public network never gets the portal. 10.0.0.0/8 is not listed.
    cfg = config.load({"UPSTREAM_DNS": "192.0.2.1", "REQUEST_PORTAL": "1", "ALLOWED_CLIENTS":
                       "127.0.0.0/8,192.168.0.0/16,fe80::/10,2001:db8::/32,198.51.100.0/24"})
    request = SimpleNamespace(remote=remote, headers=CIMultiDict({"X-Forwarded-For": forwarded} if forwarded else {}))
    assert (Admin(cfg, None, None, None).lan_client(request) is not None) is allowed


async def test_public_clients_are_refused_over_http(portal, user):
    token = await user.csrf(PORTAL)
    headers = {"X-Forwarded-For": "203.0.113.5"}
    assert "only on the local network" in await user.get(PORTAL, headers=headers)
    assert user.status == 403
    await submit(user, "www.example.com", token=token, headers=headers)
    assert user.status == 403 and pending(portal) == {}


async def test_admin_can_tell_requests_apart_and_decide(portal, user):
    await portal.ask("shop.example.com")
    await submit(user, "www.example.com")
    await submit(user, "deny.example.com")
    await user.login()
    text = await user.get("/pending")
    assert "shop.example.com" in text and text.count("Requested by users: 1") == 2
    text = await user.get("/pending?show=requested")
    assert "www.example.com" in text and "shop.example.com" not in text
    assert "No user requests" not in text and "through the request portal" in await user.get("/review?name=www.example.com")
    assert "through the request portal" not in await user.get("/review?name=shop.example.com")
    assert "/pending?show=requested" in await user.get("/") and PORTAL in await user.get("/settings")
    await user.post("/pending", one="allow:www.example.com")
    await user.post("/pending", one="deny:deny.example.com")
    assert (await portal.ask("www.example.com")).rcode() == 0
    assert portal.store.policy.evaluate("deny.example.com").action == "deny"
    assert set(pending(portal)) == {"shop.example.com"}
    assert "No user requests are waiting" in await user.get("/pending?show=requested")


async def test_requests_reach_neither_ai_nor_automatic_approval(tmp_path, monkeypatch):
    env = {"REQUEST_PORTAL": "true", "AI_MODE": "background", "AUTO_APPROVE": "true", "OPENAI_API_KEY": "sk-synthetic",
           "OPENAI_MODEL": "m", "OPENAI_BASE_URL": "http://127.0.0.1:9/v1"}
    async with running(tmp_path, **env) as box:
        sent, reached = [], asyncio.Event()

        async def call(name):
            sent.append(name)
            if name == "shop.example.com":
                reached.set()
            return {"category": "benign", "confidence": "high", "risk_signals": [], "rationale": ""}
        monkeypatch.setattr(box.reviewer, "_call", call)
        user = Browser(box.url)
        try:
            await submit(user, "www.example.com")
            await box.ask("www.example.com")  # a device query does not turn the request into an ordinary name
            box.store.flush()
            assert box.reviewer._next() is None
            await box.ask("shop.example.com")
            box.store.flush()
            await asyncio.wait_for(reached.wait(), 5)
            assert sent == ["shop.example.com"]
            # Even with a favourable review that an administrator asked for, and trusted inventory.
            await user.login()
            await user.post("/pending", one="ai:www.example.com")
            for _ in range(100):
                if box.store.review("www.example.com"):
                    break
                await asyncio.sleep(0.05)
            assert sent == ["shop.example.com", "www.example.com"]
            await user.post("/inventory/add", page="/inventory", name="example.com", scope="subtree")
            assert approval_blockers(box.cfg, box.store, "www.example.com") == [
                "A user requested it, so an administrator decides"]
            assert [r["name"] for r in box.store.all("SELECT name FROM rules")] == ["shop.example.com"]
        finally:
            await user.http.close()


def test_version_2_database_is_upgraded(tmp_path):
    old = SCHEMA.replace(",\n    requests INTEGER NOT NULL DEFAULT 0", "")
    assert old != SCHEMA
    db = sqlite3.connect(tmp_path / "dnsallow.db")
    db.executescript(old + "INSERT INTO pending VALUES('www.example.com',1,2,3,'A','',1); PRAGMA user_version=2;")
    db.close()
    cfg = config.load({"UPSTREAM_DNS": "192.0.2.1", "DATA_DIR": str(tmp_path)})
    for _ in range(2):
        store = Store(cfg)
        row = store.one("SELECT * FROM pending")
        assert (row["hits"], row["forwarded"], row["requests"]) == (3, 1, 0)
        store.close()


def test_settings_are_validated():
    base = {"UPSTREAM_DNS": "192.0.2.1"}
    assert config.load(base).request_portal is False
    for bad in ({"REQUEST_PORTAL": "maybe"}, {"REQUEST_PORTAL_MAX": "0"}, {"REQUEST_PORTAL_MAX": "10001"}):
        with pytest.raises(config.ConfigError):
            config.load({**base, **bad})

import logging
import subprocess
import sys

import pytest
from yarl import URL
from conftest import PASSWORD, Browser, running

from dnsallow import auth


async def test_everything_requires_sign_in(box, browser):
    for path in ("/", "/pending", "/rules", "/inventory", "/queries", "/history", "/diagnostics", "/transfer",
                 "/transfer/export?rules=1", "/settings", "/review?name=a.com"):
        await browser.get(path, allow_redirects=False)
        assert browser.status == 303 and browser.headers["Location"] == "/login"
    await browser.post("/rules/add", token="x", name="www.example.com", action="allow")
    assert box.store.one("SELECT count(*) FROM rules")[0] == 0


async def test_sign_in_cookies_headers_and_sign_out(box, browser, caplog):
    caplog.set_level(logging.DEBUG)
    await browser.login("wrong-password-value")
    assert browser.status == 401
    text = await browser.login()
    assert browser.status == 200 and "Overview" in text
    cookie = next(c for c in browser.http.cookie_jar if c.key == "dnsallow")
    assert cookie["httponly"] and cookie["samesite"] == "Strict"
    assert "default-src 'none'" in browser.headers["Content-Security-Policy"]
    assert browser.headers["Cache-Control"] == "no-store"
    stored = "\n".join(box.store.db.iterdump())
    for secret in (PASSWORD, "wrong-password-value", cookie.value):
        assert secret not in stored and secret not in caplog.text
    replay = cookie.value
    await browser.post("/logout", page="/pending")
    async with browser.http.get(box.url + "/", cookies={"dnsallow": replay}, allow_redirects=False) as r:
        assert r.status == 303


async def test_no_default_password(tmp_path, box, browser):
    box.store.db.execute("DELETE FROM meta")
    assert "set-password" in await browser.get("/login")
    token = browser.http.cookie_jar.filter_cookies(URL(box.url))["dnsallow-login"].value
    for guess in ("", "admin", "password"):
        await browser.post("/login", token=token, password=guess)
        assert browser.status == 403


async def test_login_is_rate_limited(box, browser):
    codes = []
    for _ in range(7):
        await browser.login("wrong-password-value")
        codes.append(browser.status)
    assert codes[:5] == [401] * 5 and codes[5:] == [429] * 2
    await browser.login()
    assert browser.status == 429


async def test_csrf_and_host_defences(box, browser):
    await browser.login()
    form = {"name": "www.example.com", "action": "allow"}
    good = await browser.csrf("/rules")
    for token, headers in [("", {}), ("wrong", {}), (good, {"Origin": "http://evil.example"}), (good, {"Origin": "null"}),
                           (good, {"Sec-Fetch-Site": "cross-site"}), (good, {"Host": "evil.example"})]:
        await browser.post("/rules/add", token=token, headers=headers, **form)
        assert browser.status == 403
    await browser.get("/", headers={"Host": "rebound.example"})
    assert browser.status == 403
    assert box.store.one("SELECT count(*) FROM rules")[0] == 0
    await browser.post("/rules/add", token=good, headers={"Origin": box.url, "Sec-Fetch-Site": "same-origin"}, **form)
    assert browser.status == 200 and box.store.one("SELECT count(*) FROM rules")[0] == 1


async def test_review_flow_from_query_to_allow_deny_revoke(box, browser):
    await browser.login()
    await box.ask("www.example.com")
    await box.ask("shop.example.com")
    text = await browser.get("/pending")
    assert "www.example.com" in text and "shop.example.com" in text
    assert "is allowed" not in await browser.post("/pending", one="allow:www.example.com")
    await browser.post("/pending", one="deny:shop.example.com")
    assert (await box.ask("www.example.com")).rcode() == 0
    assert (await box.ask("shop.example.com")).rcode() == 5
    text = await browser.post("/pending", one="allow:shop.example.com")
    assert "explicit deny" in text
    rule = box.store.one("SELECT id FROM rules WHERE action='allow'")[0]
    text = await browser.post("/rules/revoke", page="/rules", id=str(rule))
    assert "Revoked the allow rule" in text
    assert (await box.ask("www.example.com")).rcode() == 5
    history = await browser.get("/history")
    assert "Revoke allow" in history and "Deny" in history


async def test_subtree_allow_needs_confirmation(box, browser):
    await browser.login()
    form = dict(page="/rules", name="example.com", action="allow", scope="subtree")
    assert "confirmation box" in await browser.post("/rules/add", **form)
    assert "everything under it is now allowed" in await browser.post("/rules/add", confirm="yes", **form)


async def test_every_page_renders_and_escapes(tmp_path):
    env = {"AI_MODE": "manual", "OPENAI_BASE_URL": "http://127.0.0.1:9/v1", "INTERNAL_SUFFIXES": "secret.example.org"}
    async with running(tmp_path, **env) as box:
        browser = Browser(box.url)
        await browser.login()
        for i in range(60):
            await box.ask(f"n{i}.example.com")
        box.store.add_rule("www.example.com", "exact", "allow", note="<script>alert(1)</script>")
        box.store.add_inventory("example.com", "subtree", "<b>x</b>")
        box.store.save_review("n1.example.com", "ok", category="phishing", confidence="low",
                              signals=["other"], rationale="<img src=x>")
        for path in ("/", "/pending", "/pending?page=2&sort=hits&q=n", "/pending?page=junk", "/rules", "/inventory",
                     "/queries", "/queries?outcome=unknown&page=999", "/history", "/diagnostics", "/transfer", "/settings",
                     "/review?name=n1.example.com", "/review?name=www.example.com", "/review?name=%3Cx%3E"):
            text = await browser.get(path)
            assert browser.status == 200, path
            for raw in ("<script>alert", "<b>x</b>", "<img src=x>"):
                assert raw not in text
        assert "No OpenAI API key" in await browser.get("/settings")
        await browser.get("/nope")
        assert browser.status == 404
        await browser.http.close()


async def test_health(box, browser):
    assert "ok" in await browser.get("/healthz")


def test_password_cli(tmp_path):
    env = {"UPSTREAM_DNS": "192.0.2.1", "DATA_DIR": str(tmp_path), "PATH": ""}

    def run(password):
        return subprocess.run([sys.executable, "-m", "dnsallow", "set-password", "--stdin"], input=password + "\n",
                              env=env, text=True, capture_output=True)
    assert run("short").returncode != 0
    result = run(PASSWORD)
    assert result.returncode == 0 and PASSWORD not in result.stdout + result.stderr


def test_password_hash():
    encoded = auth.hash_password("correct horse battery")
    assert auth.verify_password("correct horse battery", encoded)
    assert not auth.verify_password("correct horse batterz", encoded)
    with pytest.raises(ValueError):
        auth.hash_password("tooshort")

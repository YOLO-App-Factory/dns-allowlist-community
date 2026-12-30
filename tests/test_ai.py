import asyncio
import json
import logging

import pytest
from aiohttp import web
from conftest import running

from dnsallow import ai, names

KEY = "sk-synthetic-not-a-real-key"


class FakeOpenAI:
    def __init__(self):
        self.requests, self.headers = [], []
        self.status = 200
        self.body = None
        self.opinion = {"category": "benign", "confidence": "high", "risk_signals": [], "rationale": "Synthetic."}
        self.before_reply = None

    async def handler(self, request):
        self.requests.append(await request.json())
        self.headers.append(dict(request.headers))
        if self.before_reply:
            self.before_reply()
        if self.body is not None:
            return web.Response(status=self.status, text=self.body)
        return web.json_response(status=self.status, data={"status": "completed", "output": [
            {"type": "reasoning", "summary": []},
            {"type": "message", "content": [{"type": "output_text", "text": json.dumps(self.opinion)}]}]})

    async def start(self):
        app = web.Application()
        app.router.add_post("/v1/responses", self.handler)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.url = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}/v1"
        return self


@pytest.fixture
async def fake():
    f = await FakeOpenAI().start()
    yield f
    await f.runner.cleanup()


def env(fake, mode="manual", **extra):
    return {"AI_MODE": mode, "OPENAI_API_KEY": KEY, "OPENAI_MODEL": "synthetic-model",
            "OPENAI_BASE_URL": fake.url, **extra}


async def queue(box, name="www.example.com"):
    await box.ask(name)
    box.store.flush()


def action(box, name="www.example.com"):
    return box.store.policy.evaluate(name).action


async def test_default_makes_no_ai_request(tmp_path, fake):
    async with running(tmp_path, OPENAI_API_KEY=KEY, OPENAI_MODEL="m", OPENAI_BASE_URL=fake.url) as box:
        await queue(box)
        assert not box.reviewer.request("www.example.com")
        await box.reviewer.review("www.example.com")
        await asyncio.sleep(1.3)
        assert box.reviewer.task is None and fake.requests == [] and box.store.review("www.example.com") is None


async def test_request_is_domain_only_and_strict(tmp_path, fake, caplog):
    caplog.set_level(logging.DEBUG)
    async with running(tmp_path, **env(fake)) as box:
        await queue(box)
        await box.reviewer.review("www.example.com")
        sent = fake.requests[0]
        assert json.loads(sent["input"]) == {"domain": "www.example.com"}
        assert sent["store"] is False and sent["text"]["format"]["strict"] is True
        assert "tools" not in sent and "user" not in sent and "metadata" not in sent
        assert "127.0.0.1" not in json.dumps(sent)
        assert fake.headers[0]["Authorization"] == f"Bearer {KEY}"
        assert box.store.review("www.example.com")["category"] == "benign"
        assert action(box) == "unknown"  # an opinion alone never allows
        assert KEY not in caplog.text and KEY not in repr(box.cfg)


@pytest.mark.parametrize("name", ["printer", "nas.lan", "host.home.arpa", "x.corp", "wiki.secret.example.org",
                                  "1-2-3-4.example.com", "u12345678.example.com", "a1b2c3d4e5f6a7b8.example.com"])
async def test_internal_and_identifier_names_are_withheld(tmp_path, fake, name):
    async with running(tmp_path, **env(fake, INTERNAL_SUFFIXES="secret.example.org")) as box:
        await box.reviewer.review(name)
        assert fake.requests == [] and box.store.review(name)["state"] == "withheld"


BAD = [
    "not json", "[]", "{}", '{"status":"incomplete","output":[]}', '{"status":"completed","output":[]}',
    '{"status":"completed","output":[{"type":"web_search_call"}]}',
    '{"status":"completed","output":[{"type":"message","content":[{"type":"refusal","refusal":"no"}]}]}',
    '{"status":"completed","output":5}',
    '{"status":"completed","output":[{"type":"message","content":7}]}', "[" * 100_000, "x" * 300_000,
] + [json.dumps({"status": "completed", "output": [{"type": "message", "content": [
    {"type": "output_text", "text": t}]}]}) for t in (
        "yes", "[]", '{"category":"benign"}',
        '{"category":"safe","confidence":"high","risk_signals":[],"rationale":""}',
        '{"category":["benign"],"confidence":"high","risk_signals":[],"rationale":""}',
        '{"category":"benign","confidence":"high","risk_signals":[{}],"rationale":""}',
        '{"category":"benign","confidence":"high","risk_signals":[],"rationale":"","extra":1}')]


@pytest.mark.parametrize("body", BAD, ids=range(len(BAD)))
async def test_malformed_output_fails_closed(tmp_path, fake, body):
    async with running(tmp_path, **env(fake, AUTO_APPROVE="true")) as box:
        box.store.add_inventory("www.example.com", "exact", "synthetic")
        await queue(box)
        fake.body = body
        await box.reviewer.review("www.example.com")
        assert box.store.review("www.example.com")["state"] == "unavailable" and action(box) == "unknown"


async def test_http_error_missing_key_and_unreachable_are_unavailable(tmp_path, fake):
    async with running(tmp_path / "a", **env(fake, AUTO_APPROVE="true")) as box:
        fake.status = 500
        await box.reviewer.review("www.example.com")
        assert "HTTP 500" in box.store.review("www.example.com")["detail"]
    async with running(tmp_path / "b", **{**env(fake), "OPENAI_API_KEY": ""}) as box:
        await box.reviewer.review("www.example.com")
        assert "key" in box.store.review("www.example.com")["detail"] and len(fake.requests) == 1
    async with running(tmp_path / "c", **{**env(fake), "OPENAI_BASE_URL": "http://127.0.0.1:9"}) as box:
        await box.reviewer.review("www.example.com")
        assert box.store.review("www.example.com")["state"] == "unavailable"


async def test_hourly_cap(tmp_path, fake):
    async with running(tmp_path, **env(fake, AI_MAX_PER_HOUR="1")) as box:
        await box.reviewer.review("a.example.com")
        await box.reviewer.review("b.example.com")
        assert len(fake.requests) == 1 and "limit" in box.store.review("b.example.com")["detail"]


async def test_background_auto_approval_with_inventory_and_revocation(tmp_path, fake):
    async with running(tmp_path, **env(fake, "background", AUTO_APPROVE="true")) as box:
        box.store.add_inventory("example.com", "subtree", "synthetic")
        await queue(box)
        await queue(box, "www.example.org")  # benign opinion, but not in the inventory
        for _ in range(50):
            await asyncio.sleep(0.1)
            if box.store.review("www.example.com") and box.store.review("www.example.org"):
                break
        rule = box.store.one("SELECT * FROM rules")
        assert (rule["name"], rule["scope"], rule["source"]) == ("www.example.com", "exact", "auto")
        assert action(box, "www.example.org") == "unknown"
        # A person's revoke is final: the name is never approved automatically again.
        box.store.revoke_rule(rule["id"])
        await queue(box)
        await box.reviewer.review("www.example.com")
        assert action(box) == "unknown"


@pytest.mark.parametrize("change", [
    {"category": "unknown"}, {"category": "other_risk"}, {"category": "phishing"}, {"category": "malware"},
    {"category": "predatory_shopping"}, {"confidence": "medium"}, {"risk_signals": ["lookalike_brand"]}])
async def test_ambiguous_or_risky_opinion_stays_in_review(tmp_path, fake, change):
    async with running(tmp_path, **env(fake, AUTO_APPROVE="true")) as box:
        box.store.add_inventory("example.com", "subtree", "synthetic")
        await queue(box)
        fake.opinion.update(change)
        await box.reviewer.review("www.example.com")
        assert action(box) == "unknown"  # neither allowed nor denied
        assert box.store.one("SELECT count(*) FROM pending")[0] == 1


async def test_ordinary_shopping_is_not_penalised_and_inventory_removal_revokes(tmp_path, fake):
    async with running(tmp_path, **env(fake, AUTO_APPROVE="true")) as box:
        box.store.add_inventory("shop.example.com", "exact", "synthetic")
        await queue(box, "shop.example.com")
        fake.opinion["category"] = "ordinary_shopping"
        await box.reviewer.review("shop.example.com")
        assert action(box, "shop.example.com") == "allow"
        box.store.remove_inventory(1)
        assert action(box, "shop.example.com") == "unknown"


async def test_deny_during_or_before_review_wins(tmp_path, fake):
    async with running(tmp_path, **env(fake, AUTO_APPROVE="true")) as box:
        box.store.add_inventory("example.com", "subtree", "synthetic")
        await queue(box)
        fake.before_reply = lambda: box.store.add_rule("www.example.com", "exact", "deny")
        await box.reviewer.review("www.example.com")
        assert action(box) == "deny"
        fake.before_reply = None
        box.store.add_rule("example.com", "exact", "deny")  # deny on a parent is a signal too
        await queue(box, "shop.example.com")
        await box.reviewer.review("shop.example.com")
        assert action(box, "shop.example.com") == "unknown"


def test_operator_input_validation():
    assert names.parse(" WWW.Example.com. ") == "www.example.com"
    for bad in ("", "https://example.com", "*.example.com", "exämple.com", "a..b", "192.0.2.1", "-a.com", "a b.com"):
        with pytest.raises(names.InvalidName):
            names.parse(bad)
    assert ai.CATEGORIES.index("malware") != ai.CATEGORIES.index("predatory_shopping")

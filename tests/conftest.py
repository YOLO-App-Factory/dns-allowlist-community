import socket
from contextlib import asynccontextmanager
from types import SimpleNamespace

import aiohttp
import dns.asyncquery
import dns.message
import pytest
from aiohttp import web
from mock_upstream import Upstream

from dnsallow import auth, config
from dnsallow.ai import Reviewer
from dnsallow.dnsserver import DnsService
from dnsallow.store import Store
from dnsallow.web import Admin

PASSWORD = "synthetic-test-password"
HASH = auth.hash_password(PASSWORD)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@asynccontextmanager
async def running(tmp_path, **env):
    """The whole appliance on real sockets, with a synthetic upstream."""
    upstream = await Upstream().start()
    cfg = config.load({"UPSTREAM_DNS": f"127.0.0.1:{upstream.port}", "DNS_PORT": str(free_port()),
                       "ADMIN_PORT": str(free_port()), "DATA_DIR": str(tmp_path), **env})
    store = Store(cfg)
    if store.password_hash() is None:
        store.set_password_hash(HASH)
    service, reviewer = DnsService(cfg, store), Reviewer(cfg, store)
    await service.start()
    reviewer.start()
    runner = web.AppRunner(Admin(cfg, store, service, reviewer).app(), access_log=None)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", cfg.admin_port).start()

    async def ask(name, qtype="A", tcp=False, **kw):
        query = dns.message.make_query(name, qtype, **kw)
        call = dns.asyncquery.tcp if tcp else dns.asyncquery.udp
        return await call(query, "127.0.0.1", timeout=5, port=cfg.dns_port)

    try:
        yield SimpleNamespace(cfg=cfg, store=store, dns=service, reviewer=reviewer, upstream=upstream, ask=ask,
                              url=f"http://127.0.0.1:{cfg.admin_port}")
    finally:
        await reviewer.stop()
        await service.stop()
        await runner.cleanup()
        store.close()
        upstream.stop()


@pytest.fixture
async def box(tmp_path):
    async with running(tmp_path) as b:
        yield b


class Browser:
    """Minimal form-aware HTTP client."""

    def __init__(self, url):
        self.url = url
        self.http = aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True))

    async def get(self, path, **kw):
        async with self.http.get(self.url + path, **kw) as r:
            self.status, self.headers, self.text = r.status, r.headers, await r.text()
        return self.text

    async def csrf(self, path):
        import re
        return re.search(r'name="csrf" value="([^"]+)"', await self.get(path)).group(1)

    async def post(self, path, page="/pending", token=None, headers=None, **data):
        token = await self.csrf(page) if token is None else token
        async with self.http.post(self.url + path, data={"csrf": token, **data}, headers=headers) as r:
            self.status, self.headers, self.text = r.status, r.headers, await r.text()
        return self.text

    async def login(self, password=PASSWORD):
        return await self.post("/login", page="/login", password=password)


@pytest.fixture
async def browser(box):
    b = Browser(box.url)
    yield b
    await b.http.close()

"""Server-rendered admin dashboard."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import logging
import re
import secrets
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import jinja2
from aiohttp import web

from . import __version__, ai, auth, blocklist, config, names, transfer
from .config import LAN_NETWORKS, UpstreamError
from .dnsserver import UPSTREAM_DEADLINE
from .limits import Buckets, client_key
from .store import BUILTIN_DENY, PolicyError

log = logging.getLogger("dnsallow.web")
HERE = Path(__file__).parent
PAGE = 50
PORTAL = "/request-access"
SESSION = web.RequestKey("session", object)
SERIES = (("allowed", "Allowed", ("allowed",)), ("unknown", "Refused, needs review", ("unknown",)),
          ("denied", "Denied or blocked", ("denied", "blocked")),
          ("forwarded", "Forwarded", ("forwarded",)),
          ("would-block", "Forwarded, would refuse", ("would-block",)))
OUTCOMES = {"allowed": "Allowed", "unknown": "Refused, needs review", "forwarded": "Forwarded",
            "would-block": "Forwarded, would refuse", "denied": "Denied", "blocked": "Blocked", "error": "Error"}
CATEGORY = {"benign": "Benign", "ordinary_shopping": "Ordinary shopping", "predatory_shopping": "Predatory shopping",
            "malware": "Malware", "phishing": "Phishing", "other_risk": "Other risk", "unknown": "Unknown"}
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; "
                               "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # Not "no-referrer": that would make browsers send "Origin: null" on our own forms.
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def _ago(ts):
    if not ts:
        return "never"
    seconds = max(0, int(time.time() - ts))
    for size, unit in ((86400, "d"), (3600, "h"), (60, "min")):
        if seconds >= size:
            return f"{seconds // size} {unit} ago"
    return "just now"


def _stamp(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))


def chart(rows, now):
    """Geometry for the 24-hour stacked bars (SVG attributes only; the CSP forbids inline styles)."""
    end = now // 3600 * 3600
    hours = [end - 3600 * i for i in range(23, -1, -1)]
    counts = {(r["hour"], r["outcome"]): r["count"] for r in rows}
    data = [{"hour": h, "label": time.strftime("%H:%M", time.gmtime(h)),
             "values": {k: sum(counts.get((h, o), 0) for o in outs) for k, _, outs in SERIES}} for h in hours]
    peak = max(sum(d["values"].values()) for d in data)
    top = next(s for m in range(12) for s in (4 * 10**m, 8 * 10**m, 20 * 10**m) if s >= peak)
    plot, base = 160, 172
    for i, d in enumerate(data):
        d["x"], y, d["bars"] = 52 + i * 37, base, []
        for k, _, _ in SERIES:
            if value := d["values"][k]:
                height = max(3, value / top * plot)
                d["bars"].append({"key": k, "y": round(y - height, 1), "h": round(max(1, height - 2), 1)})
                y -= height
        d["tip"] = " · ".join(f"{label}: {d['values'][k]}" for k, label, _ in SERIES)
    ticks = [{"y": base - plot * f / 4, "label": f"{top * f // 4:,}"} for f in range(0, 5, 2)]
    return {"data": data, "ticks": ticks, "total": sum(sum(d["values"].values()) for d in data)}


class Admin:
    def __init__(self, cfg, store, dns, reviewer):
        self.cfg, self.store, self.dns, self.reviewer = cfg, store, dns, reviewer
        self.logins = Buckets(1 / 30, 5, max_keys=1024)
        self.requesters = Buckets(1 / 30, 10, max_keys=1024)
        self.all_requests = Buckets(1 / 2, 60)
        self.hashing = asyncio.Semaphore(1)
        self.flashes: dict[str, tuple[str, str]] = {}
        self.previews: dict[str, tuple[float, str, dict]] = {}
        self.cookie = "__Host-dnsallow" if cfg.cookie_secure else "dnsallow"
        self.env = jinja2.Environment(loader=jinja2.FileSystemLoader(HERE / "templates"), autoescape=True,
                                      undefined=jinja2.StrictUndefined, trim_blocks=True, lstrip_blocks=True)
        self.env.filters.update(ago=_ago, stamp=_stamp, category=lambda c: CATEGORY.get(c, c),
                                resolver=lambda pair: config.format_upstream(*pair),
                                ms=lambda value: "—" if value is None else f"{value:.1f}")
        self.env.globals.update(version=__version__, cfg=cfg, outcomes=OUTCOMES)

    def app(self) -> web.Application:
        app = web.Application(middlewares=[self.guard], client_max_size=transfer.MAX_BYTES + 64 * 1024)
        get, post = app.router.add_get, app.router.add_post
        get("/healthz", self.healthz)
        get("/static/{name}", self.static)
        get("/login", self.login_page)
        post("/login", self.login)
        post("/logout", self.logout)
        get("/", self.overview)
        get("/pending", self.pending)
        post("/pending", self.decide)
        get("/review", self.detail)
        get("/rules", self.rules)
        post("/rules/add", self.rule_add)
        post("/rules/revoke", self.rule_revoke)
        get("/inventory", self.inventory)
        post("/inventory/add", self.inventory_add)
        post("/inventory/remove", self.inventory_remove)
        get("/queries", self.queries)
        get("/history", self.history)
        get("/diagnostics", self.diagnostics)
        post("/diagnostics/cache", self.cache_clear)
        get("/transfer", self.transfer_page)
        get("/transfer/export", self.transfer_export)
        post("/transfer/preview", self.transfer_preview)
        post("/transfer/apply", self.transfer_apply)
        get("/settings", self.settings)
        post("/learning", self.learning)
        post("/mode", self.mode)
        post("/blocklist/import", self.blocklist_import)
        post("/blocklist/clear", self.blocklist_clear)
        post("/blocklist/revoke", self.blocklist_revoke)
        post("/upstreams", self.upstreams_save)
        post("/upstreams/reset", self.upstreams_reset)
        if self.cfg.request_portal:
            get(PORTAL, self.portal_page)
            post(PORTAL, self.portal_submit)
        return app

    # -- request guard ---------------------------------------------------------
    @web.middleware
    async def guard(self, request, handler):
        try:
            response = await self._guarded(request, handler)
        except web.HTTPException as exc:
            response = web.Response(status=exc.status, headers={"Location": exc.headers.get("Location", "/")})
            if exc.status >= 400:
                response = web.Response(status=exc.status, text=self.env.get_template("error.html").render(
                    status=exc.status, message=exc.text if exc.status == 403 else exc.reason,
                    portal=PORTAL if self.is_portal(request) else ""),
                    content_type="text/html")
        except Exception as exc:
            log.error("admin request failed: %s", type(exc).__name__)  # never log request data
            response = web.Response(status=500, text="Internal error")
        response.headers.update(HEADERS)
        if not request.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    async def _guarded(self, request, handler):
        # Host allowlist defeats DNS rebinding against the dashboard.
        try:
            host = urlsplit("//" + request.headers.get("Host", "")).hostname or ""
        except ValueError:
            host = ""
        if host.lower() not in self.cfg.admin_hosts:
            raise web.HTTPForbidden(text="This hostname is not listed in ADMIN_HOSTS.")
        portal = self.is_portal(request)
        if portal and self.lan_client(request) is None:
            raise web.HTTPForbidden(text="This page is available only on the local network.")
        request[SESSION] = auth.load_session(self.store, request.cookies.get(self.cookie, ""))
        public = portal or request.path in ("/healthz", "/login") or request.path.startswith("/static/")
        if request.method not in ("GET", "HEAD"):
            await self._csrf(request, public)
        if request[SESSION] is None and not public:
            raise web.HTTPSeeOther("/login")
        return await handler(request)

    async def _csrf(self, request, public):
        origin = request.headers.get("Origin")
        if origin is not None:
            parts = urlsplit(origin)
            scheme = "https" if self.cfg.cookie_secure else "http"
            if parts.scheme != scheme or parts.netloc.lower() != request.headers["Host"].lower():
                raise web.HTTPForbidden(text="Cross-origin request refused.")
        if request.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin":
            raise web.HTTPForbidden(text="Cross-site request refused.")
        form = await request.post()
        session = request[SESSION]
        if session is None and not public:
            raise web.HTTPSeeOther("/login")
        cookie = self.cookie + ("-request" if self.is_portal(request) else "-login")
        expected = session["csrf"] if session and not public else request.cookies.get(cookie, "")
        supplied = form.get("csrf", "")
        if not expected or not isinstance(supplied, str) or not hmac.compare_digest(
                expected.encode(), supplied.encode()):
            raise web.HTTPForbidden(text="The form expired. Go back, reload the page and try again.")

    def is_portal(self, request):
        return self.cfg.request_portal and request.path == PORTAL

    def lan_client(self, request):
        """Rate-limit key of a LAN client, or None. X-Forwarded-For can only take access away, never grant it."""
        chain = [request.remote or ""]
        for header in request.headers.getall("X-Forwarded-For", []):
            chain += header.split(",")
        try:
            addresses = [ipaddress.ip_address(part.strip()) for part in chain]
        except ValueError:
            return None
        addresses = [getattr(a, "ipv4_mapped", None) or a for a in addresses]
        for networks in (LAN_NETWORKS, self.cfg.allowed_clients):
            if not all(any(a in net for net in networks) for a in addresses):
                return None
        return client_key(addresses[0])

    # -- helpers ------------------------------------------------------------------
    def set_cookie(self, response, name, value, max_age):
        response.set_cookie(name, value, max_age=max_age, path="/", httponly=True, samesite="Strict",
                            secure=self.cfg.cookie_secure)

    def render(self, request, template, status=200, **ctx):
        session = request[SESSION]
        flash = self.flashes.pop(session["token_hash"], None) if session else None
        ctx.update(path=request.path, csrf=session["csrf"] if session else "", flash=flash,
                   pending_total=self.store.one("SELECT count(*) FROM pending")[0] if session else 0,
                   ai_problem=self.reviewer.problem, learning=self.store.learning,
                   blocklist=self.store.blocklist, dns_mode=self.store.dns_mode)
        return web.Response(status=status, text=self.env.get_template(template).render(ctx), content_type="text/html")

    def done(self, request, message, to, kind="good"):
        if len(self.flashes) > 100:
            self.flashes.clear()
        self.flashes[request[SESSION]["token_hash"]] = (kind, message)
        raise web.HTTPSeeOther(to)

    def flush(self):
        try:
            self.store.flush()
        except Exception as exc:
            log.error("flush failed: %s", type(exc).__name__)

    @staticmethod
    def paging(request, total):
        try:
            page = max(1, int(request.query.get("page", "1")))
        except ValueError:
            page = 1
        pages = max(1, -(-total // PAGE))
        page = min(page, pages)
        query = {k: v for k, v in request.query.items() if k != "page"}

        def link(n):
            return "?" + urlencode({**query, "page": n})
        return {"page": page, "pages": pages, "total": total, "offset": (page - 1) * PAGE,
                "prev": link(page - 1) if page > 1 else "", "next": link(page + 1) if page < pages else ""}

    @staticmethod
    def rule_id(form):
        try:
            return int(form.get("id", ""))
        except ValueError:
            raise PolicyError("Unknown entry.") from None

    # -- public ----------------------------------------------------------------------
    async def healthz(self, request):
        healthy = not self.store.write_failed and self.dns.udp is not None and not self.dns.udp.is_closing()
        return web.json_response({"status": "ok" if healthy else "degraded"}, status=200 if healthy else 503)

    async def static(self, request):
        name = request.match_info["name"]
        if name not in ("app.css", "app.js", "icon.svg"):
            raise web.HTTPNotFound()
        return web.FileResponse(HERE / "static" / name, headers={"Cache-Control": "no-cache"})

    async def login_page(self, request, error="", status=200):
        if request[SESSION]:
            raise web.HTTPSeeOther("/")
        token = secrets.token_urlsafe(32)
        response = web.Response(status=status, content_type="text/html", text=self.env.get_template("login.html").render(
            csrf=token, error=error, configured=self.store.password_hash() is not None))
        self.set_cookie(response, self.cookie + "-login", token, 3600)
        return response

    async def login(self, request):
        encoded = self.store.password_hash()
        if encoded is None:
            return await self.login_page(request, "No password has been set yet.", 403)
        if not self.logins.take(request.remote or ""):
            return await self.login_page(request, "Too many attempts. Wait 30 seconds and try again.", 429)
        password = (await request.post()).get("password", "")
        async with self.hashing:
            valid = isinstance(password, str) and await asyncio.to_thread(auth.verify_password, password, encoded)
        # The password may have been changed on the console while we were hashing.
        if not valid or self.store.password_hash() != encoded:
            self.store.audit("anonymous", "sign-in failed")
            request[SESSION] = None
            return await self.login_page(request, "That password is not correct.", 401)
        self.store.audit("admin", "sign-in")
        response = web.Response(status=303, headers={"Location": "/"})
        self.set_cookie(response, self.cookie, auth.create_session(self.store), auth.SESSION_MAX)
        response.del_cookie(self.cookie + "-login", path="/", secure=self.cfg.cookie_secure,
                            httponly=True, samesite="Strict")
        return response

    async def logout(self, request):
        auth.end_session(self.store, request.cookies.get(self.cookie, ""))
        response = web.Response(status=303, headers={"Location": "/login"})
        response.del_cookie(self.cookie, path="/", secure=self.cfg.cookie_secure, httponly=True, samesite="Strict")
        return response

    # -- request portal: no account, never decides anything --------------------------------
    async def portal_page(self, request, kind="", message="", name="", status=200):
        token = request.cookies.get(self.cookie + "-request", "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):  # kept while valid, so several open tabs all work
            token = secrets.token_urlsafe(32)
        response = web.Response(status=status, content_type="text/html", text=self.env.get_template("request.html").render(
            csrf=token, kind=kind, message=message, name=name, action=PORTAL,
            learning=bool(self.store and self.store.learning)))
        self.set_cookie(response, self.cookie + "-request", token, 86400)
        return response

    async def portal_submit(self, request):
        if not (self.requesters.take(self.lan_client(request)) and self.all_requests.take()):
            return await self.portal_page(request, "critical", "Too many requests. Wait a minute and try again.", status=429)
        raw = (await request.post()).get("name", "")
        raw = raw if isinstance(raw, str) else ""
        try:
            name = names.parse_public(raw, self.cfg.internal_suffixes)
        except names.InvalidName as exc:
            return await self.portal_page(request, "critical", str(exc), raw[:253], 400)
        try:
            result = self.store.request_access(name)
        except sqlite3.Error as exc:
            log.error("access request could not be saved: %s", type(exc).__name__)
            return await self.portal_page(request, "critical", "The request could not be saved. Try again later.", name, 503)
        if result == "full":
            return await self.portal_page(request, "critical", "Too many requests are already waiting, so this one was "
                                          "not saved. Tell your administrator.", name, 503)
        kind, message = {
            "queued": ("good", f"Your request for {name} is waiting for an administrator. Nothing changes until they decide."),
            "allowed": ("good", f"{name} is already allowed. If a site still fails, it may need another domain as well."
                        if not self.store.learning else
                        f"{name} is allowed. If a site still fails, it may need another domain as well."),
            "denied": ("warning", f"{name} was already blocked by policy. No request was added. "
                                  "Talk to your administrator if you need it."),
        }[result]
        return await self.portal_page(request, kind, message)

    # -- pages --------------------------------------------------------------------------
    async def overview(self, request):
        self.flush()
        now = int(time.time())
        rows = self.store.all("SELECT * FROM stats WHERE hour>?", now // 3600 * 3600 - 24 * 3600)
        totals = {}
        for row in rows:
            totals[row["outcome"]] = totals.get(row["outcome"], 0) + row["count"]
        return self.render(
            request, "overview.html", chart=chart(rows, now), series=SERIES, totals=totals, dns=self.dns,
            latency=self.dns.metrics.snapshot(),
            rules={r["action"]: r["n"] for r in self.store.all("SELECT action, count(*) n FROM rules GROUP BY action")},
            imported=self.store.one("SELECT count(*) FROM imported_blocks")[0],
            store=self.store, requested=self.store.one("SELECT count(*) FROM pending WHERE requests>0")[0],
            waiting=self.store.all("SELECT * FROM pending ORDER BY hits DESC, last_seen DESC LIMIT 6"),
            recent=self.store.all("SELECT * FROM audit WHERE name<>'' ORDER BY id DESC LIMIT 6"))

    async def pending(self, request):
        self.flush()
        q = request.query.get("q", "").strip().lower()[:253]
        sort = "hits" if request.query.get("sort") == "hits" else "recent"
        show = "requested" if request.query.get("show") == "requested" else ""
        where = "(?='' OR instr(name,?)>0) AND (?='' OR requests>0)"
        paging = self.paging(request, self.store.one(f"SELECT count(*) FROM pending WHERE {where}", q, q, show)[0])
        order = "hits DESC, last_seen DESC" if sort == "hits" else "last_seen DESC, name"
        rows = self.store.all(f"SELECT * FROM pending WHERE {where} ORDER BY {order} LIMIT ? OFFSET ?",
                              q, q, show, PAGE, paging["offset"])
        items = [{**dict(r), "review": self.store.review(r["name"]), "signals": names.lexical_signals(r["name"]),
                  "trusted": self.store.inventory_match(r["name"]), "queued": r["name"] in self.reviewer.queue}
                 for r in rows]
        return self.render(request, "pending.html", items=items, q=q, sort=sort, show=show, paging=paging)

    async def decide(self, request):
        form = await request.post()
        action = form.get("action", "")
        chosen = list(dict.fromkeys(form.getall("name", [])))[:PAGE]
        if single := form.get("one"):  # per-row buttons carry "action:name"
            action, _, one = single.partition(":")
            chosen = [one]
        if action not in ("allow", "deny", "dismiss", "ai"):
            self.done(request, "Unknown action.", "/pending", "critical")
        self.flush()
        count, errors = 0, []
        for raw in chosen:
            try:
                name = names.parse(raw)
                if action == "dismiss":
                    self.store.dismiss(name)
                elif action == "ai":
                    if self.store.one("SELECT 1 FROM pending WHERE name=?", name) is None:
                        raise PolicyError(f"{name} is not waiting for review.")
                    if not self.reviewer.request(name):
                        raise PolicyError(self.reviewer.problem or "The review queue is full.")
                else:
                    self.store.add_rule(name, "exact", action)
                count += 1
            except (names.InvalidName, PolicyError) as exc:
                errors.append(str(exc))
        verb = {"allow": "Allowed", "deny": "Denied", "dismiss": "Dismissed", "ai": "AI review requested for"}[action]
        if errors:
            self.done(request, f"{verb} {count}. {len(errors)} failed: {errors[0]}", "/pending", "critical")
        if not count:
            self.done(request, "Select at least one domain first.", "/pending", "warning")
        self.done(request, f"{verb} {chosen[0] if count == 1 else f'{count} domains'}.", "/pending")

    async def detail(self, request):
        self.flush()
        try:
            name = names.parse(request.query.get("name", ""))
        except names.InvalidName as exc:
            self.done(request, str(exc), "/pending", "critical")
        verdict = self.store.verdict(name)
        allow_rule = (self.store.one("SELECT * FROM rules WHERE name=? AND scope=? AND action='allow'",
                                     verdict.rule, verdict.scope) if verdict.action == "allow" else None)
        imported = (self.store.one("SELECT * FROM imported_blocks WHERE name=? AND scope=?",
                                   verdict.rule, verdict.scope) if verdict.source == "imported" else None)
        return self.render(
            request, "review.html", name=name, verdict=verdict, allow_rule=allow_rule, imported=imported,
            item=self.store.one("SELECT * FROM pending WHERE name=?", name), review=self.store.review(name),
            signals=names.lexical_signals(name), trusted=self.store.inventory_match(name),
            queued=name in self.reviewer.queue, blockers=ai.approval_blockers(self.cfg, self.store, name),
            withheld=names.is_internal(name, self.cfg.internal_suffixes) or names.looks_like_identifier(name),
            parents=[p for p in names.ancestors(name) if "." in p],
            log=self.store.all("SELECT * FROM query_log WHERE name=? ORDER BY id DESC LIMIT 10", name),
            audit=self.store.all("SELECT * FROM audit WHERE name=? ORDER BY id DESC LIMIT 10", name))

    async def rules(self, request):
        q = request.query.get("q", "").strip().lower()[:253]
        action = request.query.get("action", "")
        source = "imported" if request.query.get("source") == "imported" or action == "imported" else ""
        if source:
            where = "?='' OR instr(name,?)>0"
            paging = self.paging(request, self.store.one(
                f"SELECT count(*) FROM imported_blocks WHERE {where}", q, q)[0])
            rows = self.store.all(f"SELECT * FROM imported_blocks WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                                  q, q, PAGE, paging["offset"])
            return self.render(request, "rules.html", rows=rows, q=q, action="imported", source=source,
                               paging=paging, shadowed=set(), builtin=BUILTIN_DENY, imported_view=True)
        where = "(?='' OR instr(name,?)>0) AND (?='' OR action=?)"
        paging = self.paging(request, self.store.one(f"SELECT count(*) FROM rules WHERE {where}", q, q, action, action)[0])
        rows = self.store.all(f"SELECT * FROM rules WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                              q, q, action, action, PAGE, paging["offset"])
        shadowed = {r["id"] for r in rows
                    if r["action"] == "allow" and self.store.verdict(r["name"]).action == "deny"}
        return self.render(request, "rules.html", rows=rows, q=q, action=action, source="", paging=paging,
                           shadowed=shadowed, builtin=BUILTIN_DENY, imported_view=False,
                           imported_total=self.store.one("SELECT count(*) FROM imported_blocks")[0])

    async def rule_add(self, request):
        form = await request.post()
        try:
            name = names.parse(form.get("name", ""))
            action, scope = form.get("action", ""), form.get("scope", "exact")
            if action == "allow" and scope == "subtree" and form.get("confirm") != "yes":
                raise PolicyError("Tick the confirmation box to allow every name under a domain.")
            self.flush()
            added = self.store.add_rule(name, scope, action, note=form.get("note", "").strip())
        except (names.InvalidName, PolicyError) as exc:
            self.done(request, str(exc), "/rules", "critical")
        what = name + (" and everything under it" if scope == "subtree" else "")
        verb = "allowed" if action == "allow" else "denied"
        self.done(request, f"{what} is {'now' if added else 'already'} {verb}.", "/rules")

    async def rule_revoke(self, request):
        form = await request.post()
        try:
            row = self.store.revoke_rule(self.rule_id(form))
        except PolicyError as exc:
            self.done(request, str(exc), "/rules", "critical")
        state = self.store.verdict(row["name"])
        after = {"allow": f"It is still allowed by {state.rule} ({state.scope}).",
                 "deny": f"It is still denied by {state.rule} ({state.scope}).",
                 "unknown": ("Learning mode forwards new queries. Eligible public names become exact-name allows; unsuccessful lookups are logged." if self.store.learning
                             else "Blocklist mode resolves new queries unless a deny matches." if self.store.blocklist
                             else "New queries are refused and queued for review.")}[state.action]
        self.done(request, f"Revoked the {row['action']} rule for {row['name']}. {after} "
                           "Devices may keep a cached answer for a while.", "/rules")

    async def inventory(self, request):
        paging = self.paging(request, self.store.one("SELECT count(*) FROM inventory")[0])
        return self.render(request, "inventory.html", paging=paging, rows=self.store.all(
            "SELECT * FROM inventory ORDER BY name LIMIT ? OFFSET ?", PAGE, paging["offset"]))

    async def inventory_add(self, request):
        form = await request.post()
        try:
            name = names.parse(form.get("name", ""))
            self.store.add_inventory(name, form.get("scope", "exact"), form.get("label", "").strip())
        except (names.InvalidName, PolicyError) as exc:
            self.done(request, str(exc), "/inventory", "critical")
        self.flush()
        approved = sum(self.reviewer.try_auto_approve(r["name"]) for r in self.store.all("SELECT name FROM pending")
                       if names.under(r["name"], name)) if self.cfg.auto_approve else 0
        self.done(request, f"Added {name}." + (f" {approved} reviewed names were approved." if approved else ""),
                  "/inventory")

    async def inventory_remove(self, request):
        try:
            row, revoked = self.store.remove_inventory(self.rule_id(await request.post()))
        except PolicyError as exc:
            self.done(request, str(exc), "/inventory", "critical")
        extra = f" {len(revoked)} automatic approvals that relied on it were revoked." if revoked else ""
        self.done(request, f"Removed {row['name']}.{extra}", "/inventory")

    async def queries(self, request):
        self.flush()
        q = request.query.get("q", "").strip().lower()[:253]
        outcome = request.query.get("outcome", "")
        where = "(?='' OR instr(name,?)>0) AND (?='' OR outcome=?)"
        args = (q, q, outcome, outcome)
        paging = self.paging(request, self.store.one(f"SELECT count(*) FROM query_log WHERE {where}", *args)[0])
        rows = self.store.all(f"SELECT * FROM query_log WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                              *args, PAGE, paging["offset"])
        return self.render(request, "queries.html", rows=rows, q=q, outcome=outcome, paging=paging)

    async def history(self, request):
        q = request.query.get("q", "").strip().lower()[:253]
        where = "?='' OR instr(name,?)>0"
        paging = self.paging(request, self.store.one(f"SELECT count(*) FROM audit WHERE {where}", q, q)[0])
        rows = self.store.all(f"SELECT * FROM audit WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                              q, q, PAGE, paging["offset"])
        return self.render(request, "history.html", rows=rows, q=q, paging=paging)

    async def diagnostics(self, request):
        return self.render(request, "diagnostics.html", cache_entries=len(self.dns.cache))

    def _preview_stash(self, request, document):
        now = time.time()
        stale = [key for key, (created, _, _) in self.previews.items() if now - created > transfer.PREVIEW_TTL]
        for key in stale:
            self.previews.pop(key, None)
        if len(self.previews) > 32:
            self.previews.clear()
        token = secrets.token_urlsafe(24)
        self.previews[request[SESSION]["token_hash"]] = (now, token, document)
        return token

    def _preview_load(self, request, token):
        stored = self.previews.get(request[SESSION]["token_hash"])
        if stored is None:
            return None
        created, expected, document = stored
        if time.time() - created > transfer.PREVIEW_TTL:
            self.previews.pop(request[SESSION]["token_hash"], None)
            return None
        if (not isinstance(token, str) or len(token) != len(expected)
                or not hmac.compare_digest(expected.encode(), token.encode())):
            return None
        return document

    async def _transfer_bytes(self, form):
        uploaded = form.get("file")
        if uploaded is not None and not isinstance(uploaded, str) and getattr(uploaded, "file", None):
            data = uploaded.file.read(transfer.MAX_BYTES + 1)
            if data:
                return data
        pasted = form.get("document", "")
        return pasted if isinstance(pasted, str) else ""

    async def transfer_page(self, request):
        self.flush()
        preview = None
        token = request.query.get("preview", "")
        if token:
            document = self._preview_load(request, token)
            if document is None:
                self.done(request, "That import preview expired. Upload the file again.", "/transfer", "warning")
            try:
                plan = transfer.plan_merge(self.store, document)
            except transfer.TransferError as exc:
                self.done(request, str(exc), "/transfer", "critical")
            preview = {"token": token, "plan": plan, "document": document,
                       "subtree_allows": sum(1 for item in plan.items
                                             if item.kind == "rules" and item.status == "add"
                                             and item.payload["action"] == "allow"
                                             and item.payload["scope"] == "subtree")}
        return self.render(request, "transfer.html", preview=preview, store=self.store,
                           import_limit=blocklist.IMPORT_MAX_ENTRIES, max_bytes=transfer.MAX_BYTES,
                           max_rules=transfer.MAX_RULES)

    async def transfer_export(self, request):
        try:
            include = transfer.parse_include(request.query)
            document = transfer.export_document(self.store, include)
        except transfer.TransferError as exc:
            self.done(request, str(exc), "/transfer", "critical")
        body = transfer.dumps(document)
        counts = ", ".join(f"{len(document[section])} {section}" for section in include)
        self.store.audit("admin", "policy export", detail=counts)
        return web.Response(text=body, content_type="application/json", charset="utf-8",
                            headers={"Content-Disposition": 'attachment; filename="dnsallow-policy.json"'})

    async def transfer_preview(self, request):
        form = await request.post()
        try:
            document = transfer.parse_document(await self._transfer_bytes(form),
                                               max_pending=self.cfg.max_pending)
            transfer.plan_merge(self.store, document)
        except transfer.TransferError as exc:
            self.done(request, str(exc), "/transfer", "critical")
        token = self._preview_stash(request, document)
        raise web.HTTPSeeOther("/transfer?preview=" + token)

    async def transfer_apply(self, request):
        form = await request.post()
        if form.get("confirm") != "yes":
            self.done(request, "Tick the confirmation box to merge the imported policy.", "/transfer", "critical")
        document = self._preview_load(request, form.get("preview", ""))
        if document is None:
            self.done(request, "That import preview expired. Upload the file again.", "/transfer", "warning")
        try:
            plan = transfer.apply_merge(self.store, document)
        except transfer.TransferError as exc:
            self.done(request, str(exc), "/transfer", "critical")
        self.previews.pop(request[SESSION]["token_hash"], None)
        added = plan.added
        message = (f"Merged {added['rules']} rules, {added['pending']} pending names and "
                   f"{added['imported']} imported blocks. Existing policy conflicts were kept.")
        if plan.learning_pending_skipped:
            message += " Learning mode has no pending approvals, so pending names in the file were skipped."
        self.done(request, message, "/transfer")

    async def cache_clear(self, request):
        removed = self.dns.clear_cache()
        self.store.audit("admin", "dns cache cleared",
                         detail=f"{removed} cached {'answer' if removed == 1 else 'answers'} removed")
        if not removed:
            self.done(request, "The appliance DNS cache was already empty. "
                      "Client and upstream caches were not cleared.", "/diagnostics")
        self.done(request, f"Cleared {removed} cached DNS {'answer' if removed == 1 else 'answers'}. "
                  "Client and upstream caches were not cleared. Rules, logs and resolver settings were kept.",
                  "/diagnostics")

    async def settings(self, request):
        env_default = config.format_upstream(self.cfg.upstream_ip, self.cfg.upstream_port)
        return self.render(request, "settings.html", dns=self.dns, calls_left=self.store.ai_calls_left(),
                           store=self.store, env_default=env_default,
                           resolver_text="\n".join(config.format_upstream(ip, port) for ip, port in self.store.upstreams),
                           deadline=int(UPSTREAM_DEADLINE),
                           imported=self.store.one("SELECT count(*) FROM imported_blocks")[0],
                           import_limit=blocklist.IMPORT_MAX_ENTRIES)

    async def upstreams_save(self, request):
        raw = (await request.post()).get("servers", "")
        try:
            servers = config.parse_upstream_list(raw if isinstance(raw, str) else "",
                                                 self.cfg.dns_listen, self.cfg.dns_port)
        except UpstreamError as exc:
            self.done(request, str(exc), "/settings", "critical")
        if self.store.set_upstreams(servers):
            self.dns.isolate_upstreams()
            listed = ", ".join(config.format_upstream(ip, port) for ip, port in servers)
            self.done(request, f"Upstream resolvers are now {listed}. Devices may keep cached answers for a while.",
                      "/settings")
        self.done(request, "Those resolvers are already in use.", "/settings")

    async def upstreams_reset(self, request):
        if self.store.reset_upstreams():
            self.dns.isolate_upstreams()
            self.done(request, "Upstream resolvers are back to the environment default. "
                               "Devices may keep cached answers for a while.", "/settings")
        self.done(request, "The environment default is already in use.", "/settings")

    async def learning(self, request):
        # The form states the wanted mode, so a stale page or a double click cannot flip it back.
        mode = (await request.post()).get("mode", "")
        if mode not in ("on", "off"):
            self.done(request, "Unknown mode.", "/settings", "critical")
        self.store.set_learning(mode == "on")
        if mode == "on":
            self.done(request, "Learning mode is now on. Saved rules are kept; queries that strict mode would refuse are forwarded and logged. "
                      "Waiting names and successful lookups of unknown public names add exact-name allows. Unsuccessful lookups are logged, not queued. That is not a safety check.",
                      "/settings", "warning")
        self.done(request, "Strict mode is now on. Saved rules, including names learned from successful lookups, apply again. "
                  "Devices may keep cached answers for a while.", "/settings")

    async def mode(self, request):
        wanted = (await request.post()).get("mode", "")
        if wanted not in ("strict", "learning", "blocklist"):
            self.done(request, "Unknown mode.", "/settings", "critical")
        self.store.set_mode(wanted)
        if wanted == "learning":
            self.done(request, "Learning mode is now on. Saved rules are kept; queries that strict mode would refuse are forwarded and logged. "
                      "Waiting names and successful lookups of unknown public names add exact-name allows. Unsuccessful lookups are logged, not queued. That is not a safety check.",
                      "/settings", "warning")
        if wanted == "blocklist":
            self.done(request, "Blocklist mode is now on. Valid unknown names resolve. Explicit denies and imported blocks still apply. "
                      "A learned allow does not override an imported block. Administrator allow rules are exceptions.",
                      "/settings", "warning")
        self.done(request, "Strict mode is now on. Names without an allow rule are refused and queued for review. "
                  "Devices may keep cached answers for a while.", "/settings")

    async def blocklist_import(self, request):
        raw = (await request.post()).get("list", "")
        try:
            entries = blocklist.parse_blocklist(raw if isinstance(raw, str) else "")
            added, present = self.store.import_blocks(entries)
        except (blocklist.BlocklistError, PolicyError) as exc:
            self.done(request, str(exc), "/settings", "critical")
        extra = f" {present} were already imported." if present else ""
        self.done(request, f"Imported {added} blocklist {'entry' if added == 1 else 'entries'}.{extra} "
                  "They are labeled Imported and stay separate from rules you add yourself.", "/rules?source=imported")

    async def blocklist_clear(self, request):
        removed = self.store.clear_imported()
        if not removed:
            self.done(request, "There are no imported entries to remove.", "/settings")
        self.done(request, f"Removed {removed} imported {'entry' if removed == 1 else 'entries'}. "
                  "Administrator rules were kept.", "/settings")

    async def blocklist_revoke(self, request):
        try:
            row = self.store.revoke_imported(self.rule_id(await request.post()))
        except PolicyError as exc:
            self.done(request, str(exc), "/rules?source=imported", "critical")
        state = self.store.verdict(row["name"])
        after = {"allow": f"It is still allowed by {state.rule} ({state.scope}).",
                 "deny": f"It is still denied by {state.rule} ({state.scope}).",
                 "unknown": ("Blocklist mode resolves the name unless another deny matches." if self.store.blocklist
                             else "Learning mode forwards new queries. Eligible public names become exact-name allows; unsuccessful lookups are logged." if self.store.learning
                             else "New queries are refused and queued for review.")}[state.action]
        self.done(request, f"Revoked the imported block for {row['name']}. {after}", "/rules?source=imported")

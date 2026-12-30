"""Command line: serve, set-password, healthcheck."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
import os
import signal
import sys
import urllib.request

from aiohttp import web

from . import auth, config
from .ai import Reviewer
from .dnsserver import DnsService
from .store import Store
from .web import Admin

log = logging.getLogger("dnsallow")


async def serve(cfg: config.Config):
    store = Store(cfg)
    dns, reviewer = DnsService(cfg, store), Reviewer(cfg, store)
    runner = web.AppRunner(Admin(cfg, store, dns, reviewer).app(), access_log=None, handle_signals=False)
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    try:
        await dns.start()
        await runner.setup()
        await web.TCPSite(runner, cfg.admin_listen, cfg.admin_port).start()
        reviewer.start()
        upstreams = ", ".join(config.format_upstream(ip, port) for ip, port in store.upstreams)
        log.info("DNS on %s:%d, dashboard on %s:%d, upstream %s, AI %s, automatic approval %s",
                 cfg.dns_listen, cfg.dns_port, cfg.admin_listen, cfg.admin_port, upstreams,
                 cfg.ai_mode, "on" if cfg.auto_approve else "off")
        if store.learning:
            log.warning("learning mode is on: observation only; saved rules are kept but not enforced; "
                        "waiting names and successful public lookups can add exact-name allows; "
                        "there are no pending approvals")
        if store.blocklist:
            log.warning("blocklist mode is on: unknown names resolve; explicit denies and imported blocks still apply")
        if store.password_hash() is None:
            log.warning("no admin password is set; run the set-password command to enable sign-in")
        ticks = 0
        while not stop.is_set():
            try:
                store.flush()
                if ticks % 60 == 0:
                    store.prune()
            except Exception as exc:
                log.error("database maintenance failed: %s", type(exc).__name__)
            ticks += 1
            try:
                await asyncio.wait_for(stop.wait(), 1)
            except TimeoutError:
                pass
    finally:
        await reviewer.stop()
        await dns.stop()
        await runner.cleanup()
        store.close()


def set_password(cfg, from_stdin: bool):
    if from_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("New admin password: ")
        if password != getpass.getpass("Repeat password: "):
            sys.exit("The passwords do not match.")
    try:
        encoded = auth.hash_password(password)
    except ValueError as exc:
        sys.exit(str(exc))
    store = Store(cfg)
    store.set_password_hash(encoded)
    store.close()
    print("Password set. Existing sessions were signed out.")


def healthcheck():
    port = os.environ.get("ADMIN_PORT") or "8053"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        ok = opener.open(f"http://127.0.0.1:{port}/healthz", timeout=3).status == 200
    except OSError:
        ok = False
    sys.exit(0 if ok else 1)


def main():
    parser = argparse.ArgumentParser(prog="dnsallow")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve", help="run the DNS service and dashboard")
    password = commands.add_parser("set-password", help="set or replace the admin password")
    password.add_argument("--stdin", action="store_true", help="read one line from standard input")
    commands.add_parser("healthcheck", help="exit 0 when the service is healthy")
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == "healthcheck":
        healthcheck()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        cfg = config.load()
    except config.ConfigError as exc:
        sys.exit(f"Configuration error: {exc}")
    if args.command == "set-password":
        set_password(cfg, args.stdin)
    else:
        asyncio.run(serve(cfg))


if __name__ == "__main__":
    main()

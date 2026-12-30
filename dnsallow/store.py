"""SQLite persistence plus the in-memory policy used on the DNS hot path."""

from __future__ import annotations

import json
import logging
import sqlite3
import time
from collections import Counter
from contextlib import contextmanager
from typing import NamedTuple

from . import blocklist, config, names
from .config import Config

log = logging.getLogger("dnsallow.store")
SCHEMA_VERSION = 6
SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE sessions(token_hash TEXT PRIMARY KEY, csrf TEXT NOT NULL,
    created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE TABLE rules(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
    scope TEXT NOT NULL CHECK(scope IN ('exact','subtree')),
    action TEXT NOT NULL CHECK(action IN ('allow','deny')),
    source TEXT NOT NULL CHECK(source IN ('manual','auto','learn')),
    note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
    UNIQUE(name, scope, action));
CREATE TABLE imported_blocks(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
    scope TEXT NOT NULL CHECK(scope IN ('exact','subtree')),
    note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
    UNIQUE(name, scope));
CREATE TABLE pending(name TEXT PRIMARY KEY, first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL, hits INTEGER NOT NULL, qtypes TEXT NOT NULL,
    via TEXT NOT NULL DEFAULT '', forwarded INTEGER NOT NULL DEFAULT 0,
    requests INTEGER NOT NULL DEFAULT 0);
CREATE INDEX pending_seen ON pending(last_seen);
CREATE TABLE ai_reviews(name TEXT PRIMARY KEY, state TEXT NOT NULL, category TEXT NOT NULL,
    confidence TEXT NOT NULL, signals TEXT NOT NULL, rationale TEXT NOT NULL,
    model TEXT NOT NULL, detail TEXT NOT NULL, attempts INTEGER NOT NULL, reviewed_at INTEGER NOT NULL);
CREATE TABLE ai_calls(ts INTEGER NOT NULL);
CREATE TABLE inventory(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, scope TEXT NOT NULL,
    label TEXT NOT NULL, created_at INTEGER NOT NULL, UNIQUE(name, scope));
CREATE TABLE auto_hold(name TEXT PRIMARY KEY, created_at INTEGER NOT NULL);
CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL,
    action TEXT NOT NULL, name TEXT NOT NULL, scope TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE query_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, name TEXT NOT NULL,
    qtype TEXT NOT NULL, outcome TEXT NOT NULL, reason TEXT NOT NULL);
CREATE TABLE stats(hour INTEGER NOT NULL, outcome TEXT NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY(hour, outcome));
"""

AUDIT_MAX_ROWS = 50_000
BUFFER_MAX = 2_000
# Discovery of Designated Resolvers would let clients upgrade past this appliance.
BUILTIN_DENY = {"resolver.arpa": "Resolver discovery (DDR) is always refused"}


class PolicyError(ValueError):
    pass


class Verdict(NamedTuple):
    action: str  # allow | deny | unknown
    rule: str = ""
    scope: str = ""
    source: str = ""


UNKNOWN = Verdict("unknown")


def _hit(name: str, exact: set, subtree: set) -> tuple[str, str] | None:
    if name in exact:
        return name, "exact"
    for parent in names.ancestors(name):
        if parent in subtree:
            return parent, "subtree"
    return None


class Policy:
    """Immutable-by-convention snapshot; explicit deny always wins outside blocklist mode."""

    def __init__(self, rows=(), imported=()):
        self.sets = {(a, s): set() for a in ("allow", "deny") for s in ("exact", "subtree")}
        self.manual_allow = {s: set() for s in ("exact", "subtree")}
        self.other_allow = {s: set() for s in ("exact", "subtree")}
        self.imported = {s: set() for s in ("exact", "subtree")}
        for row in rows:
            self.sets[row["action"], row["scope"]].add(row["name"])
            if row["action"] == "allow":
                bucket = self.manual_allow if row["source"] == "manual" else self.other_allow
                bucket[row["scope"]].add(row["name"])
        for row in imported:
            self.imported[row["scope"]].add(row["name"])

    def evaluate(self, name: str, *, blocklist: bool = False) -> Verdict:
        chain = list(names.ancestors(name))
        for parent in chain:
            if parent in BUILTIN_DENY:
                return Verdict("deny", parent, "built-in", "built-in")
        if blocklist:
            return self._blocklist(name)
        if hit := _hit(name, self.sets["deny", "exact"], self.sets["deny", "subtree"]):
            return Verdict("deny", hit[0], hit[1], "manual")
        if hit := _hit(name, self.imported["exact"], self.imported["subtree"]):
            return Verdict("deny", hit[0], hit[1], "imported")
        if hit := _hit(name, self.sets["allow", "exact"], self.sets["allow", "subtree"]):
            source = "manual" if hit[0] in self.manual_allow[hit[1]] else "learn"
            return Verdict("allow", hit[0], hit[1], source)
        return UNKNOWN

    def _blocklist(self, name: str) -> Verdict:
        """Administrator deny, then administrator allow, then imported blocks, then other allows."""
        if hit := _hit(name, self.sets["deny", "exact"], self.sets["deny", "subtree"]):
            return Verdict("deny", hit[0], hit[1], "manual")
        if hit := _hit(name, self.manual_allow["exact"], self.manual_allow["subtree"]):
            return Verdict("allow", hit[0], hit[1], "manual")
        if hit := _hit(name, self.imported["exact"], self.imported["subtree"]):
            return Verdict("deny", hit[0], hit[1], "imported")
        if hit := _hit(name, self.other_allow["exact"], self.other_allow["subtree"]):
            return Verdict("allow", hit[0], hit[1], "learn")
        return UNKNOWN

    def operator_deny(self, name: str) -> Verdict | None:
        if hit := _hit(name, self.sets["deny", "exact"], self.sets["deny", "subtree"]):
            return Verdict("deny", hit[0], hit[1], "manual")
        return None

    def deny_signal(self, name: str) -> bool:
        """Any deny on this name or on a parent, whatever its scope."""
        return self.evaluate(name).action == "deny" or any(
            parent in self.sets["deny", "exact"] or parent in self.imported["exact"]
            for parent in names.ancestors(name)
        )


def _now() -> int:
    return int(time.time())


class Store:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(cfg.db_path, isolation_level=None, timeout=5)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        with self.tx():
            version = self.one("PRAGMA user_version")[0]
            if version == 0:
                for statement in filter(str.strip, SCHEMA.split(";")):
                    self.db.execute(statement)
                self.db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            elif version in (1, 2, 3, 4, 5):
                if version == 1:  # 2 added learning mode
                    self.db.execute("ALTER TABLE pending ADD COLUMN forwarded INTEGER NOT NULL DEFAULT 0")
                if version in (1, 2):  # 3 added the request portal
                    self.db.execute("ALTER TABLE pending ADD COLUMN requests INTEGER NOT NULL DEFAULT 0")
                # 4 stores optional upstream resolvers in meta
                # 5 lets learning mode record exact-name allows with source 'learn'
                if version in (1, 2, 3, 4):
                    self._upgrade_rule_sources()
                # 6 stores imported blocklist entries separately; blocklist mode stays off
                self.db.execute(
                    """CREATE TABLE IF NOT EXISTS imported_blocks(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
                    scope TEXT NOT NULL CHECK(scope IN ('exact','subtree')),
                    note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
                    UNIQUE(name, scope))"""
                )
                self.db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            elif version != SCHEMA_VERSION:
                raise RuntimeError(f"database schema {version} is not supported by this release")
        self.policy = Policy()
        self.reload_policy()
        self._load_mode()
        self.upstream_generation = 0
        self._load_upstreams()
        self._pending: dict[str, dict] = {}
        self._log: list[tuple] = []
        self._stats: Counter = Counter()
        self._learn: dict[str, str] = {}
        self.dropped_pending = 0
        self.dropped_log = 0
        self.dropped_learn = 0
        self.write_failed = False
        if self.learning:
            try:
                self.promote_learning_pending()
            except sqlite3.Error:
                self.write_failed = True
                log.error("pending names could not be promoted while learning mode was already on")

    # -- plumbing ---------------------------------------------------------
    @contextmanager
    def tx(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")

    def all(self, sql, *args):
        return self.db.execute(sql, args).fetchall()

    def one(self, sql, *args):
        return self.db.execute(sql, args).fetchone()

    def close(self):
        try:
            self.flush()
        finally:
            self.db.close()

    def reload_policy(self):
        self.policy = Policy(self.all("SELECT name, scope, action, source FROM rules"),
                             self.all("SELECT name, scope FROM imported_blocks"))

    def verdict(self, name: str) -> Verdict:
        """Decision used on the DNS path, including blocklist-mode exceptions."""
        return self.policy.evaluate(name, blocklist=self.blocklist)

    def _load_mode(self):
        """Strict unless learning was stored as on, or blocklist was chosen later. Never inferred."""
        stored = self.one("SELECT value FROM meta WHERE key='dns_mode'")
        learning = self.one("SELECT value FROM meta WHERE key='learning'")
        mode = stored[0] if stored is not None else ""
        if mode == "blocklist":
            self.dns_mode = "blocklist"
        elif mode == "learning" or (learning is not None and learning[0] == "on" and mode != "strict"):
            self.dns_mode = "learning"
        else:
            self.dns_mode = "strict"
        self.learning = self.dns_mode == "learning"
        self.blocklist = self.dns_mode == "blocklist"

    def _audit(self, actor, action, name="", scope="", detail=""):
        self.db.execute(
            "INSERT INTO audit(ts,actor,action,name,scope,detail) VALUES(?,?,?,?,?,?)",
            (_now(), actor, action, name, scope, detail[:500]),
        )

    def audit(self, actor, action, detail=""):
        with self.tx():
            self._audit(actor, action, detail=detail)

    # -- DNS hot path: bounded buffers, flushed once per second -------------
    def record(self, name: str, qtype: str, outcome: str, reason: str = ""):
        now = _now()
        self._stats[now // 3600 * 3600, outcome] += 1
        if len(self._log) < BUFFER_MAX:
            self._log.append((now, name, qtype, outcome, reason))
        else:
            self.dropped_log += 1

    def count(self, outcome: str):
        self._stats[_now() // 3600 * 3600, outcome] += 1

    def queue_learn(self, name: str, via: str = "") -> bool:
        """Remember a name that resolved successfully in learning mode. The rule is written later."""
        if not names.can_learn(name, self.cfg.internal_suffixes):
            return False
        if self.policy.evaluate(name).action != "unknown":
            return False
        if name not in self._learn:
            if len(self._learn) >= BUFFER_MAX:
                self.dropped_learn += 1
                return False
            self._learn[name] = via
        elif via and not self._learn[name]:
            self._learn[name] = via
        return True

    def enqueue(self, name: str, qtype: str, via: str = "", forwarded: bool = False):
        """Queue a name for review. Learning mode does not keep pending approvals."""
        if self.learning:
            return
        now = _now()
        item = self._pending.get(name)
        if item is None:
            if len(self._pending) >= BUFFER_MAX:
                self.dropped_pending += 1
                return
            item = self._pending[name] = {"first": now, "hits": 0, "qtypes": set(), "via": "", "forwarded": 0}
        item["last"] = now
        item["hits"] += 1
        item["forwarded"] += forwarded
        item["qtypes"].add(qtype)
        item["via"] = via or item["via"]

    def flush(self):
        if not (self._pending or self._log or self._stats or self._learn):
            if self.learning:
                self.promote_learning_pending()
            return
        dropped = 0
        learned = False
        try:
            with self.tx():
                if not self.learning:
                    size = self.one("SELECT count(*) FROM pending")[0]
                    for name, item in self._pending.items():
                        if self.policy.evaluate(name).action != "unknown":
                            continue
                        old = self.one("SELECT qtypes FROM pending WHERE name=?", name)
                        if old:
                            types = ",".join(sorted(set(filter(None, old[0].split(","))) | item["qtypes"]))
                            self.db.execute(
                                "UPDATE pending SET last_seen=?, hits=hits+?, forwarded=forwarded+?, qtypes=?,"
                                " via=CASE WHEN ?='' THEN via ELSE ? END WHERE name=?",
                                (item["last"], item["hits"], item["forwarded"], types, item["via"], item["via"], name),
                            )
                        elif size < self.cfg.max_pending:
                            size += 1
                            self.db.execute(
                                "INSERT INTO pending(name,first_seen,last_seen,hits,qtypes,via,forwarded)"
                                " VALUES(?,?,?,?,?,?,?)",
                                (name, item["first"], item["last"], item["hits"],
                                 ",".join(sorted(item["qtypes"])), item["via"], item["forwarded"]),
                            )
                        else:
                            dropped += 1
                self.db.executemany(
                    "INSERT INTO query_log(ts,name,qtype,outcome,reason) VALUES(?,?,?,?,?)", self._log
                )
                self.db.executemany(
                    "INSERT INTO stats VALUES(?,?,?) ON CONFLICT(hour,outcome) DO UPDATE SET count=count+excluded.count",
                    [(hour, outcome, n) for (hour, outcome), n in self._stats.items()],
                )
                learned = self._persist_learned()
        except sqlite3.Error:
            self.write_failed = True  # buffers stay bounded; DNS policy keeps working from memory
            raise
        self.write_failed = False
        self.dropped_pending += dropped
        self._pending.clear()
        self._log.clear()
        self._stats.clear()
        self._learn.clear()
        if learned:
            self._policy_changed()
        if self.learning:
            self.promote_learning_pending()

    def _upgrade_rule_sources(self):
        self.db.execute(
            """CREATE TABLE rules_new(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
            scope TEXT NOT NULL CHECK(scope IN ('exact','subtree')),
            action TEXT NOT NULL CHECK(action IN ('allow','deny')),
            source TEXT NOT NULL CHECK(source IN ('manual','auto','learn')),
            note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
            UNIQUE(name, scope, action))"""
        )
        self.db.execute(
            "INSERT INTO rules_new(id,name,scope,action,source,note,created_at)"
            " SELECT id,name,scope,action,source,note,created_at FROM rules"
        )
        self.db.execute("DROP TABLE rules")
        self.db.execute("ALTER TABLE rules_new RENAME TO rules")

    def _learn_eligible(self, name: str, policy: Policy) -> bool:
        """Learned allows never replace a deny, an imported block, or another administrator rule."""
        return names.can_learn(name, self.cfg.internal_suffixes) and policy.evaluate(name).action == "unknown"

    def _add_learned_rule(self, name: str, note: str, policy: Policy | None = None) -> bool:
        if policy is None:
            policy = Policy(self.all("SELECT name, scope, action, source FROM rules"),
                            self.all("SELECT name, scope FROM imported_blocks"))
        if not self._learn_eligible(name, policy):
            return False
        inserted = self.db.execute(
            "INSERT OR IGNORE INTO rules(name,scope,action,source,note,created_at) VALUES(?,?,?,?,?,?)",
            (name, "exact", "allow", "learn", note[:300], _now()),
        ).rowcount
        if not inserted:
            return False
        self._audit("system", "allow", name, "exact", note)
        policy.sets["allow", "exact"].add(name)
        return True

    def _persist_learned(self) -> bool:
        """Insert exact-name allows for queued learning results. Administrator decisions win."""
        added = False
        policy = Policy(self.all("SELECT name, scope, action, source FROM rules"),
                        self.all("SELECT name, scope FROM imported_blocks"))
        for name, via in self._learn.items():
            note = (f"Learned alias target of {via} after a successful query in learning mode"
                    if via else "Learned from a successful query in learning mode")
            if self._add_learned_rule(name, note, policy):
                added = True
        return added

    def promote_learning_pending(self):
        """Turn waiting names into learned allows while learning is on. Ineligible names are not kept for review."""
        if not self.learning:
            return
        waiting = [row["name"] for row in self.all("SELECT name FROM pending")]
        waiting.extend(name for name in self._pending if name not in waiting)
        if not waiting and not self._pending:
            return
        note = "Learned from a waiting name because learning mode was on"
        added = False
        with self.tx():
            policy = Policy(self.all("SELECT name, scope, action, source FROM rules"),
                            self.all("SELECT name, scope FROM imported_blocks"))
            for name in waiting:
                if self._add_learned_rule(name, note, policy):
                    added = True
            self.db.execute("DELETE FROM pending")
        self._pending.clear()
        if added:
            self._policy_changed()

    # -- request portal -----------------------------------------------------
    def request_access(self, name: str) -> str:
        """Queue a name a person asked for. Returns allowed, denied, queued or full.
        Strict and blocklist never change a decision. Learning allows an eligible unknown public name.
        """
        action = self.verdict(name).action
        if action == "deny":
            return "denied"
        if action == "allow" or (self.blocklist and action == "unknown"):
            return "allowed"
        if self.learning:
            with self.tx():
                added = self._add_learned_rule(name, "Learned from a request while learning mode was on")
            if added:
                self._policy_changed()
                return "allowed"
            action = self.verdict(name).action
            if action == "deny":
                return "denied"
            if action == "allow":
                return "allowed"
            return "queued"
        now = _now()
        with self.tx():
            row = self.one("SELECT requests FROM pending WHERE name=?", name)
            # Requests have their own cap, so that they cannot crowd out names found through DNS.
            if not (row and row["requests"]) and self.one(
                    "SELECT count(*) FROM pending WHERE requests>0")[0] >= self.cfg.request_portal_max:
                return "full"
            if row is None and self.one("SELECT count(*) FROM pending")[0] >= self.cfg.max_pending:
                return "full"
            self.db.execute(
                "INSERT INTO pending(name,first_seen,last_seen,hits,qtypes,requests) VALUES(?,?,?,0,'',1)"
                " ON CONFLICT(name) DO UPDATE SET last_seen=excluded.last_seen, requests=requests+1",
                (name, now, now))
        return "queued"

    def prune(self):
        now = _now()
        with self.tx():
            run = self.db.execute
            run("DELETE FROM query_log WHERE ts<? OR id<=(SELECT coalesce(max(id),0) FROM query_log)-?",
                (now - self.cfg.log_days * 86400, self.cfg.log_max_rows))
            run("DELETE FROM pending WHERE last_seen<?", (now - self.cfg.pending_days * 86400,))
            run("DELETE FROM audit WHERE id<=(SELECT coalesce(max(id),0) FROM audit)-?", (AUDIT_MAX_ROWS,))
            run("DELETE FROM stats WHERE hour<?", (now - 30 * 86400,))
            run("DELETE FROM ai_calls WHERE ts<?", (now - 3600,))
            run("DELETE FROM ai_reviews WHERE reviewed_at<? AND name NOT IN (SELECT name FROM pending)",
                (now - 30 * 86400,))
            run("DELETE FROM sessions WHERE created_at<?", (now - 86400,))

    # -- imported blocklist ---------------------------------------------------
    def import_blocks(self, entries: list[tuple[str, str]], actor="admin") -> tuple[int, int]:
        """Insert parsed imported denies. Returns (added, already present)."""
        if not entries:
            raise blocklist.BlocklistError("No blocklist names were found.")
        existing = self.one("SELECT count(*) FROM imported_blocks")[0]
        new = [(name, scope) for name, scope in entries
               if name not in self.policy.imported[scope]]
        if existing + len(new) > blocklist.IMPORT_MAX_ENTRIES:
            raise blocklist.BlocklistError(
                f"Imported blocks are limited to {blocklist.IMPORT_MAX_ENTRIES:,} names.")
        added = 0
        now = _now()
        with self.tx():
            for name, scope in entries:
                if scope not in ("exact", "subtree"):
                    raise blocklist.BlocklistError("Unknown scope.")
                added += self.db.execute(
                    "INSERT OR IGNORE INTO imported_blocks(name,scope,note,created_at) VALUES(?,?,?,?)",
                    (name, scope, "Imported blocklist", now),
                ).rowcount
            if added:
                self._audit(actor, "blocklist import", detail=f"{added} imported entries added")
        if added:
            self._policy_changed()
        return added, len(entries) - added

    def revoke_imported(self, entry_id: int, actor="admin"):
        row = self.one("SELECT * FROM imported_blocks WHERE id=?", entry_id)
        if row is None:
            raise PolicyError("That imported entry no longer exists.")
        with self.tx():
            self.db.execute("DELETE FROM imported_blocks WHERE id=?", (entry_id,))
            self._audit(actor, "revoke imported", row["name"], row["scope"])
        self._policy_changed()
        return row

    def clear_imported(self, actor="admin") -> int:
        count = self.one("SELECT count(*) FROM imported_blocks")[0]
        if not count:
            return 0
        with self.tx():
            self.db.execute("DELETE FROM imported_blocks")
            self._audit(actor, "blocklist clear", detail=f"{count} imported entries removed")
        self._policy_changed()
        return count

    # -- decisions ----------------------------------------------------------
    def set_learning(self, on: bool, actor="admin") -> bool:
        """Persist learning or return to strict. Leaving blocklist is a separate choice."""
        if on:
            return self.set_mode("learning", actor)
        if self.learning:
            return self.set_mode("strict", actor)
        return False

    def set_mode(self, mode: str, actor="admin") -> bool:
        """Persist strict, learning or blocklist. Returns False when nothing changed."""
        if mode not in ("strict", "learning", "blocklist"):
            raise PolicyError("Unknown mode.")
        if mode == self.dns_mode:
            return False
        previous = self.dns_mode
        self.flush()
        with self.tx():
            self.db.execute("INSERT INTO meta VALUES('dns_mode',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (mode,))
            self.db.execute("INSERT INTO meta VALUES('learning',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            ("on" if mode == "learning" else "off",))
            if mode == "learning" or previous == "learning":
                self._audit(actor, f"learning mode {'on' if mode == 'learning' else 'off'}")
            if mode == "blocklist" or previous == "blocklist":
                self._audit(actor, f"blocklist mode {'on' if mode == 'blocklist' else 'off'}")
        self.dns_mode = mode
        self.learning = mode == "learning"
        self.blocklist = mode == "blocklist"
        if self.learning:
            self.promote_learning_pending()
        return True

    def _env_upstreams(self):
        return ((self.cfg.upstream_ip, self.cfg.upstream_port),)

    def _load_upstreams(self):
        self.upstreams = self._env_upstreams()
        self.upstreams_saved = False
        row = self.one("SELECT value FROM meta WHERE key='upstreams'")
        if row is None:
            return
        try:
            parsed = json.loads(row[0])
            if not isinstance(parsed, list) or not 1 <= len(parsed) <= config.MAX_UPSTREAMS:
                raise ValueError
            text = "\n".join(config.format_upstream(str(ip), int(port)) for ip, port in parsed)
            servers = config.parse_upstream_list(text, self.cfg.dns_listen, self.cfg.dns_port)
        except (TypeError, ValueError, json.JSONDecodeError, config.UpstreamError, config.ConfigError):
            log.warning("saved upstream resolvers were ignored")
            return
        self.upstreams = servers
        self.upstreams_saved = True

    def set_upstreams(self, servers, actor="admin") -> bool:
        """Persist an ordered resolver list and apply it. Returns False when nothing changed."""
        servers = tuple((ip, int(port)) for ip, port in servers)
        if servers == self.upstreams:
            return False
        encoded = json.dumps([[ip, port] for ip, port in servers])
        detail = ", ".join(config.format_upstream(ip, port) for ip, port in servers)
        with self.tx():
            self.db.execute("INSERT INTO meta VALUES('upstreams',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (encoded,))
            self._audit(actor, "upstream resolvers set", detail=detail)
        self.upstreams = servers
        self.upstreams_saved = True
        self.upstream_generation += 1
        return True

    def reset_upstreams(self, actor="admin") -> bool:
        """Drop the saved list and return to UPSTREAM_DNS. Returns False when already on the default."""
        if not self.upstreams_saved:
            return False
        with self.tx():
            self.db.execute("DELETE FROM meta WHERE key='upstreams'")
            self._audit(actor, "upstream resolvers reset")
        self.upstreams = self._env_upstreams()
        self.upstreams_saved = False
        self.upstream_generation += 1
        return True

    def add_rule(self, name, scope, action, *, source="manual", note="", actor="admin"):
        if scope not in ("exact", "subtree") or action not in ("allow", "deny"):
            raise PolicyError("Unknown rule type.")
        if action == "allow":
            if scope == "subtree" and "." not in name:
                raise PolicyError("Allowing an entire top-level domain is not supported.")
            built_in = next((parent for parent in names.ancestors(name) if parent in BUILTIN_DENY), None)
            if built_in:
                raise PolicyError(f"{name} is covered by an explicit deny ({built_in}, built-in). Revoke that rule first.")
            if deny := self.policy.operator_deny(name):
                raise PolicyError(
                    f"{name} is covered by an explicit deny ({deny.rule}, {deny.scope}). Revoke that rule first."
                )
            if not self.blocklist:
                verdict = self.policy.evaluate(name)
                if verdict.action == "deny":
                    raise PolicyError(
                        f"{name} is covered by an imported block ({verdict.rule}, {verdict.scope}). "
                        "Revoke that imported entry, or add the allow in blocklist mode as an exception."
                    )
        with self.tx():
            if action == "deny":
                self.db.execute("DELETE FROM rules WHERE name=? AND scope=? AND action='allow'", (name, scope))
                self._hold(name)
            existing = self.one("SELECT id, source FROM rules WHERE name=? AND scope=? AND action=?",
                                name, scope, action)
            added = 0
            if existing is None:
                added = self.db.execute(
                    "INSERT INTO rules(name,scope,action,source,note,created_at) VALUES(?,?,?,?,?,?)",
                    (name, scope, action, source, note[:300], _now()),
                ).rowcount
            elif action == "allow" and source == "manual" and existing["source"] != "manual":
                # An administrator allow is an exception; a learned or automatic allow is not.
                self.db.execute("UPDATE rules SET source='manual', note=? WHERE id=?",
                                (note[:300] or "Administrator allow", existing["id"]))
                added = 1
            if added:
                self._audit(actor, action, name, scope, note)
        self._policy_changed()
        return bool(added)

    def revoke_rule(self, rule_id: int, actor="admin"):
        row = self.one("SELECT * FROM rules WHERE id=?", rule_id)
        if row is None:
            raise PolicyError("That rule no longer exists.")
        with self.tx():
            self.db.execute("DELETE FROM rules WHERE id=?", (rule_id,))
            self._hold(row["name"])
            self._audit(actor, f"revoke {row['action']}", row["name"], row["scope"])
        self._policy_changed()
        return row

    def dismiss(self, name: str, actor="admin"):
        buffered = name in self._pending or name in self._learn
        self._pending.pop(name, None)
        self._learn.pop(name, None)
        with self.tx():
            deleted = self.db.execute("DELETE FROM pending WHERE name=?", (name,)).rowcount
            if deleted or buffered:
                self._hold(name)
                self._audit(actor, "dismiss", name)

    def _hold(self, name):
        """Names a person has ruled on are never approved automatically afterwards."""
        self.db.execute("INSERT OR IGNORE INTO auto_hold VALUES(?,?)", (name, _now()))

    def _policy_changed(self):
        self.reload_policy()
        decided = [(r["name"],) for r in self.all("SELECT name FROM pending")
                   if self.verdict(r["name"]).action != "unknown"]
        if decided:
            with self.tx():
                self.db.executemany("DELETE FROM pending WHERE name=?", decided)

    # -- trusted inventory ---------------------------------------------------
    def inventory_match(self, name):
        for parent in names.ancestors(name):
            row = self.one(
                "SELECT * FROM inventory WHERE name=? AND (scope='subtree' OR ?=name)", parent, name)
            if row:
                return row
        return None

    def add_inventory(self, name, scope, label):
        if scope not in ("exact", "subtree"):
            raise PolicyError("Unknown scope.")
        if scope == "subtree" and "." not in name:
            raise PolicyError("An entire top-level domain cannot be trusted inventory.")
        with self.tx():
            if not self.db.execute("INSERT OR IGNORE INTO inventory(name,scope,label,created_at) VALUES(?,?,?,?)",
                                   (name, scope, label[:200], _now())).rowcount:
                raise PolicyError("That inventory entry already exists.")
            self._audit("admin", "inventory add", name, scope, label)

    def remove_inventory(self, entry_id):
        row = self.one("SELECT * FROM inventory WHERE id=?", entry_id)
        if row is None:
            raise PolicyError("That inventory entry no longer exists.")
        revoked = []
        with self.tx():
            self.db.execute("DELETE FROM inventory WHERE id=?", (entry_id,))
            self._audit("admin", "inventory remove", row["name"], row["scope"])
            # Automatic approvals lose their corroboration together with the entry.
            for rule in self.all("SELECT * FROM rules WHERE source='auto'"):
                if self.inventory_match(rule["name"]) is None:
                    self.db.execute("DELETE FROM rules WHERE id=?", (rule["id"],))
                    self._audit("system", "revoke allow", rule["name"], rule["scope"],
                                "Trusted inventory entry removed")
                    revoked.append(rule["name"])
        self._policy_changed()
        return row, revoked

    # -- AI reviews ------------------------------------------------------------
    def save_review(self, name, state, *, category="unknown", confidence="none", signals=(),
                    rationale="", model="", detail=""):
        with self.tx():
            self.db.execute(
                "INSERT INTO ai_reviews VALUES(?,?,?,?,?,?,?,?,1,?) ON CONFLICT(name) DO UPDATE SET"
                " state=excluded.state, category=excluded.category, confidence=excluded.confidence,"
                " signals=excluded.signals, rationale=excluded.rationale, model=excluded.model,"
                " detail=excluded.detail, attempts=attempts+1, reviewed_at=excluded.reviewed_at",
                (name, state, category, confidence, json.dumps(list(signals)), rationale, model, detail, _now()),
            )

    def review(self, name):
        row = self.one("SELECT * FROM ai_reviews WHERE name=?", name)
        return {**dict(row), "signals": json.loads(row["signals"])} if row else None

    def ai_calls_left(self):
        used = self.one("SELECT count(*) FROM ai_calls WHERE ts>?", _now() - 3600)[0]
        return max(0, self.cfg.ai_max_per_hour - used)

    def note_ai_call(self):
        self.db.execute("INSERT INTO ai_calls VALUES(?)", (_now(),))

    # -- credentials ---------------------------------------------------------------
    def password_hash(self):
        row = self.one("SELECT value FROM meta WHERE key='password'")
        return row[0] if row else None

    def set_password_hash(self, encoded):
        with self.tx():
            self.db.execute("INSERT INTO meta VALUES('password',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (encoded,))
            self.db.execute("DELETE FROM sessions")
            self._audit("console", "password set")

"""Versioned JSON export and merge-import of policy rules and pending names."""

from __future__ import annotations

import json
import time
from typing import NamedTuple

from . import blocklist, names
from .store import BUILTIN_DENY, Policy, _now

FORMAT = "dnsallow-policy-transfer"
VERSION = 1
MAX_BYTES = 1_000_000
MAX_RULES = 20_000
NOTE_MAX = 300
QTYPES_MAX = 200
PREVIEW_TTL = 900
PREVIEW_SAMPLE = 20
HITS_MAX = 1_000_000_000
TS_MAX = 4_102_444_800  # 2100-01-01 UTC
SECTIONS = ("rules", "pending", "imported")
RULE_KEYS = frozenset({"name", "scope", "action", "source", "note", "created_at"})
PENDING_KEYS = frozenset({"name", "first_seen", "last_seen", "hits", "qtypes", "via", "forwarded", "requests"})
IMPORTED_KEYS = frozenset({"name", "scope", "note", "created_at"})
TOP_KEYS = frozenset({"format", "version", *SECTIONS})
SOURCES = frozenset({"manual", "auto", "learn"})
SCOPES = frozenset({"exact", "subtree"})
ACTIONS = frozenset({"allow", "deny"})
QTYPE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789,")


class TransferError(ValueError):
    """The file is not a usable policy transfer."""


class MergeItem(NamedTuple):
    kind: str
    status: str  # add | present | conflict | skip
    name: str
    detail: str
    payload: dict


class MergePlan(NamedTuple):
    items: tuple[MergeItem, ...]
    include: tuple[str, ...]
    learning_pending_skipped: bool
    pending_over_limit: bool
    imported_over_limit: bool
    added: dict[str, int]
    present: dict[str, int]
    conflict: dict[str, int]
    skipped: dict[str, int]

    @property
    def blocked(self) -> bool:
        return self.pending_over_limit or self.imported_over_limit

    def samples(self, status: str, kind: str | None = None) -> list[MergeItem]:
        rows = [item for item in self.items if item.status == status and (kind is None or item.kind == kind)]
        return rows[:PREVIEW_SAMPLE]


def parse_include(values) -> tuple[str, ...]:
    chosen = []
    for section in SECTIONS:
        raw = values.get(section) if hasattr(values, "get") else None
        if raw in ("1", "on", "yes", True, section):
            chosen.append(section)
    if not chosen:
        raise TransferError("Choose rules, pending names, imported blocks, or a combination.")
    return tuple(chosen)


def export_document(store, include: tuple[str, ...]) -> dict:
    store.flush()
    document = {"format": FORMAT, "version": VERSION}
    if "rules" in include:
        document["rules"] = [
            {"name": row["name"], "scope": row["scope"], "action": row["action"], "source": row["source"],
             "note": row["note"], "created_at": row["created_at"]}
            for row in store.all("SELECT name, scope, action, source, note, created_at FROM rules ORDER BY name, scope, action")
        ]
    if "pending" in include:
        document["pending"] = [
            {"name": row["name"], "first_seen": row["first_seen"], "last_seen": row["last_seen"],
             "hits": row["hits"], "qtypes": row["qtypes"], "via": row["via"],
             "forwarded": row["forwarded"], "requests": row["requests"]}
            for row in store.all(
                "SELECT name, first_seen, last_seen, hits, qtypes, via, forwarded, requests FROM pending ORDER BY name")
        ]
    if "imported" in include:
        document["imported"] = [
            {"name": row["name"], "scope": row["scope"], "note": row["note"], "created_at": row["created_at"]}
            for row in store.all("SELECT name, scope, note, created_at FROM imported_blocks ORDER BY name, scope")
        ]
    encoded = dumps(document)
    if len(encoded.encode()) > MAX_BYTES:
        raise TransferError(f"The export is larger than {MAX_BYTES:,} bytes. Export fewer sections.")
    return document


def dumps(document: dict) -> str:
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def parse_document(raw, *, max_pending: int, max_imported: int = blocklist.IMPORT_MAX_ENTRIES) -> dict:
    if isinstance(raw, bytes):
        if len(raw) > MAX_BYTES:
            raise TransferError(f"The file is larger than {MAX_BYTES:,} bytes.")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise TransferError("The file must be UTF-8 JSON.") from None
    elif isinstance(raw, str):
        text = raw
        if len(text.encode()) > MAX_BYTES:
            raise TransferError(f"The file is larger than {MAX_BYTES:,} bytes.")
    else:
        raise TransferError("Paste or upload a JSON policy file.")
    if not text.strip():
        raise TransferError("Paste or upload a JSON policy file.")
    try:
        data = json.loads(text, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except TransferError:
        raise
    except json.JSONDecodeError:
        raise TransferError("The file is not valid JSON.") from None
    if not isinstance(data, dict):
        raise TransferError("The file must be a JSON object.")
    extra = set(data) - TOP_KEYS
    if extra:
        raise TransferError("The file contains fields this server does not import.")
    if data.get("format") != FORMAT:
        raise TransferError("The file is not a DNS Allowlist policy transfer.")
    if type(data.get("version")) is not int or data["version"] != VERSION:
        raise TransferError(f"This server reads transfer version {VERSION} only.")
    present = [section for section in SECTIONS if section in data]
    if not present:
        raise TransferError("The file must include rules, pending names, imported blocks, or a combination.")
    document = {"format": FORMAT, "version": VERSION, "include": tuple(present)}
    if "rules" in data:
        document["rules"] = _parse_rules(data["rules"])
    if "pending" in data:
        document["pending"] = _parse_pending(data["pending"], max_pending)
    if "imported" in data:
        document["imported"] = _parse_imported(data["imported"], max_imported)
    return document


def plan_merge(store, document: dict) -> MergePlan:
    store.flush()
    include = document["include"]
    items: list[MergeItem] = []
    existing_rules = {(row["name"], row["scope"], row["action"]): dict(row)
                      for row in store.all("SELECT name, scope, action, source FROM rules")}
    imported_rows = {(row["name"], row["scope"]) for row in store.all("SELECT name, scope FROM imported_blocks")}
    planned_rules = dict(existing_rules)
    planned_imported = set(imported_rows)
    original_policy = _policy(existing_rules, imported_rows)
    opposite = {("allow", "deny"), ("deny", "allow")}

    if "imported" in include:
        for entry in document["imported"]:
            key = entry["name"], entry["scope"]
            if key in planned_imported:
                items.append(MergeItem("imported", "present", entry["name"],
                                       f"{entry['scope']} imported block already stored", entry))
            else:
                items.append(MergeItem("imported", "add", entry["name"],
                                       f"add {entry['scope']} imported block", entry))
                planned_imported.add(key)

    if "rules" in include:
        for entry in document["rules"]:
            key = entry["name"], entry["scope"], entry["action"]
            other = entry["name"], entry["scope"], "deny" if entry["action"] == "allow" else "allow"
            if key in planned_rules:
                items.append(MergeItem("rules", "present", entry["name"],
                                       f"{entry['action']} {entry['scope']} already stored; source is kept", entry))
                continue
            if other in planned_rules and (entry["action"], planned_rules[other]["action"]) in opposite:
                items.append(MergeItem("rules", "conflict", entry["name"],
                                       f"existing {planned_rules[other]['action']} {entry['scope']} is kept", entry))
                continue
            if entry["action"] == "allow":
                # Check the policy already on this server. A deny in the same file does not drop a coexisting allow.
                reason = _allow_conflict(entry, original_policy)
                if reason:
                    items.append(MergeItem("rules", "conflict", entry["name"], reason, entry))
                    continue
            items.append(MergeItem("rules", "add", entry["name"],
                                   f"add {entry['action']} {entry['scope']} ({entry['source']})", entry))
            planned_rules[key] = entry

    policy = _policy(planned_rules, planned_imported)
    learning_pending_skipped = False
    if "pending" in include:
        if store.learning:
            learning_pending_skipped = True
            for entry in document["pending"]:
                items.append(MergeItem("pending", "skip", entry["name"],
                                       "learning mode has no pending approvals", entry))
        else:
            existing_pending = {row["name"] for row in store.all("SELECT name FROM pending")}
            for entry in document["pending"]:
                name = entry["name"]
                if policy.evaluate(name, blocklist=store.blocklist).action != "unknown":
                    items.append(MergeItem("pending", "skip", name, "a rule already decides this name", entry))
                elif name in existing_pending:
                    items.append(MergeItem("pending", "present", name, "already waiting; counts and times are kept",
                                           entry))
                else:
                    items.append(MergeItem("pending", "add", name, "add waiting name", entry))
                    existing_pending.add(name)

    added = {section: 0 for section in SECTIONS}
    present_counts = {section: 0 for section in SECTIONS}
    conflict = {section: 0 for section in SECTIONS}
    skipped = {section: 0 for section in SECTIONS}
    for item in items:
        {"add": added, "present": present_counts, "conflict": conflict, "skip": skipped}[item.status][item.kind] += 1

    imported_now = store.one("SELECT count(*) FROM imported_blocks")[0]
    pending_now = store.one("SELECT count(*) FROM pending")[0]
    imported_over = imported_now + added["imported"] > blocklist.IMPORT_MAX_ENTRIES
    pending_over = pending_now + added["pending"] > store.cfg.max_pending
    return MergePlan(tuple(items), include, learning_pending_skipped, pending_over, imported_over,
                     added, present_counts, conflict, skipped)


def apply_merge(store, document: dict, actor="admin") -> MergePlan:
    plan = plan_merge(store, document)
    if plan.blocked:
        if plan.imported_over_limit:
            raise TransferError(f"Imported blocks are limited to {blocklist.IMPORT_MAX_ENTRIES:,} names.")
        raise TransferError(f"The review queue is limited to {store.cfg.max_pending:,} names.")
    now = _now()
    added_rules = added_pending = added_imported = 0
    with store.tx():
        for item in plan.items:
            if item.status != "add":
                continue
            entry = item.payload
            if item.kind == "imported":
                added_imported += store.db.execute(
                    "INSERT OR IGNORE INTO imported_blocks(name,scope,note,created_at) VALUES(?,?,?,?)",
                    (entry["name"], entry["scope"], entry["note"], entry["created_at"] or now),
                ).rowcount
            elif item.kind == "rules":
                if entry["action"] == "deny":
                    store.db.execute("INSERT OR IGNORE INTO auto_hold VALUES(?,?)", (entry["name"], now))
                added_rules += store.db.execute(
                    "INSERT OR IGNORE INTO rules(name,scope,action,source,note,created_at) VALUES(?,?,?,?,?,?)",
                    (entry["name"], entry["scope"], entry["action"], entry["source"], entry["note"],
                     entry["created_at"] or now),
                ).rowcount
            elif item.kind == "pending":
                added_pending += store.db.execute(
                    "INSERT OR IGNORE INTO pending(name,first_seen,last_seen,hits,qtypes,via,forwarded,requests)"
                    " VALUES(?,?,?,?,?,?,?,?)",
                    (entry["name"], entry["first_seen"], entry["last_seen"], entry["hits"], entry["qtypes"],
                     entry["via"], entry["forwarded"], entry["requests"]),
                ).rowcount
        detail = (f"rules +{added_rules}, pending +{added_pending}, imported +{added_imported}; "
                  f"kept existing conflicts; no settings or logs")
        store._audit(actor, "policy import", detail=detail)
    store._policy_changed()
    if store.learning:
        store.promote_learning_pending()
    return plan


def _policy(rules: dict, imported: set) -> Policy:
    return Policy(
        [{"name": name, "scope": scope, "action": action, "source": row.get("source", "manual")}
         for (name, scope, action), row in rules.items()],
        [{"name": name, "scope": scope} for name, scope in imported],
    )


def _allow_conflict(entry, policy: Policy) -> str:
    name = entry["name"]
    built_in = next((parent for parent in names.ancestors(name) if parent in BUILTIN_DENY), None)
    if built_in:
        return f"covered by the built-in deny for {built_in}"
    if hit := policy.operator_deny(name):
        return f"covered by an explicit deny ({hit.rule}, {hit.scope})"
    return ""


def _parse_rules(rows) -> list[dict]:
    if not isinstance(rows, list):
        raise TransferError("Rules must be a list.")
    if len(rows) > MAX_RULES:
        raise TransferError(f"The file has more than {MAX_RULES:,} rules.")
    parsed, seen = [], set()
    for index, row in enumerate(rows, 1):
        entry = _object(row, RULE_KEYS, {"name", "scope", "action"}, f"Rule {index}")
        name = _name(entry["name"], f"Rule {index}")
        scope, action = entry["scope"], entry["action"]
        if scope not in SCOPES or action not in ACTIONS:
            raise TransferError(f"Rule {index} has an unknown scope or action.")
        if action == "allow" and scope == "subtree" and "." not in name:
            raise TransferError(f"Rule {index}: allowing an entire top-level domain is not supported.")
        source = entry.get("source", "manual")
        if source not in SOURCES:
            raise TransferError(f"Rule {index} has an unknown source.")
        note = _note(entry.get("note", ""), f"Rule {index}")
        created = _optional_ts(entry.get("created_at"), f"Rule {index}")
        key = name, scope, action
        if key in seen:
            raise TransferError(f"Rule {index} repeats {name} ({scope} {action}).")
        opposite = name, scope, "deny" if action == "allow" else "allow"
        if opposite in seen:
            raise TransferError(f"Rule {index} both allows and denies {name} ({scope}).")
        seen.add(key)
        parsed.append({"name": name, "scope": scope, "action": action, "source": source, "note": note,
                       "created_at": created})
    return parsed


def _parse_pending(rows, max_pending: int) -> list[dict]:
    if not isinstance(rows, list):
        raise TransferError("Pending names must be a list.")
    if len(rows) > max_pending:
        raise TransferError(f"The file has more than {max_pending:,} pending names.")
    parsed, seen = [], set()
    now = int(time.time())
    for index, row in enumerate(rows, 1):
        entry = _object(row, PENDING_KEYS, {"name"}, f"Pending {index}")
        name = _name(entry["name"], f"Pending {index}")
        if name in seen:
            raise TransferError(f"Pending {index} repeats {name}.")
        seen.add(name)
        first = _optional_ts(entry.get("first_seen"), f"Pending {index}") or now
        last = _optional_ts(entry.get("last_seen"), f"Pending {index}") or first
        if last < first:
            raise TransferError(f"Pending {index} has last_seen before first_seen.")
        hits = _count(entry.get("hits", 0), f"Pending {index} hits")
        forwarded = _count(entry.get("forwarded", 0), f"Pending {index} forwarded")
        requests = _count(entry.get("requests", 0), f"Pending {index} requests")
        if forwarded > hits:
            raise TransferError(f"Pending {index} has more forwarded answers than queries.")
        qtypes = entry.get("qtypes", "")
        if not isinstance(qtypes, str) or len(qtypes) > QTYPES_MAX or any(ch not in QTYPE_CHARS for ch in qtypes):
            raise TransferError(f"Pending {index} has invalid query types.")
        via = entry.get("via", "")
        if via:
            via = _name(via, f"Pending {index} via")
        elif not isinstance(via, str):
            raise TransferError(f"Pending {index} via must be a domain name or empty.")
        parsed.append({"name": name, "first_seen": first, "last_seen": last, "hits": hits, "qtypes": qtypes,
                       "via": via, "forwarded": forwarded, "requests": requests})
    return parsed


def _parse_imported(rows, max_imported: int) -> list[dict]:
    if not isinstance(rows, list):
        raise TransferError("Imported blocks must be a list.")
    if len(rows) > max_imported:
        raise TransferError(f"The file has more than {max_imported:,} imported blocks.")
    parsed, seen = [], set()
    for index, row in enumerate(rows, 1):
        entry = _object(row, IMPORTED_KEYS, {"name", "scope"}, f"Imported {index}")
        name = _name(entry["name"], f"Imported {index}")
        scope = entry["scope"]
        if scope not in SCOPES:
            raise TransferError(f"Imported {index} has an unknown scope.")
        key = name, scope
        if key in seen:
            raise TransferError(f"Imported {index} repeats {name} ({scope}).")
        seen.add(key)
        parsed.append({"name": name, "scope": scope, "note": _note(entry.get("note", ""), f"Imported {index}"),
                       "created_at": _optional_ts(entry.get("created_at"), f"Imported {index}")})
    return parsed


def _unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise TransferError("The file repeats a JSON key.")
        out[key] = value
    return out


def _reject_constant(value):
    raise TransferError("The file is not valid JSON.")


def _object(row, allowed, required, label) -> dict:
    if not isinstance(row, dict):
        raise TransferError(f"{label} must be an object.")
    extra = set(row) - allowed
    if extra:
        raise TransferError(f"{label} contains fields this server does not import.")
    missing = required - set(row)
    if missing:
        raise TransferError(f"{label} is missing {', '.join(sorted(missing))}.")
    return row


def _name(value, label) -> str:
    if not isinstance(value, str):
        raise TransferError(f"{label} name must be text.")
    try:
        return names.parse(value)
    except names.InvalidName as exc:
        raise TransferError(f"{label}: {exc}") from None


def _note(value, label) -> str:
    if not isinstance(value, str):
        raise TransferError(f"{label} note must be text.")
    if len(value) > NOTE_MAX:
        raise TransferError(f"{label} note is too long.")
    return value


def _optional_ts(value, label) -> int:
    if value is None:
        return 0
    if type(value) is not int or not 0 < value <= TS_MAX:
        raise TransferError(f"{label} has an invalid timestamp.")
    return value


def _count(value, label) -> int:
    if type(value) is not int or not 0 <= value <= HITS_MAX:
        raise TransferError(f"{label} must be a whole number.")
    return value

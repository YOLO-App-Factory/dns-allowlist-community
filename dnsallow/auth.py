"""Password hashing and server-side sessions."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time

from .store import Store

MIN_PASSWORD = 12
MAX_PASSWORD = 1024
SESSION_MAX = 12 * 3600
SESSION_IDLE = 3600
_N, _R, _P = 2**15, 8, 1


def _derive(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=128 * 1024 * 1024, dklen=32)


def hash_password(password: str) -> str:
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise ValueError(f"Password must have at least {MIN_PASSWORD} characters")
    salt = secrets.token_bytes(16)
    digest = _derive(password, salt, _N, _R, _P)
    return "$".join(["scrypt", str(_N), str(_R), str(_P),
                     base64.b64encode(salt).decode(), base64.b64encode(digest).decode()])


def verify_password(password: str, encoded: str) -> bool:
    if len(password) > MAX_PASSWORD:
        return False
    _, n, r, p, salt, digest = encoded.split("$")
    actual = _derive(password, base64.b64decode(salt), int(n), int(r), int(p))
    return hmac.compare_digest(actual, base64.b64decode(digest))


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(store: Store) -> str:
    token, now = secrets.token_urlsafe(32), int(time.time())
    store.db.execute("INSERT INTO sessions VALUES(?,?,?,?)", (_hash(token), secrets.token_urlsafe(32), now, now))
    return token


def load_session(store: Store, token: str):
    if not token:
        return None
    row = store.one("SELECT * FROM sessions WHERE token_hash=?", _hash(token))
    now = int(time.time())
    if row is None or now - row["created_at"] > SESSION_MAX or now - row["last_seen"] > SESSION_IDLE:
        return None
    if now - row["last_seen"] > 60:
        store.db.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?", (now, row["token_hash"]))
    return row


def end_session(store: Store, token: str):
    store.db.execute("DELETE FROM sessions WHERE token_hash=?", (_hash(token),))

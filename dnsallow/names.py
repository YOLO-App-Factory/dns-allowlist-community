"""Domain-name normalisation and conservative, purely lexical checks."""

from __future__ import annotations

import re

import dns.name

_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)\Z")  # not "$", which also matches before a newline
_PUBLIC_TLD = re.compile(r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})\Z")
_HEXISH = re.compile(r"[0-9a-f]{12,}")
_DASHED_IP = re.compile(r"\d{1,3}[-_]\d{1,3}[-_]\d{1,3}[-_]\d{1,3}")

# Suffixes that name private or special-use namespaces. Never disclosed to AI.
INTERNAL_SUFFIXES = frozenset(
    """local localhost localdomain internal intranet private corp home lan arpa
    test example invalid onion alt domain workgroup router box""".split()
)


class InvalidName(ValueError):
    """The text is not a hostname this appliance can hold policy for."""


def _check(text: str) -> str | None:
    if not text or len(text) > 253:
        return None
    labels = text.split(".")
    if not all(_LABEL.match(label) for label in labels):
        return None
    if labels[-1].isdigit():  # IPv4 literals and similar
        return None
    return text


def key(name: dns.name.Name) -> str | None:
    """Canonical policy key of a wire-format name, or None if it is not hostname-like."""
    try:
        text = ".".join(label.decode("ascii") for label in name.labels if label).lower()
    except UnicodeDecodeError:
        return None
    # A dot *inside* a label must not be mistaken for a label separator.
    if any(b"." in label for label in name.labels):
        return None
    return _check(text)


def parse(text: str) -> str:
    """Normalise operator input. Rejects anything ambiguous instead of guessing."""
    value = text.strip().lower()
    if value.endswith("."):
        value = value[:-1]
    if not value:
        raise InvalidName("Enter a domain name.")
    if "://" in value or "/" in value or ":" in value:
        raise InvalidName("Enter only the domain name, without a URL scheme, port or path.")
    if "*" in value:
        raise InvalidName("Wildcards are not supported. Choose the subtree scope instead.")
    if not value.isascii():
        raise InvalidName("Enter internationalised names in their xn-- (punycode) form.")
    checked = _check(value)
    if checked is None:
        raise InvalidName("That is not a valid domain name.")
    return checked


def ancestors(name: str):
    """Yield the name itself followed by each parent."""
    while name:
        yield name
        _, _, name = name.partition(".")


def under(name: str, suffix: str) -> bool:
    return name == suffix or name.endswith("." + suffix)


def is_internal(name: str, extra: tuple[str, ...] = ()) -> bool:
    if "." not in name or name.rsplit(".", 1)[-1] in INTERNAL_SUFFIXES:
        return True
    return any(under(name, suffix) for suffix in extra)


def can_learn(name: str, extra: tuple[str, ...] = ()) -> bool:
    """True when a stored name may become an exact learned allow rule."""
    try:
        return parse(name) == name and not is_internal(name, extra)
    except InvalidName:
        return False


def parse_public(text: str, internal: tuple[str, ...] = ()) -> str:
    """Stricter parse for names typed by people without an account: one public hostname, nothing else."""
    if "*" in text:
        raise InvalidName("Wildcards are not supported. Enter one exact domain name.")
    name = parse(text)
    if is_internal(name, internal):
        raise InvalidName("Only public domain names, such as www.wikipedia.org, can be requested.")
    if "_" in name or not _PUBLIC_TLD.match(name.rsplit(".", 1)[-1]):
        raise InvalidName("That is not a valid domain name.")
    return name


def looks_like_identifier(name: str) -> bool:
    """True when a label may encode a device, account or tracking identifier."""
    for label in name.split("."):
        if (
            len(label) >= 25
            or sum(c.isdigit() for c in label) >= 6
            or _HEXISH.search(label.replace("-", ""))
            or _DASHED_IP.search(label)
        ):
            return True
    return False


def lexical_signals(name: str) -> list[str]:
    """Observations about the spelling of a name. These are not reputation data."""
    signals = []
    if any(label.startswith("xn--") for label in name.split(".")):
        signals.append("Internationalised (punycode) label")
    if looks_like_identifier(name):
        signals.append("Identifier-like label")
    if name.count(".") >= 5:
        signals.append("Unusually deep name")
    return signals

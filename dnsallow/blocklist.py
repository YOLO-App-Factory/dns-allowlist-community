"""Parse a pasted hosts or domain blocklist. Nothing is fetched from the network."""

from __future__ import annotations

import ipaddress
import re

from . import names

# Bounded so a paste cannot fill the database or the request body.
IMPORT_MAX_CHARS = 60_000
IMPORT_MAX_LINES = 3_000
IMPORT_MAX_ENTRIES = 10_000
LINE_MAX = 512

# Names that appear in hosts files and must not become blocks.
SKIP_HOSTS = frozenset("""localhost localhost.localdomain local broadcasthost
    ip6-localhost ip6-loopback ip6-localnet ip6-mcastprefix ip6-allnodes
    ip6-allrouters ip6-allhosts""".split())

_ADBLOCK = re.compile(r"^\|\|([^^$]+)\^?(?:\$.*)?\Z")
_WILDCARD = re.compile(r"^\*\.(.+)\Z")


class BlocklistError(ValueError):
    """The pasted text is not a usable blocklist."""


def parse_blocklist(text: str) -> list[tuple[str, str]]:
    """Return unique (name, scope) pairs. Raises BlocklistError on invalid or oversized input."""
    if not isinstance(text, str):
        raise BlocklistError("Paste a hosts or domain list.")
    if len(text) > IMPORT_MAX_CHARS:
        raise BlocklistError(f"The list is too large. Paste at most {IMPORT_MAX_CHARS:,} characters.")
    if "://" in text:
        raise BlocklistError("Enter names only. This server does not fetch a list from a URL.")
    lines = text.splitlines()
    if len(lines) > IMPORT_MAX_LINES:
        raise BlocklistError(f"The list has too many lines. Paste at most {IMPORT_MAX_LINES:,}.")

    found: dict[tuple[str, str], None] = {}
    for number, raw in enumerate(lines, 1):
        if len(raw) > LINE_MAX:
            raise BlocklistError(f"Line {number} is too long.")
        line = raw.strip()
        if not line or line[0] in "#!":
            continue
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            for name, scope in _entries(line):
                found[name, scope] = None
                if len(found) > IMPORT_MAX_ENTRIES:
                    raise BlocklistError(f"The list has more than {IMPORT_MAX_ENTRIES:,} names.")
        except names.InvalidName as exc:
            raise BlocklistError(f"Line {number}: {exc}") from None
        except BlocklistError:
            raise
        except ValueError as exc:
            raise BlocklistError(f"Line {number}: {exc}") from None
    if not found:
        raise BlocklistError("No blocklist names were found.")
    return list(found)


def _entries(line: str) -> list[tuple[str, str]]:
    if match := _ADBLOCK.match(line):
        return [(_domain(match.group(1)), "subtree")]
    if match := _WILDCARD.match(line):
        return [(_domain(match.group(1)), "subtree")]
    parts = line.split()
    if _is_ip(parts[0]):
        names_on_line = parts[1:]
        if not names_on_line:
            return []
        return [(name, "exact") for token in names_on_line
                if (name := _hosts_name(token)) is not None]
    if len(parts) != 1:
        raise BlocklistError("Each domain line must hold one name, or a hosts-file address and names.")
    return [(_domain(parts[0]), "exact")]


def _is_ip(token: str) -> bool:
    try:
        ipaddress.ip_address(token)
        return True
    except ValueError:
        return False


def _hosts_name(token: str) -> str | None:
    name = names.parse(token)
    if name in SKIP_HOSTS:
        return None
    return name


def _domain(token: str) -> str:
    name = names.parse(token.rstrip("^"))
    if name in SKIP_HOSTS:
        raise BlocklistError(f"{name} is a local hosts-file name and is not imported.")
    return name

"""Configuration from environment variables. Invalid settings stop startup."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from . import names

DEFAULT_CLIENTS = "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,fe80::/10"
# Loopback, private and link-local ranges. The request portal never serves anyone else, whatever ALLOWED_CLIENTS says.
LAN_NETWORKS = tuple(ipaddress.ip_network(n) for n in DEFAULT_CLIENTS.split(","))
DEFAULT_PREDATORY_POLICY = (
    "Shops that deceive or trap buyers: hidden subscriptions, fake scarcity or discounts, "
    "counterfeit goods, or storefronts that never deliver. Ordinary retail, marketplaces, "
    "discount shops and advertising alone do not qualify."
)


class ConfigError(ValueError):
    pass


class UpstreamError(ValueError):
    pass


MAX_UPSTREAMS = 4


@dataclass(frozen=True)
class Config:
    upstream_ip: str
    upstream_port: int
    dns_listen: str = "127.0.0.1"
    dns_port: int = 5300
    admin_listen: str = "127.0.0.1"
    admin_port: int = 8053
    data_dir: Path = Path("data")
    allowed_clients: tuple = LAN_NETWORKS
    admin_hosts: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
    cookie_secure: bool = False
    client_qps: int = 50
    global_qps: int = 500
    max_ttl: int = 300
    max_pending: int = 5000
    pending_days: int = 30
    log_max_rows: int = 50_000
    log_days: int = 7
    ai_mode: str = "off"
    ai_max_per_hour: int = 30
    openai_model: str = ""
    openai_api_key: str = field(default="", repr=False)
    openai_base_url: str = "https://api.openai.com/v1"
    predatory_policy: str = DEFAULT_PREDATORY_POLICY
    internal_suffixes: tuple[str, ...] = ()
    auto_approve: bool = False
    request_portal: bool = False
    request_portal_max: int = 200

    @property
    def db_path(self) -> Path:
        return self.data_dir / "dnsallow.db"


def _int(env, key, default, low, high):
    raw = env.get(key, "").strip() or str(default)
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{key} must be a whole number") from None
    if not low <= value <= high:
        raise ConfigError(f"{key} must be between {low} and {high}")
    return value


def _bool(env, key):
    raw = env.get(key, "").strip().lower()
    if raw in ("", "0", "false", "no", "off"):
        return False
    if raw in ("1", "true", "yes", "on"):
        return True
    raise ConfigError(f"{key} must be true or false")


def _ip(key, raw):
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        raise ConfigError(f"{key} must be a literal IP address, not {raw!r}") from None


def format_upstream(ip: str, port: int) -> str:
    host = f"[{ip}]" if ":" in ip else ip
    return host if port == 53 else f"{host}:{port}"


def parse_upstream_spec(raw: str, key: str = "UPSTREAM_DNS") -> tuple[str, int]:
    raw = raw.strip()
    if not raw:
        raise ConfigError(f"{key} is required (the IP address of your chosen resolver)")
    host, port = raw, "53"
    if raw.startswith("["):
        host, _, rest = raw[1:].partition("]")
        if rest and not rest.startswith(":"):
            raise ConfigError(f"{key} must look like IP, IPv4:port or [IPv6]:port")
        port = rest[1:] or "53"
    elif raw.count(":") == 1:
        host, port = raw.split(":")
    ip = _ip(key, host)
    return ip, _int({f"{key} port": port}, f"{key} port", 53, 1, 65535)


def _upstream(raw: str) -> tuple[str, int]:
    return parse_upstream_spec(raw, "UPSTREAM_DNS")


def check_upstream(ip: str, port: int, dns_listen: str, dns_port: int, key: str = "UPSTREAM_DNS") -> None:
    address = ipaddress.ip_address(ip)
    if address.is_unspecified or address.is_multicast:
        raise ConfigError(f"{key} must be a unicast address")
    if port == dns_port and (address.is_loopback or ip == dns_listen):
        raise ConfigError(f"{key} points back at this appliance")
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None and port == dns_port and (mapped.is_loopback or str(mapped) == dns_listen):
        raise ConfigError(f"{key} points back at this appliance")


def parse_upstream_list(raw: str, dns_listen: str, dns_port: int, *, key: str = "Resolver",
                       limit: int = MAX_UPSTREAMS) -> tuple[tuple[str, int], ...]:
    if not isinstance(raw, str):
        raise UpstreamError("Enter at least one resolver.")
    if len(raw) > 500:
        raise UpstreamError(f"List at most {limit} resolvers.")
    servers, seen = [], set()
    for item in raw.replace(",", "\n").splitlines():
        item = item.strip()
        if not item:
            continue
        try:
            ip, port = parse_upstream_spec(item, key)
            check_upstream(ip, port, dns_listen, dns_port, key)
        except ConfigError as exc:
            raise UpstreamError(str(exc)) from None
        pair = (ip, port)
        if pair in seen:
            raise UpstreamError(f"{format_upstream(ip, port)} is listed more than once.")
        seen.add(pair)
        servers.append(pair)
        if len(servers) > limit:
            raise UpstreamError(f"List at most {limit} resolvers.")
    if not servers:
        raise UpstreamError("Enter at least one resolver.")
    return tuple(servers)


def load(env=None) -> Config:
    env = os.environ if env is None else env
    ip, port = _upstream(env.get("UPSTREAM_DNS", ""))
    dns_listen = _ip("DNS_LISTEN", env.get("DNS_LISTEN") or "127.0.0.1")
    dns_port = _int(env, "DNS_PORT", 5300, 1, 65535)
    check_upstream(ip, port, dns_listen, dns_port)

    clients = []
    for item in (env.get("ALLOWED_CLIENTS") or DEFAULT_CLIENTS).split(","):
        try:
            network = ipaddress.ip_network(item.strip())
        except ValueError:
            raise ConfigError(f"ALLOWED_CLIENTS contains an invalid network: {item.strip()!r}") from None
        if network.prefixlen == 0:
            raise ConfigError("ALLOWED_CLIENTS must not contain /0: this is not a public resolver")
        clients.append(network)

    suffixes = []
    for item in filter(None, (s.strip() for s in env.get("INTERNAL_SUFFIXES", "").split(","))):
        try:
            suffixes.append(names.parse(item.lstrip(".")))
        except names.InvalidName as exc:
            raise ConfigError(f"INTERNAL_SUFFIXES: {exc}") from None

    ai_mode = (env.get("AI_MODE") or "off").strip().lower()
    if ai_mode not in ("off", "manual", "background"):
        raise ConfigError("AI_MODE must be off, manual or background")
    auto = _bool(env, "AUTO_APPROVE")
    if auto and ai_mode == "off":
        raise ConfigError("AUTO_APPROVE needs AI_MODE=manual or background; without a review nothing qualifies")

    api_key = env.get("OPENAI_API_KEY", "").strip()
    key_file = env.get("OPENAI_API_KEY_FILE", "").strip()
    if key_file and not api_key and ai_mode != "off":
        try:
            api_key = Path(key_file).read_text().strip()
        except OSError:
            api_key = ""  # surfaced in the UI as "unavailable"; never grants anything
    base = (env.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
    url = urlsplit(base)
    if url.scheme != "https" and not (url.scheme == "http" and url.hostname in ("127.0.0.1", "localhost", "::1")):
        raise ConfigError("OPENAI_BASE_URL must use https")

    # Loopback names always work (health check, SSH tunnel) and cannot be rebound by an attacker.
    hosts = "localhost,127.0.0.1,::1," + env.get("ADMIN_HOSTS", "")
    return Config(
        upstream_ip=ip,
        upstream_port=port,
        dns_listen=dns_listen,
        dns_port=dns_port,
        admin_listen=_ip("ADMIN_LISTEN", env.get("ADMIN_LISTEN") or "127.0.0.1"),
        admin_port=_int(env, "ADMIN_PORT", 8053, 1, 65535),
        data_dir=Path(env.get("DATA_DIR") or "data"),
        allowed_clients=tuple(clients),
        admin_hosts=frozenset(h.strip().lower().strip("[]") for h in hosts.split(",") if h.strip()),
        cookie_secure=_bool(env, "COOKIE_SECURE"),
        client_qps=_int(env, "CLIENT_QPS", 50, 1, 10_000),
        global_qps=_int(env, "GLOBAL_QPS", 500, 1, 100_000),
        max_ttl=_int(env, "MAX_TTL", 300, 0, 86_400),
        max_pending=_int(env, "MAX_PENDING", 5000, 10, 100_000),
        pending_days=_int(env, "PENDING_DAYS", 30, 1, 365),
        log_max_rows=_int(env, "LOG_MAX_ROWS", 50_000, 100, 1_000_000),
        log_days=_int(env, "LOG_DAYS", 7, 1, 90),
        ai_mode=ai_mode,
        ai_max_per_hour=_int(env, "AI_MAX_PER_HOUR", 30, 1, 1000),
        openai_model=env.get("OPENAI_MODEL", "").strip(),
        openai_api_key=api_key,
        openai_base_url=base,
        predatory_policy=(env.get("PREDATORY_SHOPPING_POLICY") or DEFAULT_PREDATORY_POLICY).strip()[:2000],
        internal_suffixes=tuple(suffixes),
        auto_approve=auto,
        request_portal=_bool(env, "REQUEST_PORTAL"),
        request_portal_max=_int(env, "REQUEST_PORTAL_MAX", 200, 1, 10_000),
    )

# DNS Allowlist Community

A self-hosted DNS server that resolves only the names you have approved. Everything else is refused at once and
queued in a dashboard, where you allow or deny it.

This is the community source release of [YOLO-App-Factory/dns-allowlist-community](https://github.com/YOLO-App-Factory/dns-allowlist-community).
It is licensed under the [MIT License](LICENSE).

- Real DNS over UDP and TCP, built on `dnspython`; state in SQLite on a Docker volume.
- Allowed queries go to the resolvers you choose. There is no recursion. Settings can list up to four, tried in order.
- An explicit deny always wins. Rules cover the exact name unless you deliberately choose a subtree.
- Alias targets (CNAME, HTTPS, SVCB) need approval too.
- An optional [learning mode](#learning-mode) is observation-only for saved denies: valid queries are forwarded, and successful public lookups add exact-name allows. It is off by default. AI is not required.
- An optional [blocklist mode](#blocklist-mode) is Pi-hole-style: valid unknown names resolve, and explicit denies plus imported blocks still refuse. It is off by default and is not turned on by an upgrade.
- AI opinions are optional, off by default, and never allow a name on their own.
- Ports are published on `127.0.0.1` only until you change that.

## Three modes

The server starts in **strict** mode. Learning and blocklist are optional, exclusive, stored in the database, and never enabled by an upgrade. Switch them under **Settings**. While either optional mode is on, every dashboard page says so.

| Mode | Unknown names | Saved denies | Typical use |
|---|---|---|---|
| Strict (default) | `REFUSED` and queued | Enforced | Everyday protection after you have approved what devices need |
| [Learning](#learning-mode) | Forwarded; successful public lookups can add exact-name allows | Observed, not enforced | Find out which names devices need before you enforce the list |
| [Blocklist](#blocklist-mode) | Forwarded | Enforced, together with imported blocks | Pi-hole-style: resolve unknown names, refuse listed names |

Learning mode is not protection. A successful lookup is not a safety check. Return to strict mode after reviewing learned rules.

## Quick start

Docker Compose publishes DNS on `127.0.0.1:5300` and the dashboard on `127.0.0.1:8053`. Nothing on your network uses the server yet.

### Isolated trial (synthetic DNS, no real queries)

This is the safest first start. It uses `trial/trial.env`, which contains only synthetic settings: the mock upstream at `127.0.0.1:5399`, with AI and automatic approval off. It ignores `.env`.

```sh
alias trial='docker compose --env-file trial/trial.env -f compose.yaml -f compose.trial.yaml -p dns-allowlist-trial'
trial up -d --build --wait
trial exec app python -m dnsallow set-password
dig @127.0.0.1 -p 5300 www.example.com     # REFUSED, and now waiting in the dashboard
```

Open <http://127.0.0.1:8053>. There is no default password: sign-in stays disabled until you set one. The full walk-through, including learning and blocklist mode, is in [docs/TRIAL.md](docs/TRIAL.md). Remove the trial and its data with `trial down -v`.

If port 5300 or 8053 is already taken, put `DNS_HOST_PORT=...` or `ADMIN_HOST_PORT=...` in front of `trial up`.

### Live server with your resolver

```sh
cp .env.example .env          # then set UPSTREAM_DNS to your resolver's IP address
docker compose up -d --build --wait
docker compose exec app python -m dnsallow set-password
dig @127.0.0.1 -p 5300 www.example.com     # REFUSED, and now waiting in the dashboard
```

Open <http://127.0.0.1:8053>. Running `set-password` again replaces the password and signs everyone out.

For a live trial against a real resolver, see [docs/TRIAL.md](docs/TRIAL.md#live-trial-with-learning-mode). For LAN use, read [Safe LAN-only deployment](#safe-lan-only-deployment) and [docs/LAN.md](docs/LAN.md).

## How a query is decided

This is strict mode, the default. [Learning mode](#learning-mode) observes saved denies instead of enforcing them, and records successful public lookups as exact-name allows. [Blocklist mode](#blocklist-mode) resolves valid unknown names and enforces denies.

| Situation | Answer |
|---|---|
| Name or a parent subtree is denied | `REFUSED` |
| No rule | `REFUSED`, queued once however often it is asked |
| Allowed | Forwarded; the answer is checked, rebuilt and returned |
| Allowed, but an alias target is unknown or denied | `REFUSED`; unknown targets are queued with the name that led there |
| DNAME, alias loop, records outside the chain, unsupported type (`ANY`, `RRSIG`, ...) | `REFUSED` |
| Upstream error or timeout | `SERVFAIL` |

Details that matter:

- **Rebuilt answers.** Only answer records on a verified chain are returned. Authority and additional sections are
  dropped. TTLs are capped at `MAX_TTL` (300 s) so that a revoke reaches devices soon. The server keeps no cache.
- **HTTPS and SVCB.** Address hints and unknown parameters are removed, so addresses come only from A and AAAA lookups.
  A record that declares a removed parameter mandatory is refused.
- **MX, SRV, NS, SOA and PTR** answers can mention other names. Looking those names up needs its own approval.
- **Encrypted DNS signals.** Resolver discovery (`resolver.arpa`) is always refused, and Firefox's
  `use-application-dns.net` check gets `NXDOMAIN`, which asks Firefox not to turn on DoH by default.
- **Subtree allow** trusts everyone who controls any name below that domain. The server does not know which suffixes are
  shared (`co.uk`, hosting providers), so it asks you to confirm. Whole top-level domains can be denied, not allowed.
- **DNSSEC.** Answers are not validated here and signatures are not passed on. Use an upstream that validates. Clients
  that validate for themselves will fail.

## Response time

Signed-in Overview shows median, p95 and sample count for **server-side DNS handling** and, separately, **upstream resolution**, in milliseconds, over the last 5 minutes. An empty window says so. The figures are kept in memory only: they are lost on restart, they are not written to the database, and they hold no client address or query name.

- **Handling** is the time from accepting a UDP datagram or TCP message until the reply bytes are ready. UDP and TCP use the same handler. Local refuses, rate limits, `FORMERR`, `SERVFAIL` and forwarded answers are all samples. Messages that produce no reply (too short, already a response, or from a client outside `ALLOWED_CLIENTS`) are not samples.
- **Upstream** is recorded only when the query is forwarded. It covers the whole resolver list, including timeouts, `SERVFAIL` retries and the wait until a final `NOERROR` or `NXDOMAIN`. Failed lookups are samples, so a timeout raises p95. A query that is refused locally, or that hits the in-flight cap, does not add an upstream sample.
- **Window.** Durations use a monotonic clock. Samples older than 5 minutes are dropped. Each series keeps at most 4,096 recent samples. Median is the usual middle value; p95 is the nearest-rank 95th percentile of the samples still in the window.
- **The DNS path does not write the database for these metrics.** Query logs and pending names continue to be buffered and flushed about once a second, as before.

## Upstream resolvers

`UPSTREAM_DNS` is the default resolver: a literal IP address, or `IPv4:port` / `[IPv6]:port`. Host names are not accepted.
An administrator can replace that default under **Settings** with an ordered list of up to four resolvers. The list is
stored in the database, survives restarts, applies without a restart, and is recorded in History. **Use environment
default** drops the saved list and returns to `UPSTREAM_DNS`.

Resolvers are tried in order. A timeout, transport error, `SERVFAIL` or other unsuccessful reply moves on to the next.
Each attempt is bounded, and a query with several resolvers waits at most 6 seconds in total. A single resolver still
waits at most 3 seconds, as before. `NXDOMAIN` and successful answers are final and are not retried elsewhere.

A change isolates in-flight queries: they finish against the list they started with, and their success or failure is
not counted as health of the new list. This server keeps no answer cache. Devices may keep answers they already have.

The same checks apply to `UPSTREAM_DNS` and to Settings: unicast addresses only, and a resolver that points back at this
appliance's DNS port is refused.

## Blocklist mode

Use it when you want unknown names to resolve and only listed names to be refused. It is off unless an administrator turns it on under **Settings**. An upgrade never enables it. Strict allowlist mode remains the default. The three modes are exclusive: turning one on leaves the others. The choice is stored in the database, survives restarts and is recorded in History. While it is on, every dashboard page says so.

Valid supported queries for names that no deny matches are forwarded. Explicit administrator denies and imported blocks refuse the queried name and any alias target they match. Answers are still rebuilt: extra sections are dropped, TTLs are capped, HTTPS/SVCB address hints are removed, and DNAME or unverifiable answers fail closed.

| Situation | Strict (default) | Blocklist |
|---|---|---|
| Name without a rule | `REFUSED`, queued | Forwarded; not queued |
| Administrator deny on the name or a parent subtree | `REFUSED` | `REFUSED` |
| Imported block on the name or a parent subtree | `REFUSED` | `REFUSED`, unless an administrator allow covers the name |
| Administrator allow, and no administrator deny | Forwarded if the allow covers it | Forwarded, including as an exception to an imported block |
| Learned or automatic allow, and an imported block | Deny wins | Imported block wins; the learned allow does not override it |
| Alias target denied or imported, without an administrator allow exception | `REFUSED` | `REFUSED` |
| Unknown public alias target | `REFUSED`, queued | Forwarded |
| Unknown or denied internal alias target (single-label, `.lan`, `INTERNAL_SUFFIXES`, ...) | `REFUSED` | `REFUSED` until that target is allowed |
| Failed answer check or unsupported type | `REFUSED` | `REFUSED` |
| Resolver discovery (`resolver.arpa`) | `REFUSED` | `REFUSED` |
| Firefox `use-application-dns.net` | `NXDOMAIN`, not forwarded | `NXDOMAIN`, not forwarded |

Precedence in blocklist mode, from first match to last:

1. Built-in deny (`resolver.arpa`).
2. Administrator deny.
3. Administrator allow. This is the exception that can lift an imported block.
4. Imported block.
5. Learned or automatic allow. It does not override an imported block.
6. No rule: resolve.

In strict mode an explicit deny still wins over any allow, including an imported block.

The query log marks a name with no rule as "Forwarded" and notes that blocklist mode resolved it by default. An administrator allow exception is "Allowed". A deny or imported block is "Denied" and names the rule or imported entry.

### Importing a list

There is no default feed, and this server does not fetch a list from a URL. Under **Settings**, paste a hosts file or a domain list. The paste is bounded. Hosts-file lines (`0.0.0.0 ads.example.com`) and bare domain names become exact imported blocks. A line such as `||ads.example.com^` or `*.ads.example.com` covers that name and everything under it. Comments, blank lines and local hosts-file names such as `localhost` are skipped. Invalid lines reject the whole paste.

Imported entries are stored separately from rules you add yourself. They appear under **Rules > Imported**, labeled Imported, and can be revoked one by one or cleared together. A later paste adds names; it does not delete earlier imported entries. Administrator allow and deny rules are kept.

- **LAN access, rate limits and dashboard rebinding checks are unchanged.** Only `ALLOWED_CLIENTS` may query. The dashboard still checks the `Host` header.
- **Returning to strict** takes effect at once for new queries and for those in flight. Unknown names are refused and queued again. Imported blocks remain and still deny.

## Learning mode

Use it to find out which names your devices need before you enforce the list. While it is on, the server is
**observation-only** for saved denies: valid supported queries are forwarded whether the name is allowed, denied or still
unknown, including when an alias target is denied. There are **no pending approvals**. When you turn learning on, and on
startup if it is already on, eligible names already waiting — including names held after a dismiss or revoke, and portal
requests — become audited exact-name allows. After a successful, verified lookup, previously unknown public names are
saved the same way, including public alias targets needed for that answer. Unsuccessful lookups are logged and are not
queued for review. Saved denies stay in the database and apply again as soon as you return to strict mode. An
administrator switches it under **Settings**; there is no environment variable. The choice is stored in the database,
survives restarts and is recorded in History. While it is on, every dashboard page says so. AI is not required.

| Situation | Strict (default) | Learning |
|---|---|---|
| Name denied by a saved rule | `REFUSED` | Forwarded and answered; logged as would refuse; not learned |
| Alias target denied by a saved rule | `REFUSED` | Forwarded and answered; logged as would refuse; nothing in that answer is learned |
| Name without a rule, successful `NOERROR` | `REFUSED`, queued | Forwarded; exact-name allow queued if the name is eligible |
| Unknown public alias target of a successful answer | `REFUSED`, queued | Answered; exact-name allow queued if eligible |
| `NXDOMAIN` for a name without a rule | `REFUSED`, queued; not forwarded | Forwarded; not learned; logged, not queued |
| Unknown or denied internal alias target (single-label, `.lan`, `INTERNAL_SUFFIXES`, ...) | `REFUSED` | `REFUSED` until that target is allowed; not learned; not queued |
| Failed answer check or unsupported type | `REFUSED` | `REFUSED`; not learned; logged |
| Resolver discovery (`resolver.arpa`) | `REFUSED` | `REFUSED` |
| Firefox `use-application-dns.net` | `NXDOMAIN`, not forwarded | `NXDOMAIN`, not forwarded |

- **It is not protection.** Saved denies are not enforced, so a denied or unknown malicious name can resolve.
- **A successful lookup is not a safety check.** Learning trusts that the name resolved through your chosen upstream, and
  waiting public names are allowed even without a fresh lookup. Anyone who can query this server while learning is on, or
  who asked through the portal, can cause an eligible name to be allowed. A name can later change owner or content.
  Review **Rules** (source **Learned**) and **History**, and deny or revoke anything that should not stay.
- **Would-block decisions and failures are logged.** The query log marks would-block answers "Forwarded, would refuse"
  and names the rule or alias that strict mode would apply. Successful unknown names appear as "Forwarded" and note that
  an exact-name allow was queued. `NXDOMAIN`, resolver errors, refused answers and names that cannot become rules stay
  visible in the query log.
- **What is never learned.** Explicit denies and other administrator rules are not overwritten or superseded. Malformed
  names, private and reserved names (single-label, `.lan`, built-in special-use suffixes, `INTERNAL_SUFFIXES`) are not
  turned into rules. `NXDOMAIN`, `SERVFAIL`, timeouts and bogus or unverified answers from a new lookup are not learned.
  Those unsuccessful lookups do not need review while learning is on.
- **Special canaries stay in force.** Resolver discovery is always refused, so clients cannot use this server to find a
  resolver that skips it. Firefox's `use-application-dns.net` check still gets `NXDOMAIN` and is not sent upstream, which
  asks Firefox not to turn on DoH by default.
- **Upstream resolvers see every forwarded name,** including names a saved deny would have stopped and internal names that
  devices ask for directly. This server still rebuilds the answer: extra sections are dropped, TTLs are capped, HTTPS/SVCB
  address hints are removed, and client EDNS data is not passed on. If an upstream itself filters, rewrites or refuses a
  name, that is the answer learning mode observes. A public name may also resolve to a private address, so choose
  resolvers with DNS rebinding protection. An unapproved internal alias target is still refused here so a public name
  cannot lead to an internal one.
- **Queries do not wait for the write or for AI.** A query only adds a note in memory. Allows and log rows are saved in
  batches about once a second. The learn queue is bounded. If it or the database cannot take a name, the query is still
  forwarded, the name is not auto-allowed, Overview says so, and the query log records the miss.
- **LAN access, rate limits and dashboard rebinding checks are unchanged.** Only `ALLOWED_CLIENTS` may query. The dashboard
  still checks the `Host` header.
- **Returning to strict** takes effect at once for new queries and for those in flight. Saved allows, including names
  learned while learning was on, and saved denies apply again. Devices may keep earlier answers for up to `MAX_TTL`,
  and existing connections stay open. Names already queued to learn are still saved if they remain eligible. Unknown
  names that were not learned, including unsuccessful lookups, are refused and queued again.

## Request portal

Off by default. With `REQUEST_PORTAL=true`, people on your LAN can ask for a domain at `/request-access`, on the same
address and port as the dashboard, without an account. [docs/LAN.md](docs/LAN.md#let-people-request-domains) explains how to make it reachable.

**People have to open it themselves, so give them a bookmark.** A blocked site shows a browser error, not this page. DNS
only supplies addresses and cannot redirect HTTPS: if this server answered with its own address, the browser would
reject the certificate, which is not valid for that site. This server does not intercept TLS or return false addresses.

- **An administrator always decides in strict and blocklist mode.** A request joins Pending with a "Requested by users"
  badge and count, and Pending can show only these. A requested name is never approved by `AUTO_APPROVE=true`. While
  learning mode is on, an eligible public request becomes an exact learned allow instead of waiting in Pending.
- **Existing decisions stay.** Asking for an allowed or denied name changes nothing and queues nothing. The page says
  which it is, so anyone who can open it can find out whether a name is allowed or denied.
- **Not sent to AI automatically.** `AI_MODE=background` skips a name while it is waiting as a user request; you can still
  press **Ask AI**. If devices also query a name, it may have been sent before the request, or after you dismiss it.
- **Exact public names only.** URLs, IP addresses, wildcards, single labels, special-use names and anything under
  `INTERNAL_SUFFIXES` are rejected.
- **LAN only.** The client must have a private, link-local or loopback address and be in `ALLOWED_CLIENTS`. Devices that
  connect from a public IPv6 address are refused; give them the IPv4 address.
- **Limits.** Each client can send 10 requests at once, then one every 30 seconds; all clients together 60, then one every
  2 seconds. At most `REQUEST_PORTAL_MAX` (200) requested names wait at a time, within `MAX_PENDING`. They expire after
  `PENDING_DAYS` like other names.
- **Anonymous.** Only the domain, times and a count are stored, not who asked.

## What DNS filtering cannot do

- Apps with their own encrypted DNS (DoH, DoT, DoQ) or a VPN skip this server unless your firewall blocks them.
- Connections straight to an IP address involve no DNS lookup.
- Devices and browsers keep answers they already hold. A deny or revoke works once those expire.
- Alias flattening at a DNS provider looks like a normal address and cannot be detected.
- A name can change owner or content after you allow it. This server has no live reputation data and never claims that a
  site is safe.
- An allowed domain can carry data in DNS queries to its own name servers.

## Optional AI opinions

Set `AI_MODE` to `manual` (a button per name) or `background` (every queued name except user requests), and set `OPENAI_API_KEY` and
`OPENAI_MODEL`. **Turning this on sends queued domain names to OpenAI.** Each request holds one domain name, fixed
instructions and your definition of predatory shopping. It holds no client address, query time, count or related name.
The model gets no tools, and this server never visits the domain.

Single-label and special-use names (`.lan`, `.internal`, `home.arpa`, ...), anything under `INTERNAL_SUFFIXES`, and names
with identifier-like labels are withheld. That last check is a heuristic: a readable label such as
`jane-smith.example.com` is not caught. List private domains in `INTERNAL_SUFFIXES`, or use `manual`.

Opinions are strictly validated. A missing key, error, refusal, malformed output or the hourly limit gives
"Unavailable"; "Unknown" is a normal result. In every such case the name stays in the queue. Malware and phishing are separate
from predatory shopping, which is your policy (`PREDATORY_SHOPPING_POLICY`). Ordinary shopping is not treated as a risk.
AI never denies a name.

### Automatic approval

Off by default. With `AUTO_APPROVE=true`, a name is allowed (exact name only) when **all** of these hold:

- it is covered by the trusted inventory you maintain in the dashboard;
- no deny rule exists for it or a parent, and no operator has denied, revoked or dismissed it before;
- it is not waiting as a user request from the [request portal](#request-portal);
- its spelling raises no signal;
- a completed review less than 7 days old says benign or ordinary shopping, with high confidence and no risk signals.

Anything else waits for you, and its page lists the reasons. Removing an inventory entry revokes the automatic approvals
that relied on it.

## Safe LAN-only deployment

Keep this server on a trusted LAN. It is not a public DNS service and not a public website.

- Leave `DNS_BIND` at `127.0.0.1` until you have built rules on loopback.
- When you publish DNS, bind a specific LAN address such as `192.168.1.10`, not `0.0.0.0`.
- Leave the dashboard on loopback. From another computer, use `ssh -L 8053:127.0.0.1:8053`. For permanent access, put an HTTPS reverse proxy on the same host, set `ADMIN_HOSTS` and `COOKIE_SECURE=true`, and do not publish the dashboard over plain HTTP.
- Never forward port 53 from the internet. Docker published ports can bypass `ufw` and similar host firewalls.
- Point one test device at the server first. Do not add a second DNS server for clients. Check that the router is not also announcing another IPv6 DNS address.
- Keep the host's own system DNS on a different resolver so image pulls and updates do not depend on this allowlist.

The step-by-step rollout, including the request portal and going back to the previous router DNS settings, is in [docs/LAN.md](docs/LAN.md).

## Diagnostics

Signed-in **Diagnostics** shows how many upstream answers this appliance currently holds in memory. **Clear DNS cache**
is a signed-in, CSRF-protected POST. It empties only that cache and is recorded in History. Rules, imported blocks,
pending names, query logs and upstream settings are unchanged. Lookups already in flight may still finish for the
waiting client, but their answers are not stored after the clear.

The button does not clear caches on clients, browsers or upstream resolvers. A deny or revoke still applies at once
on this server because policy is checked on cache hits; devices may keep an earlier answer until its TTL expires.

Signed-in **Transfer** exports and merges DNS policy. See [Policy transfer](#policy-transfer).

The same checks apply to `UPSTREAM_DNS` and to Settings: unicast addresses only, and a resolver that points back at this
appliance's DNS port is refused.

## Policy transfer

Signed-in **Transfer** downloads or merges a versioned JSON file of DNS policy. Export can include rules, pending names, imported blocks, or any combination of those. The file holds names, scope and action, rule source and notes, imported-block scope, and pending counts and timestamps. It does not include settings, query logs, History, credentials, session data, client identifiers, trusted inventory or AI state.

Import is a merge. The dashboard checks the file against a strict schema, size limit and count limits, then shows a preview. Nothing is written until you confirm. The merge adds missing entries only. It does not delete existing rules, overwrite a conflicting allow or deny for the same name and scope, change an existing rule's source, or replace counts on a name that is already waiting. A name that a rule already decides is not queued. Imported notes, sources and pending metadata cannot approve a name, add inventory, or turn a learned or automatic allow into an administrator exception.

The format name is `dnsallow-policy-transfer` and the current version is `1`. Unknown fields, a later version, duplicate keys, invalid names, or extra sections such as settings reject the whole file. The upload is limited to 1,000,000 bytes, 20,000 rules, `MAX_PENDING` waiting names and 10,000 imported blocks. A merge that would exceed the pending or imported-block limit is refused as a whole.

Learning mode still has no pending approvals. If it is on, Transfer says so, rules and imported blocks can still be merged, and pending names in the file are skipped. Return to strict mode first to restore a pending list. Import and export need a signed-in session and a CSRF token, and both are recorded in History.

The SQLite copy described under Operations is the backup that also keeps logs, settings and credentials.

## Backup, restore and rollback

Rules, modes, imported lists, the password hash and logs live in the Docker volume. `docker compose down` keeps that volume. `docker compose down -v` deletes it.

Take a consistent backup while the server is running:

```sh
docker compose exec -T app python -c "import sqlite3; sqlite3.connect('/data/dnsallow.db').execute(\"VACUUM INTO '/data/backup.db'\")"
docker compose cp app:/data/backup.db ./dnsallow-backup.db
docker compose exec -T app rm /data/backup.db
```

The backup is a SQLite snapshot. Keep it private: it can contain rules, pending names, query logs and the password hash.

Restore replaces the live database. Stop the app first so SQLite WAL files cannot resurrect newer data:

```sh
docker compose stop app
docker compose cp ./dnsallow-backup.db app:/data/restore.db
docker compose run --rm --no-deps --entrypoint python app -c '
import os, shutil, sqlite3
check = sqlite3.connect("/data/restore.db").execute("PRAGMA integrity_check").fetchone()[0]
if check != "ok":
    raise SystemExit(check)
for path in ("/data/dnsallow.db", "/data/dnsallow.db-wal", "/data/dnsallow.db-shm"):
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
shutil.copy("/data/restore.db", "/data/dnsallow.db")
os.remove("/data/restore.db")
'
docker compose start app
```

To roll back an update:

1. Take a backup **before** you rebuild. Schema upgrades run on first start and older releases cannot open the newer database.
2. Keep the previous image, for example `docker tag dns-allowlist:local dns-allowlist:previous` before `docker compose up -d --build`.
3. If the new release fails, restore the backup with the steps above, then run the previous image: `docker compose up -d` after retagging `dns-allowlist:previous` as `dns-allowlist:local`, or check out the previous source and rebuild.

To stop using this server on the LAN, restore the router DNS settings you noted before the rollout, renew DHCP leases, then `docker compose down`. Details are in [docs/LAN.md](docs/LAN.md#going-back).

The releases that add learning mode (schema 2), the request portal (schema 3), saved upstream resolvers (schema 4),
learned allow rules (schema 5) and imported blocklists (schema 6) upgrade the database on first start, even if you leave
those features off. Blocklist mode stays off after that upgrade.

## Security notes

- Passwords are hashed with scrypt; session tokens are stored hashed. Sessions end after 1 hour idle or 12 hours.
- Forms need a per-session token and a same-origin request. The `Host` header is checked to stop DNS rebinding.
- Passwords, cookies and API keys are never logged. The query log leaves out client addresses.
- The queue, logs, history, rate limiters, TCP connections and in-flight queries are all bounded. When the queue is full, new names are
  handled as usual (refused in strict mode, forwarded in learning or blocklist mode) but not queued, and the dashboard says so.
  Automatic allows from learning mode use the same kind of bounded background queue.
- The container runs without root, capabilities or a writable root filesystem.
- `OPENAI_API_KEY` in `.env` is visible to anyone who can run `docker inspect`. `OPENAI_API_KEY_FILE` reads a mounted
  file instead; add both the mount and the variable in a Compose override file.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Operations

Most settings are in [.env.example](.env.example). Apply those changes with `docker compose up -d`. DNS mode, imported
blocklists and the upstream resolver list are changed in the dashboard and do not need a restart.

```sh
docker compose logs -f app
```

## Development

```sh
python3 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements-dev.txt
.venv/bin/python -m pytest -q      # real sockets, synthetic upstream, fake OpenAI; no internet needed
sh trial/smoke.sh                  # the same ideas against the real container
```

GitHub Actions runs the same tests and the isolated smoke check with read-only repository permissions.

The OpenAI adapter has been tested only against a local fake. Check one name in `manual` mode before relying on it.

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). This project is released under the [MIT License](LICENSE).

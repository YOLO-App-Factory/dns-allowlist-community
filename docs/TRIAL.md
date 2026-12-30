# Isolated trial

The trial uses a synthetic upstream that knows only `example.com`, `example.net` and `example.org` names. It changes no
DNS setting on your computer and sends no real queries. It ignores your `.env`. `trial/trial.env` is tracked because it
holds only synthetic settings: the mock upstream at `127.0.0.1:5399`, with AI and automatic approval off.

```sh
alias trial='docker compose --env-file trial/trial.env -f compose.yaml -f compose.trial.yaml -p dns-allowlist-trial'
trial up -d --build --wait
trial exec app python -m dnsallow set-password
```

Open <http://127.0.0.1:8053> and sign in. Then walk through one decision of each kind:

```sh
dig @127.0.0.1 -p 5300 www.example.com        # REFUSED: allow it under Pending, ask again: 192.0.2.10
dig @127.0.0.1 -p 5300 +tcp www.example.com   # the same over TCP
dig @127.0.0.1 -p 5300 shop.example.com       # REFUSED: deny it; it stays refused and is not queued again
dig @127.0.0.1 -p 5300 app.example.com        # allow it, ask again: still REFUSED,
                                              # because its alias edge.example.net now needs a decision
dig @127.0.0.1 -p 5300 x.dname.example.com    # refused even when every name is allowed (DNAME)
```

To see learning mode, choose **Settings > Turn on learning mode**, then:

```sh
dig @127.0.0.1 -p 5300 deep.example.com       # answered; after a moment it and its alias targets appear under Rules as Learned
dig @127.0.0.1 -p 5300 shop.example.com       # answered, even though you denied it; the deny is kept and not learned over
dig @127.0.0.1 -p 5300 missing.example.com    # NXDOMAIN; not learned, logged, not left in Pending
```

The query log shows the first successful unknown name as "Forwarded" and the denied name as "Forwarded, would refuse".
Pending stays empty. Names that were already waiting when you turned learning on become Learned allows. A successful
lookup is not a safety check. **Return to strict mode**: learned names keep resolving, the denied name is refused again,
and saved rules were not deleted. An unsuccessful lookup is refused again and queued then.

To see blocklist mode, choose **Settings > Blocklist**, then:

```sh
dig @127.0.0.1 -p 5300 www.example.com        # answered; unknown names resolve in this mode
```

Paste `0.0.0.0 shop.example.com` under **Settings > Imported blocklist** and query `shop.example.com` again: `REFUSED`.
The imported entry is listed under **Rules** as Imported. An administrator allow for that exact name is an exception.
**Return to strict mode** afterwards if you want unknown names refused again. An upgrade does not turn blocklist mode on.

To copy the trial policy, open **Transfer**, download JSON, then preview and confirm a merge on another signed-in dashboard. Learning mode skips pending names in that file.

Remove the trial and its data with `trial down -v`.

If a port is taken, put `DNS_HOST_PORT=...` or `ADMIN_HOST_PORT=...` in front of `trial up`.
`sh trial/smoke.sh` runs an automated version of this, without learning mode, in its own project and cleans up afterwards.

# Live trial with learning mode

The isolated trial cannot answer real names: `compose.trial.yaml` always selects the synthetic upstream, whatever your
`.env` says. For a live trial, leave that file out and set a real resolver in `.env`:

```sh
UPSTREAM_DNS=192.168.1.1      # your resolver's IP address; it must not lead back to this server
```

Use a separate project name so that the live trial has its own database:

```sh
alias live='docker compose -f compose.yaml -p dns-allowlist-live'
live up -d --build --wait
live exec app python -m dnsallow set-password
```

Stop the isolated trial first, or choose other ports as above. If you keep port bindings or `ADMIN_HOSTS` in an override
file of your own, add it with another `-f` after `compose.yaml`.

1. Sign in and check under **Settings** that the upstream resolvers are the real ones. The environment default is used
   until you save a different list there. The server starts in strict mode.
2. Add the denies you already know under **Rules**. They are kept, and learning mode logs when it would have applied them.
3. Turn on learning mode and point one test device at the server ([LAN.md](LAN.md)). Use it normally for a few days.
   Learning mode forwards valid queries even when a saved rule would deny them. Check **Query log** for
   "Forwarded, would refuse", `NXDOMAIN` and resolver errors. Waiting names and successful lookups of unknown public
   names add exact-name allows; that is not a safety check. Pending stays empty. AI is not required for this.
4. Review **Rules** for entries marked Learned, and **Query log** for lookups that did not succeed or names that cannot
   become rules. With `AI_MODE=background`, names are not left in Pending while learning is on.
5. Return to strict mode. Saved rules apply again, including names that were learned. Anything that did not become a
   learned allow is refused and appears in Pending again. Deny or revoke a learned name if it should not stay allowed.

Learning mode stays on across restarts and updates until you switch it off.

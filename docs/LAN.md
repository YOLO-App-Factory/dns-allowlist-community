# LAN rollout

Until you do this, only the machine itself can reach the server. Go one device at a time: with an empty allowlist, a
device that uses this server can reach almost nothing by name.

## 1. Prepare

- Give the server a fixed LAN address. The examples use `192.168.1.10`.
- Build up rules on loopback first (`dig @127.0.0.1 -p 5300 ...`).
- Write down your router's current DNS settings. That is your way back.
- Keep the server's own system DNS on another resolver. Otherwise image pulls, updates and `api.openai.com` depend on
  the allowlist, and an upstream that leads back here causes a loop.

## 2. Publish DNS on the LAN address

In `.env`:

```sh
DNS_BIND=192.168.1.10
DNS_HOST_PORT=53
ALLOWED_CLIENTS=127.0.0.0/8,172.16.0.0/12,192.168.1.0/24
```

Keep the Docker network range in `ALLOWED_CLIENTS` (often `172.16.0.0/12`), because Docker can present clients as its
gateway. When it does, they also share one `CLIENT_QPS` budget; raise it if Overview shows rate limiting.

Bind the specific address, not `0.0.0.0`. That avoids clashes with `systemd-resolved` and unwanted interfaces.
Then run `docker compose up -d --wait` and test from another device: `dig @192.168.1.10 www.example.com`.

**Never forward port 53 from the internet.** Docker's published ports bypass `ufw` and similar host firewalls, so check
your router, and filter in the `DOCKER-USER` chain if the host has a public address.

## 3. Reach the dashboard

It stays on loopback. From another computer, use a tunnel and open <http://127.0.0.1:8053>:

```sh
ssh -L 8053:127.0.0.1:8053 user@192.168.1.10
```

For permanent access, put an HTTPS reverse proxy on the same host. Forward the original `Host` header, set
`ADMIN_HOSTS` to that hostname and `COOKIE_SECURE=true`. All sign-ins then share one attempt limit, as they come from the
proxy. Do not publish the dashboard over plain HTTP.

### Let people request domains

The optional [request portal](../README.md#request-portal) shares the dashboard's port, so on loopback nobody else can open
it. To offer it to the LAN:

1. Set `REQUEST_PORTAL=true`, and add the hostname or address people will use to `ADMIN_HOSTS`. Other hosts are refused.
2. Use the HTTPS reverse proxy described above. To keep the dashboard off the LAN, let the proxy pass only
   `/request-access` and `/static/`. Publishing the port directly also exposes the sign-in page.
3. Allow the portal's own hostname under **Rules** if devices look it up through this server.
4. Give people the full link, such as `https://dns.example.com/request-access`, to bookmark. DNS cannot send them there
   from a blocked HTTPS site, and this server does not try to.

**Do not expose it to the internet.** The server checks the address it sees, and behind a proxy or Docker's gateway that is
a private one. If the proxy sends `X-Forwarded-For`, a public address in it is refused, but limit the proxy to the LAN as
well. Clients that arrive through one proxy or gateway share a single request limit.

## 4. Move devices over

1. Set one test device's DNS to `192.168.1.10` by hand and use it normally for a few days. Expect to approve many names,
   including the alias targets of content networks.
   To avoid breaking the device meanwhile, you can turn on [learning mode](../README.md#learning-mode) for this phase,
   or later choose [blocklist mode](../README.md#blocklist-mode) if you want unknown names to resolve and only denies to apply.
   It forwards valid queries, logs what saved rules would have refused, and adds exact-name allows for waiting names and
   unknown public names that resolve successfully. Unsuccessful lookups are logged, not queued. That is not a safety
   check: review Rules and deny anything that should not stay. Return to strict when the learned list looks complete.
   The mode applies to every device that uses this server.
2. Then change the DNS server that your router hands out by DHCP.
3. **Do not add a second DNS server.** After a refusal many devices simply ask the other one, which skips the policy.
4. Check IPv6. Routers often announce their own IPv6 DNS address, which is another way around.

## 5. Close the common gaps (on your router or firewall)

- Block outgoing port 53 (UDP and TCP) and 853 (DoT, DoQ) from every device except this server.
- DoH looks like normal HTTPS. Turn it off through device or browser management, or block known DoH servers. No block
  list is complete.
- iCloud Private Relay and VPN apps bypass DNS policy. Deny `mask.icloud.com` and `mask-h2.icloud.com`, and manage VPNs on
  the devices.

## Going back

Restore the DNS settings you noted on the router, renew the DHCP lease on devices (or reconnect them), then run
`docker compose down`. Your rules stay in the volume.

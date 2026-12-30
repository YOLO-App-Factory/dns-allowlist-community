# Security policy

## Supported versions

Security fixes are applied to the latest release of this repository.

## Reporting a vulnerability

Please report suspected vulnerabilities privately. Use GitHub's private vulnerability reporting for [YOLO-App-Factory/dns-allowlist-community](https://github.com/YOLO-App-Factory/dns-allowlist-community/security/advisories/new) once that repository is public. If private reporting is not available, contact the maintainers through a private GitHub channel rather than a public issue.

Include:

- the version or commit
- the deployment mode (loopback trial, LAN DNS, request portal, AI)
- steps to reproduce
- the impact you observed

Do not include real passwords, API keys, database dumps or query logs from a live network.

## Deployment expectations

This server is meant for a trusted LAN, not as a public DNS or web service.

- Keep the dashboard on `127.0.0.1`. Reach it from another computer through an SSH tunnel or an HTTPS reverse proxy on the same host.
- Bind DNS to a specific LAN address when you are ready. Never forward port 53 from the internet. Docker published ports can bypass host firewalls such as `ufw`.
- Do not add a second DNS server for clients. Many devices retry the other resolver after a refusal and skip this policy.
- Learning mode is observation-only and is not protection. Blocklist mode resolves unknown names. Strict allowlist mode is the default.
- `OPENAI_API_KEY` in `.env` is visible to anyone who can run `docker inspect`. Prefer `OPENAI_API_KEY_FILE` with a mounted file.
- Treat `.env`, backups and the Docker volume as sensitive. They can contain rules, pending names, query logs and password hashes.

See [docs/LAN.md](docs/LAN.md) and the security notes in [README.md](README.md).

# Contributing

Thank you for helping with DNS Allowlist Community.

## Development setup

This project targets Python 3.14, matching the container image.

```sh
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

The tests use real sockets, a synthetic upstream and a fake OpenAI endpoint. They do not need internet access after the hashed dependencies are installed.

To exercise the container with synthetic data:

```sh
sh trial/smoke.sh
```

That script needs Docker, `dig` and `curl`. It builds the image, uses `trial/trial.env`, and removes only its own Compose project.

## Making a change

1. Keep the three DNS modes exclusive, and leave strict allowlist mode as the default. An upgrade must not turn learning or blocklist mode on.
2. Keep DNS and the dashboard on loopback unless the operator deliberately changes `DNS_BIND`. Do not document or default to publishing the dashboard on the LAN over plain HTTP.
3. Preserve the existing safety behaviour: deny wins in strict mode, alias targets need approval, answers are rebuilt, queues and rate limits stay bounded, and AI never allows a name on its own.
4. Add or update tests for behaviour you change. Prefer synthetic names (`example.com`, `example.net`, `example.org`) and documentation addresses.
5. Do not commit `.env`, API keys, passwords, database files or real network details. `trial/trial.env` is tracked because it contains only the synthetic trial upstream `127.0.0.1:5399`.

## Pull requests

Describe the user-visible effect, the tests you ran, and any change to modes, storage schema or deployment defaults. If the database schema changes, document the upgrade and the backup needed before it.

## Security issues

Do not open a public issue for a vulnerability. Follow [SECURITY.md](SECURITY.md).

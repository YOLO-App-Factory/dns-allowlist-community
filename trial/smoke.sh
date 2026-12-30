#!/bin/sh
# End-to-end check of the isolated trial with synthetic data. Removes only its own project.
# Needs docker, dig and curl.   sh trial/smoke.sh          (KEEP=1 leaves the trial running)
set -eu
cd "$(dirname "$0")/.."
dc() { docker compose --env-file trial/trial.env -f compose.yaml -f compose.trial.yaml -p dns-allowlist-smoke "$@"; }
jar=$(mktemp)
cleanup() { rm -f "$jar"; [ -n "${KEEP:-}" ] || dc down -v --timeout 5 >/dev/null 2>&1; }
trap cleanup EXIT
export DNS_HOST_PORT="${DNS_HOST_PORT:-5310}" ADMIN_HOST_PORT="${ADMIN_HOST_PORT:-8063}"
web="http://127.0.0.1:$ADMIN_HOST_PORT"
password="smoke-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
ask() { dig +time=2 +tries=1 @127.0.0.1 -p "$DNS_HOST_PORT" "$@" | sed -n 's/.*status: \([A-Z]*\),.*/\1/p'; }
expect() { [ "$2" = "$3" ] && echo "ok   $1 ($3)" || { echo "FAIL $1: wanted $2, got $3"; exit 1; }; }
post() { # path page data...
  path=$1 page=$2; shift 2
  token=$(curl -s -b "$jar" -c "$jar" "$web$page" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -1)
  curl -s -o /dev/null -w '%{http_code}' -b "$jar" -c "$jar" --data-urlencode "csrf=$token" "$@" "$web$path"
}
dc up -d --build --wait --quiet-pull
printf '%s\n' "$password" | dc exec -T app python -m dnsallow set-password --stdin

expect "unknown name, UDP" REFUSED "$(ask www.example.com)"
expect "unknown name, TCP" REFUSED "$(ask +tcp www.example.com)"
expect "sign in" 303 "$(post /login /login --data-urlencode "password=$password")"
expect "allow" 303 "$(post /pending /pending -d one=allow:www.example.com)"
expect "allowed name, UDP" NOERROR "$(ask www.example.com)"
expect "allowed name, TCP" NOERROR "$(ask +tcp www.example.com)"
expect "allow name with alias" 303 "$(post /pending /rules -d one=allow:app.example.com)"
expect "alias target unknown" REFUSED "$(ask app.example.com)"
sleep 1
expect "allow alias target" 303 "$(post /pending /rules -d one=allow:edge.example.net)"
expect "alias chain approved" NOERROR "$(ask app.example.com)"
expect "deny" 303 "$(post /pending /rules -d one=deny:shop.example.com)"
expect "denied name" REFUSED "$(ask shop.example.com)"
ask later.example.org >/dev/null; sleep 2
dc kill -s KILL app >/dev/null 2>&1
dc up -d --wait --force-recreate >/dev/null 2>&1
expect "allow survives kill and recreate" NOERROR "$(ask www.example.com)"
expect "deny survives" REFUSED "$(ask shop.example.com)"
expect "session and queue survive" 1 "$(curl -s -b "$jar" "$web/pending" | grep -c 'value="allow:later.example.org"')"
expect "nothing but loopback is published" "" "$(docker port "$(dc ps -q app)" | grep -v ' 127.0.0.1:' || true)"
expect "password not in logs" 0 "$(dc logs 2>&1 | grep -c "$password" || true)"
echo "all checks passed"

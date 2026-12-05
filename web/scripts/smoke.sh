#!/bin/bash
# Live smoke test of the web proxy security boundary (C25).
#
# Needs: a built web app (`npm run build`) and a running gateway at
# $AGENTSHIELD_API_URL whose keys are $AGENTSHIELD_API_KEY/_ADMIN_KEY.
# Starts `next start` on $SMOKE_PORT (default 3100) with generated
# passwords, checks the boundary, stops it. Exits non-zero on any failure.
set -u
cd "$(dirname "$0")/.."
PORT="${SMOKE_PORT:-3100}"
B="http://127.0.0.1:$PORT"
gen() { node -e 'console.log(require("crypto").randomBytes(24).toString("base64url"))'; }
export ADMIN_PASSWORD="$(gen)" OPERATOR_PASSWORD="$(gen)" PUBLIC_ORIGIN="$B"
WORK="$(mktemp -d)"
export ASG_SESSION_STORE="$WORK/sessions.json"
fail=0

start() {
  setsid node_modules/.bin/next start -p "$PORT" > "$WORK/next-$1.log" 2>&1 &
  NPID=$!
  for _ in $(seq 1 120); do curl -s -o /dev/null "$B/login" && return 0; sleep 0.5; done
  echo "web did not start"; cat "$WORK/next-$1.log"; exit 1
}
stop() { kill -- -"$NPID" 2>/dev/null; wait "$NPID" 2>/dev/null; sleep 1; }
expect() {  # name expected actual
  if [ "$2" = "$3" ]; then echo "PASS $1 ($3)"; else echo "FAIL $1: expected $2, got $3"; fail=1; fi
}
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
J=(-H "content-type: application/json" -H "origin: $B")

start 1
expect "page gate: /workspace without session redirects" 307 "$(code "$B/workspace")"
expect "data route without session" 401 "$(code "$B/api/v1/audit")"
expect "public health" 200 "$(code "$B/api/health")"
expect "allowlist: unknown route" 404 "$(code "$B/api/v1/admin/secret-thing")"
expect "allowlist: prefix of a real route" 404 "$(code "$B/api/v1/audit/extra")"
expect "allowlist: wrong method" 404 "$(code -X DELETE "$B/api/v1/audit")"
expect "traversal: encoded dot-dot" 404 "$(code --path-as-is "$B/api/v1/%2e%2e/admin/enforce")"
expect "traversal: encoded slash" 404 "$(code --path-as-is "$B/api/v1%2Faudit")"
expect "CSRF: login without Origin" 403 "$(code -H 'content-type: application/json' -d "{\"password\":\"$ADMIN_PASSWORD\"}" "$B/api/admin/login")"
expect "CSRF: login from another origin" 403 "$(code -H 'content-type: application/json' -H 'origin: https://evil.example' -d "{\"password\":\"$ADMIN_PASSWORD\"}" "$B/api/admin/login")"
expect "login: wrong password" 401 "$(code "${J[@]}" -d '{"password":"definitely-not-the-password"}' "$B/api/admin/login")"
expect "login: operator" 200 "$(code -c "$WORK/op" "${J[@]}" -d "{\"password\":\"$OPERATOR_PASSWORD\"}" "$B/api/admin/login")"
expect "operator: data route" 200 "$(code -b "$WORK/op" "$B/api/v1/audit")"
expect "operator: admin route refused" 403 "$(code -b "$WORK/op" "$B/api/v1/approvals/pending")"
expect "login: admin" 200 "$(code -c "$WORK/ad" "${J[@]}" -d "{\"password\":\"$ADMIN_PASSWORD\"}" "$B/api/admin/login")"
expect "admin: admin route" 200 "$(code -b "$WORK/ad" "$B/api/v1/approvals/pending")"
head -c 70000 /dev/zero | tr '\0' 'a' > "$WORK/big"
expect "body cap: 70 KB JSON body" 413 "$(code -b "$WORK/ad" "${J[@]}" --data-binary @"$WORK/big" "$B/api/v1/check")"
expect "content type: non-JSON body" 415 "$(code -b "$WORK/ad" -H "origin: $B" -H 'content-type: text/plain' -d 'x' "$B/api/v1/check")"
TOKEN="$(awk '/asg_admin/{print $NF}' "$WORK/ad")"
code -b "$WORK/ad" -X POST -H "origin: $B" "$B/api/admin/logout" > /dev/null
expect "logout: replayed cookie rejected" 401 "$(code -H "cookie: asg_admin=$TOKEN" "$B/api/v1/approvals/pending")"
expect "CSP header on /" 1 "$(curl -sI "$B/" | grep -ci '^content-security-policy: default-src')"
stop

start 2
expect "operator session survives a web restart" 200 "$(code -b "$WORK/op" "$B/api/v1/audit")"
expect "logged-out cookie stays dead after restart" 401 "$(code -H "cookie: asg_admin=$TOKEN" "$B/api/v1/approvals/pending")"
stop

ADMIN_PASSWORD=short timeout 60 node_modules/.bin/next start -p "$PORT" > "$WORK/next-bad.log" 2>&1
expect "startup refuses a short ADMIN_PASSWORD" 1 "$?"

rm -rf "$WORK"
[ "$fail" = 0 ] && echo "SMOKE OK" || echo "SMOKE FAILED"
exit "$fail"

#!/bin/sh
# AgentShield gateway container entrypoint.
#
# - State dir (audit log, approvals, nonce/rate store, enforce switch) is
#   /var/agentshield. Platform volumes (Render disk, Railway volume) mount
#   root-owned, so the entrypoint starts as root, makes the dir writable for
#   `appuser`, then drops privileges before starting uvicorn (C12, M92).
# - Workers: AGENTSHIELD_WORKERS (default 2). All workers share the state
#   dir: the audit chain is file-locked, nonces and rate counters live in
#   one SQLite store, enforce/policy changes are picked up by every worker.
# - Harness secret: generated here if unset, BEFORE uvicorn starts, so every
#   worker of this container shares it. Replicas must be given one explicit
#   shared value (compose / Render / Railway do this) (M94).
set -eu

STATE_DIR="${AGENTSHIELD_STATE_DIR:-/var/agentshield}"
if [ "$(id -u)" = "0" ]; then
  mkdir -p "$STATE_DIR"
  chown appuser:appuser "$STATE_DIR"
  exec setpriv --reuid=appuser --regid=appuser --init-groups "$0" "$@"
fi

# Seed a shared, editable policy file on the volume when asked to (compose
# replicas publish policy changes there). Explicit opt-in, never implicit.
if [ -n "${AGENTSHIELD_POLICY_SEED_FROM:-}" ] && [ -n "${AGENTSHIELD_POLICY_PATH:-}" ] \
   && [ ! -e "$AGENTSHIELD_POLICY_PATH" ]; then
  mkdir -p "$(dirname "$AGENTSHIELD_POLICY_PATH")"
  tmp="$AGENTSHIELD_POLICY_PATH.$$.tmp"
  cp "$AGENTSHIELD_POLICY_SEED_FROM" "$tmp"
  # mv -n: if another replica seeded it first, keep theirs.
  mv -n "$tmp" "$AGENTSHIELD_POLICY_PATH"; rm -f "$tmp"
fi

if [ -z "${AGENTSHIELD_HARNESS_SECRET:-}" ]; then
  AGENTSHIELD_HARNESS_SECRET="$(python -c 'import secrets; print(secrets.token_hex(32))')"
  export AGENTSHIELD_HARNESS_SECRET
  echo "[entrypoint] AGENTSHIELD_HARNESS_SECRET was not set; generated one for this container (all its workers share it). Tokens do not survive a restart and do not verify on other replicas: set one shared value for real deployments." >&2
fi

WORKERS="${AGENTSHIELD_WORKERS:-2}"
case "$WORKERS" in
  ''|*[!0-9]*|0) echo "[entrypoint] AGENTSHIELD_WORKERS must be a positive integer, got '$WORKERS'" >&2; exit 2 ;;
esac

exec uvicorn agentshield.gateway.app:app \
  --host "${AGENTSHIELD_BIND_HOST:-0.0.0.0}" \
  --port "${PORT:-8000}" \
  --workers "$WORKERS"

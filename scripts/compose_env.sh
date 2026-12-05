#!/bin/sh
# Write ./.env for `docker compose up` with freshly generated secrets.
# .env is git-ignored and created mode 600. Refuses to overwrite.
set -eu
cd "$(dirname "$0")/.."
if [ -e .env ]; then
  echo ".env already exists; delete it first to regenerate" >&2
  exit 1
fi
gen() { python3 -c 'import secrets; print(secrets.token_urlsafe(32))'; }
umask 077
cat > .env <<ENV
AGENTSHIELD_HARNESS_SECRET=$(gen)
AGENTSHIELD_API_KEY=$(gen)
AGENTSHIELD_ADMIN_KEY=$(gen)
AGENTSHIELD_AUDIT_HMAC_KEY=$(gen)
ADMIN_PASSWORD=$(gen)
OPERATOR_PASSWORD=$(gen)
POSTGRES_PASSWORD=$(gen)
REDIS_PASSWORD=$(gen)
ENV
echo "wrote .env (mode 600). Sign in at http://localhost:3000/login with ADMIN_PASSWORD or OPERATOR_PASSWORD from .env."

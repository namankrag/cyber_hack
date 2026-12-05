#!/bin/sh
# Semgrep SAST gate (Linux/macOS; replaces the old Windows-only .ps1, M102).
# Semgrep pins its own dependencies, so it lives in an isolated venv and
# never touches the project environment. Exits non-zero on any finding.
#
# Planted fixtures (patchproof/vulnbank, patchproof/shopapi) are excluded:
# they are vulnerable on purpose and gated by PatchProof itself.
set -eu
cd "$(dirname "$0")/.."
VENV="${SEMGREP_VENV:-.semgrep-venv}"
[ -x "$VENV/bin/semgrep" ] || { python3 -m venv "$VENV" && "$VENV/bin/pip" install -q "semgrep==${SEMGREP_VERSION:-1.188.0}"; }
exec "$VENV/bin/semgrep" scan --metrics=off --disable-version-check --error \
  --config p/python --config p/owasp-top-ten --config p/security-audit \
  --exclude patchproof/vulnbank --exclude patchproof/shopapi \
  --exclude web/node_modules --exclude "$VENV" \
  "$@" .

"""Keep the test run hermetic.

``agentshield.config`` loads ``./.env`` into the process environment when it
builds a Config. On a developer machine that file holds real API keys, a
harness secret and a deeper detector stack; letting it leak into tests makes
results depend on whose laptop runs them (and can call paid LLM APIs). Tests
set every variable they need explicitly via monkeypatch instead.

This runs at collection time, before any test module builds a gateway.
"""
import agentshield.config as _config

_config._load_dotenv = lambda: None

# The gateway fails closed by default (no keys -> 401, no harness secret ->
# claims UNTRUSTED). The suite opts into local dev mode explicitly; tests of
# the secure default delete this variable with monkeypatch.
import os as _os

_os.environ.setdefault("AGENTSHIELD_INSECURE_DEV", "1")
# Gateway tests reload the app often; no background pipeline warm-up there.
_os.environ.setdefault("AGENTSHIELD_DOCLAB_WARMUP", "0")

# Approvals now persist and are honoured by every check, so tests must not
# share the repo-root audit/approvals files across runs.
import tempfile as _tempfile

_os.environ.setdefault("AGENTSHIELD_AUDIT_PATH", _os.path.join(
    _tempfile.mkdtemp(prefix="agentshield-tests-"), "audit.log.jsonl"))


def dev_headers(monkeypatch) -> dict:
    """Admin routes always need a key now (C4). Helpers that used to build a
    keyless client get a test key here; helpers that set their own keys
    keep full control of headers. Call BEFORE reloading the gateway."""
    if _os.environ.get("AGENTSHIELD_API_KEY") or _os.environ.get("AGENTSHIELD_ADMIN_KEY"):
        return {}
    monkeypatch.setenv("AGENTSHIELD_API_KEY", "dev-test-key")
    return {"x-api-key": "dev-test-key"}

"""Runtime configuration, read from environment (with .env support).

Validation is strict and happens at startup: an empty detector list, an
out-of-range threshold, or an unknown detector name raises immediately rather
than silently degrading enforcement.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

_VALID_DETECTORS = {"heuristic", "llm"}
_PKG_DIR = Path(__file__).resolve().parent

#: Built-in redaction keys. AGENTSHIELD_REDACT_KEYS EXTENDS this list (M20);
#: it can never un-redact a built-in.
DEFAULT_REDACT_KEYS = [
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "api_secret", "password_hash", "api-key", "api-secret",
    "access_token", "client_secret", "refresh_token", "private_key",
    "session_key", "id_token",
    "authorization", "auth", "credential", "credentials", "ssn",
    "card", "cvv", "pin",
]


def parse_dotenv(text: str) -> dict[str, str]:
    """Parse .env text with python-dotenv: `export ` prefixes, quotes and
    trailing comments are handled correctly (M22)."""
    import io

    from dotenv import dotenv_values

    return {k: v for k, v in dotenv_values(stream=io.StringIO(text)).items()
            if v is not None}


def env_file_path() -> Path:
    """AGENTSHIELD_ENV_FILE if set (must exist), else ./.env."""
    explicit = os.getenv("AGENTSHIELD_ENV_FILE")
    if explicit:
        p = Path(explicit)
        if not p.is_file():
            raise FileNotFoundError(f"AGENTSHIELD_ENV_FILE={explicit!r} does not exist")
        return p
    return Path(".env")


def _load_dotenv() -> None:
    """Load the env file into os.environ. Never overrides real env vars."""
    env_path = env_file_path()
    if not env_path.exists():
        return
    for key, value in parse_dotenv(env_path.read_text(encoding="utf-8")).items():
        if key not in os.environ:
            os.environ[key] = value


def _resolve_policy_path(raw: str | None) -> str:
    """Find the policy file (C11).

    Explicitly set AGENTSHIELD_POLICY_PATH that does not exist -> fail
    loudly. The packaged default is used ONLY when the variable is unset and
    the conventional policies/default.yaml is not present.
    """
    if raw:
        if not Path(raw).exists():
            raise FileNotFoundError(
                f"AGENTSHIELD_POLICY_PATH is set to {raw!r} but that file does "
                "not exist; refusing to start under the packaged default policy "
                "instead. Fix the path or unset the variable.")
        return raw
    local = Path("policies/default.yaml")
    if local.exists():
        return str(local)
    return str(_PKG_DIR / "data" / "default_policy.yaml")


def _float_env(name: str, default: str) -> float:
    raw = (os.getenv(name) or default).strip()
    try:
        return float(raw)
    except ValueError:
        raise ValueError(f"{name}={raw!r} is not a number") from None


@dataclass
class Config:
    detectors: list[str] = field(default_factory=lambda: ["heuristic"])
    llm_provider: str = "gemini"
    injection_threshold: float = 0.5
    policy_path: str = "policies/default.yaml"
    audit_path: str = "audit.log.jsonl"

    # Security / operational
    api_key: str | None = None            # if set, required to call the HTTP gateway
    admin_key: str | None = None          # if set, required for /v1/admin/* instead of api_key
    redact_keys: list[str] = field(default_factory=lambda: list(DEFAULT_REDACT_KEYS))
    llm_timeout_s: float = 8.0

    def __post_init__(self) -> None:
        if not self.detectors:
            raise ValueError(
                "No detectors configured (AGENTSHIELD_DETECTORS is empty). "
                "Refusing to start: a gateway with no detector would silently "
                "under-enforce."
            )
        unknown = sorted(set(self.detectors) - _VALID_DETECTORS)
        if unknown:
            raise ValueError(
                f"Unknown detector(s) {unknown}; valid: {sorted(_VALID_DETECTORS)}"
            )
        if not self.llm_timeout_s > 0:
            raise ValueError(f"llm_timeout_s must be > 0, got {self.llm_timeout_s}")
        if not 0.0 <= self.injection_threshold <= 1.0:
            raise ValueError(
                f"injection_threshold must be in [0.0, 1.0], got "
                f"{self.injection_threshold}"
            )

    @classmethod
    def from_env(cls) -> "Config":
        _load_dotenv()
        detectors = [
            d.strip().lower()
            for d in os.getenv("AGENTSHIELD_DETECTORS", "heuristic").split(",")
            if d.strip()
        ]
        redact_env = os.getenv("AGENTSHIELD_REDACT_KEYS")
        kwargs = dict(
            detectors=detectors,
            llm_provider=os.getenv("AGENTSHIELD_LLM_PROVIDER", "gemini"),
            injection_threshold=_float_env("AGENTSHIELD_INJECTION_THRESHOLD", "0.5"),
            policy_path=_resolve_policy_path(os.getenv("AGENTSHIELD_POLICY_PATH")),
            audit_path=os.getenv("AGENTSHIELD_AUDIT_PATH", "audit.log.jsonl"),
            api_key=os.getenv("AGENTSHIELD_API_KEY") or None,
            admin_key=os.getenv("AGENTSHIELD_ADMIN_KEY") or None,
            llm_timeout_s=_float_env("AGENTSHIELD_LLM_TIMEOUT_S", "8.0"),
        )
        if redact_env is not None:
            extra = [k.strip().lower() for k in redact_env.split(",") if k.strip()]
            kwargs["redact_keys"] = DEFAULT_REDACT_KEYS + [
                k for k in extra if k not in DEFAULT_REDACT_KEYS]
        if kwargs["api_key"] is not None and not os.getenv("AGENTSHIELD_HARNESS_SECRET"):
            # Half-secured: HTTP auth is on, but no provenance tokens can be
            # verified, so every self-asserted source resolves UNTRUSTED.
            logging.getLogger(__name__).warning(
                "AGENTSHIELD_API_KEY is set but AGENTSHIELD_HARNESS_SECRET is "
                "not: provenance tokens cannot be verified, so self-asserted "
                "sources resolve UNTRUSTED. Set the harness secret in any real "
                "deployment.")
        return cls(**kwargs)

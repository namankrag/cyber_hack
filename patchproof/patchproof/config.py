""".env loader so GEMINI_API_KEY / GROQ_API_KEY can live in a file.

Uses python-dotenv (quotes, `export `, trailing comments handled). The file
is AGENTSHIELD_ENV_FILE when set (it must exist), else ./.env. Real
environment variables are never overridden.
"""
from __future__ import annotations

import os
from pathlib import Path


def load_dotenv(path: str | None = None) -> None:
    from dotenv import dotenv_values

    explicit = path or os.getenv("AGENTSHIELD_ENV_FILE")
    p = Path(explicit or ".env")
    if explicit and not p.is_file():
        raise FileNotFoundError(f"env file {str(p)!r} does not exist")
    if not p.exists():
        return
    for k, v in dotenv_values(p).items():
        if v is not None and k not in os.environ:
            os.environ[k] = v

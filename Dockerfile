# AgentShield demo image: FastAPI gateway + local RAG (no API keys needed).
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HF_HOME=/tmp/hf-cache

WORKDIR /app
# requirements.txt is the declared source; requirements.lock is the
# pip-compile'd, hash-pinned build input (audit M9). Re-lock with:
#   pip-compile --generate-hashes requirements.txt -o requirements.lock
COPY requirements.lock requirements-backends.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
# Postgres/Redis drivers for the shared backends (M90), hash-pinned too.
ARG INSTALL_BACKENDS=0
RUN if [ "$INSTALL_BACKENDS" = "1" ]; then pip install --no-cache-dir --require-hashes -r requirements-backends.lock; fi
COPY . .
# Build-time evidence manifest (B6): records commit/date/test counts for
# the console evidence page. The gateway never shells out to git at request
# time, so the image stamps its own provenance here (CI passes GITHUB_SHA;
# Render can pass RENDER_GIT_COMMIT as a build arg; pass PYTEST_COUNT to
# record the suite count instead of "not recorded").
ARG BUILD_COMMIT=""
ARG RENDER_GIT_COMMIT=""
ARG GITHUB_SHA=""
ARG PYTEST_COUNT=""
RUN if [ -n "$PYTEST_COUNT" ]; then python scripts/write_build_info.py --pytest-count "$PYTEST_COUNT"; else python scripts/write_build_info.py; fi \
 && python -c "from agentshield.gateway.evidence import build_info; print(build_info())"

# Pre-warm: verify the RAG corpus ingests (offline embedding by default, no
# model download) and the policy loads, so the first demo request is instant.
# Set AGENTSHIELD_RAG_EMBEDDING=onnx to use Chroma's model-based embedding.
RUN python -c "from agentshield.rag.store import RagStore; s=RagStore(collection='warmup'); print('corpus docs:', s.ingest())" \
 && python -c "from agentshield.engine_factory import AgentShield; s=AgentShield(); print('policy tools:', sorted(s.policy.tools))"

# Runtime state lives on a volume at /var/agentshield (C12, M90, M92): audit
# trail, approvals, nonce/rate store, enforce switch. The entrypoint starts
# as root only to make a freshly mounted (root-owned) volume writable, then
# drops to appuser before uvicorn runs.
ENV AGENTSHIELD_AUDIT_PATH=/var/agentshield/audit.log.jsonl \
    AGENTSHIELD_REDTEAM_AUDIT_PATH=/var/agentshield/audit.redteam.jsonl
RUN useradd -m appuser \
 && mkdir -p /var/agentshield /tmp/hf-cache \
 && chown -R appuser /app /tmp/hf-cache /var/agentshield

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import os,sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ.get('PORT','8000')).status==200 else 1)"
# AGENTSHIELD_BIND_HOST: set to "::" on hosts whose private network is
# IPv6-only (older Railway environments) so sibling services can reach it.
# AGENTSHIELD_WORKERS (default 2) sets uvicorn workers (M87). See
# scripts/entrypoint.sh for the harness-secret and state-dir handling.
CMD ["sh", "/app/scripts/entrypoint.sh"]

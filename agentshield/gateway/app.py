"""FastAPI gateway.

Two distinct roles, kept honest:

  * `/v1/check` is a Policy DECISION Point (PDP). It returns a verdict. It is
    advisory: a caller who ignores the verdict is not stopped here. Unavoidable
    enforcement lives at the execution path — the `guard` PEP (agentshield.enforce)
    and the MCP gateway middleware, which run the tool only on ALLOW.

Security controls (from review):
  * Optional API-key auth (AGENTSHIELD_API_KEY). When set, every endpoint —
    including /v1/audit and /v1/evidence — requires it. The audit trail is
    sensitive and is not exposed unauthenticated.
  * Optional split admin key (AGENTSHIELD_ADMIN_KEY). When set, /v1/admin/*
    requires it instead of the regular API key, so a leaked read key cannot
    flip the global enforcement switch.
  * Provenance is resolved from a trusted HMAC token, NOT from a caller-supplied
    `source` field. Without a valid token (and outside insecure dev mode) a call
    is treated as UNTRUSTED. See agentshield.provenance.
  * `limit` on /v1/audit is bounded.

Run:  uvicorn agentshield.gateway.app:app --reload
Docs: http://127.0.0.1:8000/docs
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field

from . import MAX_BODY_BYTES
from . import evidence as evidence_module
from . import doclab, insights, jobs, mcp_demo, policy_admin, redteam, trust_demo
from .dashboard import PAGE as _DASHBOARD_PAGE
from ..engine_factory import AgentShield
from ..audit.log import redact_and_truncate
from ..models import PolicyReason, ToolCall
from ..engine_factory import AuditWriteError
from ..provenance import (SharedReplayCache, insecure_dev_mode, insecure_dev_opt_in,
                          resolve_detail, set_replay_cache)
from ..shared_state import state_from_env

_DOCS_ON = os.getenv("AGENTSHIELD_ENABLE_DOCS", "0") not in ("0", "")
_log = logging.getLogger("agentshield.gateway")

app = FastAPI(
    title="AgentShield",
    version="0.2.0",
    description="Secure the agent, not just the prompt. "
                "Policy enforcement at the tool-call boundary.",
    # Interactive docs are OFF unless AGENTSHIELD_ENABLE_DOCS=1 (M8): the
    # OpenAPI schema is an info surface and is never exposed by default.
    docs_url="/docs" if _DOCS_ON else None,
    redoc_url="/redoc" if _DOCS_ON else None,
    openapi_url="/openapi.json" if _DOCS_ON else None,
)

# Single shared runtime; the engine itself is stateless per call.
shield = AgentShield()
# Build the isolated red-team runtimes once at startup (B5), not per run.
redteam.prime(shield)
# State shared by every worker / replica: provenance nonces (M31) and the
# rate-limit counters (M32). Raises on a bad backend; never downgrades.
_STATE = state_from_env(shield.audit.path)
set_replay_cache(SharedReplayCache(_STATE))
# Enforcement switch survives restarts (M40) and is shared by workers: each
# request re-reads it (and the policy file) when another process changed it.
_ENFORCE_STATE = Path(str(shield.audit.path) + ".enforce.json")
_DISK_SEEN: dict[str, int | None] = {}


def _mtime(path: Path) -> int | None:
    try:
        return path.stat().st_mtime_ns
    except FileNotFoundError:
        return None


def _sync_from_disk() -> None:
    m = _mtime(_ENFORCE_STATE)
    if m is not None and m != _DISK_SEEN.get("enforce"):
        try:
            shield.enforce = bool(json.loads(_ENFORCE_STATE.read_text())["enforced"])
        except (ValueError, KeyError, OSError) as exc:
            raise RuntimeError(f"cannot read enforcement state {_ENFORCE_STATE}: {exc}") from exc
        _DISK_SEEN["enforce"] = m
    policy = Path(shield.config.policy_path)
    m = _mtime(policy)
    if "policy" not in _DISK_SEEN:
        _DISK_SEEN["policy"] = m
    elif m is not None and m != _DISK_SEEN["policy"]:
        _DISK_SEEN["policy"] = m
        try:
            shield.reload_policy(policy.read_bytes(), source=str(policy))
        except Exception:
            # Keep enforcing the last good rules; the bad file is loud.
            _log.exception("policy file %s changed but failed to load; "
                           "keeping the previous policy", policy)
            return
        doclab._RUNTIMES.clear()
        redteam._RUNTIMES.clear()


_sync_from_disk()

# C19: warm the Document Lab code layer in the background at boot.
if os.getenv("AGENTSHIELD_DOCLAB_WARMUP", "1") not in ("0", "1"):
    raise ValueError("AGENTSHIELD_DOCLAB_WARMUP must be 0 or 1")
if os.getenv("AGENTSHIELD_DOCLAB_WARMUP", "1") == "1":
    import threading as _threading
    _threading.Thread(target=doclab.warm_up, name="doclab-warmup", daemon=True).start()


def _audit_sink_writable() -> tuple[bool, str]:
    """Probe the audit sink without writing a record (C12)."""
    path = shield.audit.path
    try:
        with path.open("a", encoding="utf-8"):
            pass
        return True, ""
    except OSError as exc:
        return False, f"audit path {path} not writable: {exc}"


if shield.config.api_key is None and shield.config.admin_key is None:
    _log.warning("Neither AGENTSHIELD_API_KEY nor AGENTSHIELD_ADMIN_KEY is set: "
                 "every /v1 route answers 401 (fail closed)%s.",
                 "" if not insecure_dev_opt_in() else
                 " EXCEPT that AGENTSHIELD_INSECURE_DEV=1 opens non-admin routes")
if not os.getenv("AGENTSHIELD_HARNESS_SECRET"):
    _log.warning("AGENTSHIELD_HARNESS_SECRET is not set: self-asserted sources "
                 "resolve UNTRUSTED%s.", "" if not insecure_dev_opt_in() else
                 " (honoured: AGENTSHIELD_INSECURE_DEV=1)")

_ok, _why = _audit_sink_writable()
if not _ok:
    _log.error("Audit sink NOT writable at startup (%s): /ready reports 503 and "
               "every /v1/check fails closed until it is fixed.", _why)


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    """Non-breaking hardening headers on every response (incl. errors)."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
    return response


_ROUTE_BODY_LIMITS = {"/v1/document/analyze": doclab.MAX_BODY_BYTES}


class _BodyTooLarge(Exception):
    pass


class BodySizeLimit:
    """Reject oversized bodies with 413, counting the bytes actually
    received (C9): Content-Length is checked first, and chunked or
    length-less streams are cut off at the cap without buffering them."""

    def __init__(self, inner) -> None:
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in ("POST", "PUT", "PATCH"):
            return await self.inner(scope, receive, send)
        limit = _ROUTE_BODY_LIMITS.get(scope["path"], MAX_BODY_BYTES)
        headers = dict(scope.get("headers") or [])
        declared = headers.get(b"content-length", b"").decode("latin-1")
        too_big = JSONResponse({"detail": "request body too large"}, status_code=413)
        if declared.isdigit() and int(declared) > limit:
            return await too_big(scope, receive, send)
        seen = 0
        responded = False

        async def _no_receive():
            return {"type": "http.disconnect"}

        async def counted_receive():
            nonlocal seen, responded
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > limit and not responded:
                    # Answer 413 now; FastAPI would turn a raised error
                    # into a generic 400, so its later response is dropped.
                    responded = True
                    await too_big(scope, _no_receive, send)
                    raise _BodyTooLarge()
            return message

        async def guarded_send(message):
            if not responded:
                await send(message)

        try:
            await self.inner(scope, counted_receive, guarded_send)
        except _BodyTooLarge:
            pass


def _int_env(name: str, default: int) -> int:
    raw = (os.getenv(name) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name}={raw!r} is not an integer") from None
    if value < 0:
        raise ValueError(f"{name} must be >= 0, got {value}")
    return value


_RATE_LIMIT = _int_env("AGENTSHIELD_RATE_LIMIT_PER_MIN", 600)
#: X-Forwarded-For is honoured only from these peer addresses (M32).
_TRUSTED_PROXIES = {p.strip() for p in
                    os.getenv("AGENTSHIELD_TRUSTED_PROXIES", "").split(",") if p.strip()}


def _rate_limit_per_min() -> int:
    # Validated at import (fails startup); re-read so operators can tune it.
    return _int_env("AGENTSHIELD_RATE_LIMIT_PER_MIN", 600)


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    fwd = request.headers.get("x-forwarded-for", "")
    if fwd and peer in _TRUSTED_PROXIES:
        return fwd.split(",")[0].strip() or peer
    return peer


@app.middleware("http")
async def _rate_limit(request: Request, call_next):
    """Per-minute burst cushion per client (429 + Retry-After).

    Not a security boundary. Only requests carrying a valid credential are
    counted, so unauthenticated traffic gets its 401 and cannot exhaust a
    legitimate client's bucket (M32). XFF is trusted only from
    AGENTSHIELD_TRUSTED_PROXIES. 429s are written to the audit trail.
    """
    if request.url.path in ("/health", "/ready"):
        return await call_next(request)
    _sync_from_disk()  # another worker may have changed enforce / policy
    limit = _rate_limit_per_min()
    if limit > 0 and _credential_level(request.headers.get("x-api-key")) is not None:
        ip = _client_ip(request)
        count = _STATE.hit(f"rl:{ip}", int(time.time() // 60))
        if count > limit:
            if count == limit + 1:  # one audit line per client per window
                try:
                    shield.audit.append_raw({
                        "ts": time.time(), "call_id": f"rl_{secrets.token_hex(6)}",
                        "tool": "gateway", "event": "rate_limited",
                        "decision": "deny", "approval_of": "rate-limit-no-hold",
                        "arguments": {"client": ip, "path": request.url.path},
                        "reasons": [], "detections": [], "metadata": {}})
                except OSError:
                    _log.exception("could not audit a 429")
            return JSONResponse({"detail": "rate limit exceeded"},
                                status_code=429,
                                headers={"Retry-After": "60"})
    return await call_next(request)


app.add_middleware(BodySizeLimit)


def _credential_level(provided: str | None) -> str | None:
    """'admin', 'api' or None. One hierarchy (C5/M4): the admin key also
    satisfies API-key auth; the API key never satisfies admin auth when a
    separate admin key is configured."""
    admin, api = shield.config.admin_key, shield.config.api_key
    if _key_ok(provided, admin):
        return "admin"
    if _key_ok(provided, api):
        return "admin" if admin is None else "api"
    return None


def _open_dev_gateway() -> bool:
    """Keyless gateway: only with the explicit local-dev opt-in."""
    return (shield.config.api_key is None and shield.config.admin_key is None
            and insecure_dev_opt_in())


def require_api_key(x_api_key: str | None = Header(default=None)) -> None:
    """Fail closed (C4): no configured key means 401, unless the operator
    explicitly opted into local dev with AGENTSHIELD_INSECURE_DEV=1."""
    if _open_dev_gateway():
        return
    if _credential_level(x_api_key) is None:
        raise HTTPException(status_code=401, detail="missing or invalid API key")


def _key_ok(provided: str | None, configured: str | None) -> bool:
    if configured is None or not provided:
        return False
    # Constant-time compare: == leaks the key byte-by-byte to timing probes.
    return hmac.compare_digest(provided, configured)


def require_api_admin(x_api_key: str | None = Header(default=None)) -> None:
    """Admin routes ALWAYS need a key, even in local dev mode: the admin key
    when set, otherwise the API key. Never open (C4)."""
    if _credential_level(x_api_key) != "admin":
        raise HTTPException(status_code=401, detail="missing or invalid admin key")


def _actor(x_api_key: str | None) -> str:
    """Server-assigned identity of the credential holder (M7): a stable
    fingerprint of the key, never a caller-supplied name."""
    if not x_api_key:
        return "anonymous-dev"
    level = _credential_level(x_api_key) or "unknown"
    return f"{level}-key:{hashlib.sha256(x_api_key.encode()).hexdigest()[:10]}"


class CheckRequest(BaseModel):
    tool_name: str = Field(min_length=1)
    arguments: dict = Field(default_factory=dict)
    # A caller may *assert* a source, but it is only honored with a valid
    # provenance_token (minted from the server-side harness secret). Otherwise
    # the call resolves to UNTRUSTED.
    source: str | None = None
    provenance_token: str | None = None
    # Session the token is bound to (single-use tokens may pin one; a
    # mismatch resolves UNTRUSTED). Optional: unbound tokens verify anywhere.
    session_id: str | None = None
    # Cross-agent correlation IDs, propagated into the ToolCall, every audit
    # record, and the approval args hash. Optional (backward compatible).
    trace_id: str | None = None
    parent_id: str | None = None
    context: str = ""
    metadata: dict = Field(default_factory=dict)


class CheckResponse(BaseModel):
    call_id: str
    decision: str
    fail_closed: bool
    resolved_source: str
    # Why the source resolved as it did (M35), e.g. "missing provenance token".
    source_reason: str = ""
    reasons: list[PolicyReason]
    # Redacted detector evidence (M35): which detector fired, score, matches.
    detections: list[dict] = Field(default_factory=list)
    headline: str


@app.get("/health")
def health() -> dict:
    # Unauthenticated by design (liveness). No sensitive fields here: the
    # policy path, the governed-tool list, and the dev-mode flag are only
    # visible via the key-gated /v1/evidence endpoint.
    # auth_required / insecure_dev are reported honestly (M39): a keyless
    # gateway only exists with the explicit AGENTSHIELD_INSECURE_DEV=1 opt-in.
    return {
        "status": "ok",
        "detectors": [d.name for d in shield.detectors],
        "auth_required": not _open_dev_gateway(),
        "insecure_dev": insecure_dev_opt_in(),
    }


@app.get("/ready")
def ready() -> dict:
    """Readiness: policy loaded, a detector active, audit sink writable (C12)."""
    ok = bool(shield.detectors) and bool(shield.policy)
    if not ok:
        raise HTTPException(status_code=503, detail="not ready")
    writable, why = _audit_sink_writable()
    if not writable:
        raise HTTPException(status_code=503, detail={
            "error": "audit_sink_not_writable", "fail_closed": True, "detail": why})
    return {"ready": True}


@app.get("/", include_in_schema=False)
def dashboard() -> HTMLResponse:
    """Live demo dashboard (self-contained HTML, no CDN — works offline)."""
    return HTMLResponse(_DASHBOARD_PAGE)


@app.post("/v1/check", response_model=CheckResponse,
          dependencies=[Depends(require_api_key)])
def check(req: CheckRequest,
          x_trace_id: str | None = Header(default=None),
          x_parent_id: str | None = Header(default=None)):
    # Trace IDs ride in the body first, then the X-Trace-Id / X-Parent-Id
    # headers (agent frameworks that cannot touch the body can still
    # correlate), then absent (None — still fully enforced).
    source, source_reason = resolve_detail(req.source, req.provenance_token,
                                           session_id=req.session_id)
    call = ToolCall(
        tool_name=req.tool_name,
        arguments=req.arguments,
        source=source,
        trace_id=req.trace_id or x_trace_id,
        parent_id=req.parent_id or x_parent_id,
        context=req.context,
        metadata=req.metadata,
    )
    try:
        result = shield.check(call)
    except AuditWriteError as exc:
        # The verdict could not be recorded: fail closed with a structured
        # 503 instead of a bare 500 (C12/M25). The tool must not run.
        return JSONResponse(status_code=503, content={
            "call_id": call.id, "decision": "deny", "fail_closed": True,
            "error": "audit_write_failed", "detail": str(exc)})
    audit = shield.audit
    flag: list = []
    detections = redact_and_truncate(
        [d.model_dump(mode="json") for d in result.detections],
        audit.redact_keys, audit._normalized_redact, flag)
    for d in detections:  # detector failure detail stays in the server log (M29)
        if d.get("error"):
            d["error"] = "detector unavailable"
    return CheckResponse(
        call_id=call.id,
        decision=result.decision.value,
        fail_closed=result.fail_closed,
        resolved_source=source.value,
        source_reason=source_reason,
        reasons=result.reasons,
        detections=detections,
        headline=result.headline(),
    )


@app.get("/v1/audit", dependencies=[Depends(require_api_key)])
def audit(limit: int = Query(default=20, ge=1, le=500),
          offset: int = Query(default=0, ge=0, le=1_000_000)) -> dict:
    """Recent decisions, newest-last pages (auth-gated; bounded).

    ``offset`` counts back from the newest entry, ``total``/``has_more``
    say what is left (M109): nothing past the first page is unreachable.
    """
    return shield.audit.tail_page(limit, offset)


class EnforceUpdate(BaseModel):
    enabled: bool


@app.get("/v1/enforce", dependencies=[Depends(require_api_key)])
def enforce_state() -> dict:
    """Current enforcement switch (demo OFF/ON theater)."""
    return {"enforced": shield.enforce}


@app.post("/v1/admin/enforce", dependencies=[Depends(require_api_admin)])
def set_enforce(body: EnforceUpdate,
                x_api_key: str | None = Header(default=None)) -> dict:
    """Flip the OFF/ON switch. Admin-only, persisted, audited as a config
    change (M24/M40) — never as an approval."""
    shield.audit.append_raw({
        "ts": time.time(),
        "call_id": f"admin_{secrets.token_hex(6)}",
        "tool": "admin",
        "event": "config_change",
        # Not a hold: keeps the toggle out of the approval queue.
        "approval_of": "admin-action-no-hold",
        "arguments": {"action": "set_enforce", "enabled": body.enabled},
        "source": "admin",
        "decision": "config_change",
        "fail_closed": False,
        "reasons": [{"rule": "admin_config_change", "decision": "config_change",
                     "detail": f"enforcement {'ENABLED' if body.enabled else 'DISABLED'} via admin API"}],
        "detections": [],
        "metadata": {"actor": _actor(x_api_key)},
    })
    _ENFORCE_STATE.write_text(json.dumps({"enforced": body.enabled}))
    shield.enforce = body.enabled
    if not body.enabled:
        _log.warning("ENFORCEMENT DISABLED via admin API: every call is now allowed")
    return {"enforced": shield.enforce}


@app.post("/v1/admin/reset", dependencies=[Depends(require_api_admin)])
def reset_demo(x_api_key: str | None = Header(default=None)):
    """Reset demo state: re-ingest the LIVE RAG store in place (C15).

    The store the read_rag_docs tool uses is re-ingested, not a throwaway
    one, so retrieval keeps working after a reset. Audited (m31).
    """
    try:
        from ..rag import tools as rag_tools

        n = rag_tools._get_store().ingest()
    except ImportError as exc:
        return JSONResponse(status_code=503, content={
            "error": "rag_unavailable", "detail": f"RAG backend not installed: {exc}"})
    shield.audit.append_raw({
        "ts": time.time(), "call_id": f"admin_{secrets.token_hex(6)}",
        "tool": "admin", "event": "config_change",
        "approval_of": "admin-action-no-hold", "decision": "config_change",
        "arguments": {"action": "reset_demo", "corpus_docs": n},
        "source": "admin", "reasons": [], "detections": [],
        "metadata": {"actor": _actor(x_api_key)}})
    return {"reset": True, "corpus_docs": n}


class DecideRequest(BaseModel):
    call_id: str = Field(min_length=1)
    verdict: str = Field(min_length=1)
    # Free-text note only; the recorded approver identity is server-assigned.
    approver: str = "human"


def _approval_queue():
    return shield.approvals


@app.get("/v1/approvals", dependencies=[Depends(require_api_admin)])
def approvals() -> dict:
    """Console queue view: pending holds plus decision summary.

    Shape matches web ApprovalsResponse. The legacy
    /v1/approvals/pending projection is kept below for older clients.
    """
    return insights.approvals(shield)


@app.get("/v1/approvals/pending", dependencies=[Depends(require_api_admin)])
def approvals_pending() -> dict:
    """Held calls awaiting a human decision (auth-gated, like /v1/audit)."""
    from ..approval.queue import args_hash

    out = []
    for e in _approval_queue().pending():
        out.append({"call_id": e.get("call_id"),
                    "tool": e.get("tool"),
                    "arguments": e.get("arguments", {}),
                    "source": e.get("source"),
                    "trace_id": e.get("trace_id"),
                    "parent_id": e.get("parent_id"),
                    "decision": e.get("decision"),
                    "reasons": e.get("reasons", []),
                    "expires_at": e.get("expires_at"),
                    "args_hash": args_hash(e.get("tool", ""),
                                           e.get("arguments", {}),
                                           e.get("metadata", {}),
                                           e.get("trace_id"),
                                           e.get("parent_id"))})
    return {"pending": out,
            "expired": [{"call_id": e.get("call_id"), "tool": e.get("tool"),
                         "expires_at": e.get("expires_at")}
                        for e in _approval_queue().expired()]}


class DecidePathRequest(BaseModel):
    verdict: str = Field(min_length=1)
    approver: str = "human"


def _decide_approval(call_id: str, verdict: str, note: str,
                     x_api_key: str | None) -> dict:
    """Single approvals decision handler: one live decision per held call.

    Unknown holds -> 404, spent holds -> 409, bad verdicts -> 400. The
    approval stays single-use and bound to the trace-aware args hash
    (see agentshield.approval.queue).
    """
    if verdict not in ("approve", "deny"):
        raise HTTPException(status_code=400, detail="verdict must be 'approve' or 'deny'")
    try:
        entry = _approval_queue().decide(call_id, verdict,
                                         approver=_actor(x_api_key), note=note)
    except ValueError as exc:
        msg = str(exc)
        if "no such held call" in msg:
            raise HTTPException(status_code=404, detail=msg)
        raise HTTPException(status_code=409, detail=msg)
    summary = insights.approvals(shield)["summary"]
    return {"approval_of": entry["approval_of"], "approval": entry["approval"],
            "entry": entry, "summary": summary}


@app.post("/v1/approvals/decide", dependencies=[Depends(require_api_admin)])
def approvals_decide(body: DecideRequest,
                     x_api_key: str | None = Header(default=None)) -> dict:
    """Body-carried decision alias, declared BEFORE the {call_id} route so
    "decide" is never captured as a call ID."""
    return _decide_approval(body.call_id, body.verdict, body.approver, x_api_key)


@app.post("/v1/approvals/{call_id}", dependencies=[Depends(require_api_admin)])
def approvals_decide_one(call_id: str, body: DecidePathRequest,
                         x_api_key: str | None = Header(default=None)) -> dict:
    """Record a single-use human decision addressed at the held call."""
    return _decide_approval(call_id, body.verdict, body.approver, x_api_key)


@app.get("/v1/evidence", dependencies=[Depends(require_api_key)])
def evidence(limit: int = Query(default=20, ge=1, le=500)) -> dict:
    """Evidence pack for judges: health, switch state, recent audit entries."""
    return {"health": health(),
            "enforced": shield.enforce,
            "provenance_dev_mode": insecure_dev_mode(),
            "manifest_enforced": shield.manifest_enforced,
            "entries": shield.audit.tail(limit)}


@app.post("/v1/admin/rerun/{kind}", dependencies=[Depends(require_api_admin)])
def rerun_start(kind: str, x_api_key: str | None = Header(default=None)) -> dict:
    """Re-run the benchmark or the SecureAI eval in the background (M73)."""
    try:
        job = jobs.start(shield.audit.path.parent, kind)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    shield.audit.append_raw({
        "ts": time.time(), "call_id": f"admin_{secrets.token_hex(6)}",
        "tool": "admin", "event": "config_change",
        "approval_of": "admin-action-no-hold", "decision": "config_change",
        "arguments": {"action": "rerun", "kind": kind}, "source": "admin",
        "fail_closed": False, "reasons": [], "detections": [],
        "metadata": {"approver": _actor(x_api_key)}})
    return job


@app.get("/v1/rerun/{kind}", dependencies=[Depends(require_api_key)])
def rerun_status(kind: str) -> dict:
    if kind not in jobs.COMMANDS:
        raise HTTPException(status_code=404, detail="unknown re-run kind")
    return jobs.status(shield.audit.path.parent, kind)


@app.get("/v1/bench/latest", dependencies=[Depends(require_api_key)])
def bench_latest() -> dict:
    """Newest benchmark scorecard (bench/results_*.json), if any run exists."""
    from .dashboard import latest_bench_results

    return {"latest": latest_bench_results()}


# ---------------------------------------------------------------------------
# Console projections (read-only; derived from the audit trail and policy).
# These endpoints add no new enforcement logic and do not widen access.
# ---------------------------------------------------------------------------
@app.get("/v1/metrics", dependencies=[Depends(require_api_key)])
def metrics(window: str = Query(default="24h", pattern="^(1h|24h|7d|30d|all)$"),
            limit: int = Query(default=500, ge=1, le=500)) -> dict:
    return insights.metrics(shield, window=window, limit=limit)


@app.get("/v1/threats", dependencies=[Depends(require_api_key)])
def threats(limit: int = Query(default=500, ge=1, le=500)) -> dict:
    return insights.threats(shield, limit=limit)


@app.get("/v1/policy", dependencies=[Depends(require_api_key)])
def policy() -> dict:
    return insights.policy_view(shield)


@app.post("/v1/policy/preview", dependencies=[Depends(require_api_admin)])
def policy_preview(body: dict) -> dict:
    """Validate a draft policy and diff its benchmark verdicts against the active one.

    Side-effect free: throwaway engines, nothing written to the audit trail.
    """
    try:
        return policy_admin.preview(shield, body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/v1/policy/history", dependencies=[Depends(require_api_key)])
def policy_history() -> dict:
    return policy_admin.history(shield)


@app.post("/v1/admin/policy/publish", dependencies=[Depends(require_api_admin)])
def policy_publish(body: dict) -> dict:
    """Publish a reviewed draft: atomic write, version kept, gateway hot-reloads."""
    try:
        return policy_admin.publish(shield, body)
    except policy_admin.PolicyConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/v1/admin/policy/rollback", dependencies=[Depends(require_api_admin)])
def policy_rollback(body: dict) -> dict:
    try:
        return policy_admin.rollback(shield, body)
    except policy_admin.PolicyConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/v1/tools", dependencies=[Depends(require_api_key)])
def tools(limit: int = Query(default=500, ge=1, le=500)) -> dict:
    return insights.tools_view(shield, limit=limit)


@app.get("/v1/agents", dependencies=[Depends(require_api_key)])
def agents(limit: int = Query(default=500, ge=1, le=500)) -> dict:
    return insights.agents_view(shield, limit=limit)


@app.get("/v1/corpus", dependencies=[Depends(require_api_key)])
def corpus() -> dict:
    return insights.corpus()


@app.get("/v1/redteam/scenarios", dependencies=[Depends(require_api_admin)])
def redteam_scenarios() -> dict:
    return insights.scenarios()


@app.get("/v1/redteam/history", dependencies=[Depends(require_api_admin)])
def redteam_history(limit: int = Query(default=20, ge=1, le=100)) -> dict:
    return redteam.history(limit=limit)


@app.post("/v1/redteam/run", dependencies=[Depends(require_api_admin)])
def redteam_run(body: dict) -> dict:
    """Run one server-side scenario through isolated OFF and ON runtimes.

    This is a privileged harness endpoint: the tool call is built from the
    server-side scenario definition (scenario_id), never from caller-supplied
    body fields. The global enforcement switch is never modified. The shared
    per-minute rate-limit backstop applies here like everywhere else.
    """
    try:
        return redteam.run(shield, body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/v1/mcp/demo", dependencies=[Depends(require_api_key)])
def mcp_demo_run() -> dict:
    """One real MCP session (in-memory transport) through the enforcement middleware.

    Scenarios, arguments and trust are fixed server-side; the body is ignored.
    """
    try:
        return mcp_demo.run(shield)
    except ValueError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/v1/mcp/call", dependencies=[Depends(require_api_key)])
def mcp_call(body: dict) -> dict:
    """One caller-composed tools/call over a real MCP session (see mcp_demo.call)."""
    try:
        return mcp_demo.call(shield, body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/v1/trust/demo", dependencies=[Depends(require_api_key)])
def trust_demo_run() -> dict:
    """Claimed-user calls with no token, a genuine token, and a replayed token.

    409 in insecure dev mode: without a harness secret the comparison would
    be misleading (claims are honoured), so it refuses instead of lying.
    """
    try:
        return trust_demo.run(shield)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/v1/evidence/scorecard", dependencies=[Depends(require_api_key)])
def evidence_scorecard() -> dict:
    return evidence_module.scorecard()


@app.get("/v1/document/samples", dependencies=[Depends(require_api_key)])
def document_samples() -> dict:
    return {"samples": [{"id": key, "title": s["title"], "filename": s["filename"]}
                        for key, s in doclab.SAMPLES.items()],
            "max_file_bytes": doclab.MAX_FILE_BYTES}


@app.get("/v1/document/status", dependencies=[Depends(require_api_key)])
def document_status() -> dict:
    """Code-layer readiness, polled by the console during a cold run (M70)."""
    return doclab.status()


@app.post("/v1/document/analyze", dependencies=[Depends(require_api_key)])
def document_analyze(body: dict) -> dict:
    """Run one document through PS-1 (runtime) and, on a block, PS-2 (code).

    The tool calls are built server-side from fixed rules over the
    document's text; the upload cannot choose tools, arguments or trust.
    Sync def: FastAPI runs it in the threadpool, so the bounded detector
    and PatchProof work never blocks the event loop.
    """
    try:
        return doclab.analyze(shield, body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/v1/evidence/reports", dependencies=[Depends(require_api_key)])
def evidence_reports() -> dict:
    return evidence_module.reports(shield)

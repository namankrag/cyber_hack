"""Wire config → detectors → policy → engine + audit, in one place.

Both the HTTP gateway and the demo build their runtime through here, so the
enforcement behaviour is identical no matter how a call arrives.

`enforce` is the demo OFF/ON switch (env AGENTSHIELD_ENFORCE, default on).
When OFF, check() still evaluates and logs, but returns ALLOW with an
explicit `enforcement_disabled` reason naming the would-be verdict — so the
OFF-vs-ON contrast is provable from the audit trail. OFF is an explicit
operator override for demo theater, never a silent bypass.
"""
from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path

from .audit import AuditLog
from .config import Config
from .detection.base import build_detectors
from .ingestion import IngestedContent, Provenance, ingest
from .models import Decision, EnforcementResult, PolicyReason, ToolCall
from .policy import PolicyEngine
from .policy.integrity import verify_policy_bytes
from .policy.loader import load_policy_text
from .policy.manifest import ToolManifest


_log = logging.getLogger(__name__)


class AuditWriteError(RuntimeError):
    """The verdict could not be persisted. Carries the (unexecuted) result;
    callers must fail closed (the gateway answers 503 deny)."""

    def __init__(self, result: EnforcementResult, cause: Exception) -> None:
        self.result = result
        super().__init__(f"audit write failed: {cause}")


class AgentShield:
    @property
    def manifest_enforced(self) -> bool:
        """False in insecure dev mode (no harness secret to sign with)."""
        return self.tool_manifest.enforced
    """The assembled runtime: evaluate a ToolCall, log it, return the result."""

    def __init__(self, config: Config | None = None,
                 enforce: bool | None = None) -> None:
        self.config = config or Config.from_env()
        # Single read, then verify+parse the SAME bytes: a file swapped
        # between a load-read and a digest-read would otherwise let
        # unreviewed rules be enforced (or fail a reviewed file).
        policy_path = Path(self.config.policy_path)
        if not policy_path.exists():
            raise FileNotFoundError(f"Policy file not found: {policy_path}")
        raw = policy_path.read_bytes()
        verify_policy_bytes(raw)
        self.policy = load_policy_text(raw.decode("utf-8"),
                                       source=str(policy_path))
        self.detectors = build_detectors(self.config)
        # Signed tool manifest (trust root: the harness secret). With no
        # secret the manifest is unsigned and verification is skipped but
        # flagged via `manifest_enforced` (insecure dev mode philosophy).
        self.tool_manifest = ToolManifest.from_policy(self.policy)
        self.engine = PolicyEngine(self.policy, self.detectors,
                                   manifest=self.tool_manifest)
        self.audit = AuditLog(self.config.audit_path,
                              redact_keys=self.config.redact_keys)
        if enforce is None:
            enforce = os.getenv("AGENTSHIELD_ENFORCE", "1") != "0"
        self.enforce = enforce

    def reload_policy(self, raw: bytes, source: str = "<policy>") -> None:
        """Swap in new policy bytes using the same verify-then-parse path as startup.

        The tool manifest is re-signed from the new policy and a fresh engine
        is built; `check` reads `self.engine` once per call, so swapping it is
        atomic for in-flight requests. Raises (and changes nothing) if the
        bytes fail the digest pin or validation.
        """
        verify_policy_bytes(raw, source=source)
        policy = load_policy_text(raw.decode("utf-8"), source=source)
        manifest = ToolManifest.from_policy(policy)
        engine = PolicyEngine(policy, self.detectors, manifest=manifest)
        self.policy, self.tool_manifest, self.engine = policy, manifest, engine

    def ingest(self, raw: str, provenance: Provenance, *,
               content_type: str = "text", session=None) -> IngestedContent:
        """Inspect untrusted content before it enters the agent context.

        Runs the same detectors used at the gate over the content (including its
        hidden/obfuscated parts), records the event on `session` if given, and
        returns a provenance-tagged result. Use `.agent_text()` for what the
        model should see; the gate later reasons about what followed.
        """
        result = ingest(raw, provenance, content_type=content_type,
                        detectors=self.detectors)
        if session is not None:
            session.record_ingest(result)
        return result

    @property
    def approvals(self):
        """The approval queue over this runtime's audit log, using the
        configured AGENTSHIELD_APPROVAL_BACKEND store (built once)."""
        from .approval.queue import ApprovalQueue, approval_store_from_env

        queue = getattr(self, "_approvals", None)
        if queue is None or queue.audit is not self.audit:
            queue = ApprovalQueue(self.audit,
                                  store=approval_store_from_env(self.audit))
            self._approvals = queue
        return queue

    def check(self, call: ToolCall, session=None, approvals=None) -> EnforcementResult:
        result = self.engine.evaluate(call, session=session)
        if not self.enforce:
            result = EnforcementResult(
                call=result.call,
                decision=Decision.ALLOW,
                reasons=[PolicyReason(
                    rule="enforcement_disabled",
                    decision=Decision.ALLOW,
                    detail=(f"Enforcement is OFF (demo mode). "
                            f"Would-be verdict: {result.decision.value}."))],
                detections=result.detections,
                matched_policy=result.matched_policy,
                fail_closed=False,
            )
        if self.enforce and result.decision is Decision.REQUIRE_APPROVAL:
            result = self._apply_human_approval(call, result, approvals)
        try:
            self.audit.record(result)
        except Exception as exc:
            # Never lose the attempt (M25): emit it on stderr, then fail closed.
            sys.stderr.write("AGENTSHIELD_AUDIT_FALLBACK " + json.dumps({
                "call_id": call.id, "tool": call.tool_name,
                "decision": result.decision.value, "error": str(exc)}) + "\n")
            raise AuditWriteError(result, exc) from exc
        if session is not None:
            session.record_tool(call, result.decision.value)
        return result

    def _apply_human_approval(self, call: ToolCall, result: EnforcementResult,
                              approvals=None) -> EnforcementResult:
        """A held call runs once a human approved these exact arguments (C14).

        Approval-store failure fails closed: the call stays held, and the
        failure is logged so a wiring error can never fail silently.
        """
        try:
            approved = (approvals or self.approvals).consume_matching(call)
        except Exception:
            _log.exception("approval lookup failed for %s; call stays held",
                           call.tool_name)
            return result
        if not approved:
            return result
        return EnforcementResult(
            call=result.call,
            decision=Decision.ALLOW,
            reasons=[PolicyReason(
                rule="human_approval", decision=Decision.ALLOW,
                detail="A human approved these exact arguments (single use).")],
            detections=result.detections,
            matched_policy=result.matched_policy,
            fail_closed=False,
        )

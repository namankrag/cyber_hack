"""Multi-process safety of the JSONL audit chain and single-use approvals.

uvicorn --workers N (M87) and replicas sharing one volume (M90) put several
processes on the same audit file: the hash chain must stay linear and a
human approval must be spent exactly once (C14).
"""
import multiprocessing as mp

import pytest

from agentshield.audit.log import AuditLog
from agentshield.models import Decision, ToolCall

fcntl = pytest.importorskip("fcntl")

_CTX = mp.get_context("fork")


def _append_many(path: str, n: int) -> None:
    log = AuditLog(path)
    for i in range(n):
        log.append_raw({"event": "test", "i": i})


def test_parallel_writers_keep_one_linear_chain(tmp_path):
    path = str(tmp_path / "audit.log.jsonl")
    procs = [_CTX.Process(target=_append_many, args=(path, 50)) for _ in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(30)
        assert p.exitcode == 0
    entries = AuditLog(path).tail(1000)
    assert len(entries) == 200
    assert [e["seq"] for e in entries] == list(range(1, 201))
    assert not [e for e in entries if e.get("integrity")]


def _held_call() -> ToolCall:
    return ToolCall(tool_name="send_email",
                    arguments={"to": "teammate@ourcompany.com", "body": "notes"},
                    source="user")


def _try_consume(path: str, barrier, out) -> None:
    import time

    from agentshield.approval.queue import ApprovalQueue

    class SlowReadQueue(ApprovalQueue):
        def _entries(self):  # widen the read->consume window to force the race
            entries = super()._entries()
            time.sleep(0.2)
            return entries

    barrier.wait(10)
    out.put(SlowReadQueue(AuditLog(path)).consume_matching(_held_call()))


def test_one_approval_is_spent_once_across_processes(tmp_path, monkeypatch):
    path = str(tmp_path / "audit.log.jsonl")
    monkeypatch.setenv("AGENTSHIELD_AUDIT_PATH", path)
    from agentshield.engine_factory import AgentShield

    shield = AgentShield()
    held = shield.check(_held_call())
    assert held.decision is Decision.REQUIRE_APPROVAL
    shield.approvals.decide(held.call.id, "approve", approver="test")

    out, barrier = _CTX.Queue(), _CTX.Barrier(6)
    procs = [_CTX.Process(target=_try_consume, args=(path, barrier, out))
             for _ in range(6)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(30)
        assert p.exitcode == 0
    results = [out.get(timeout=5) for _ in procs]
    assert results.count(True) == 1, results


# --- shared state: provenance replay across restarts / workers (M31) -------

def _resolve_once(state_path: str, token: str, secret: str, out) -> None:
    import os

    from agentshield import provenance
    from agentshield.shared_state import SqliteState

    os.environ["AGENTSHIELD_HARNESS_SECRET"] = secret
    provenance.set_replay_cache(provenance.SharedReplayCache(SqliteState(state_path)))
    level, _ = provenance.resolve_detail("user", token)
    out.put(level.value)


def test_token_is_single_use_across_processes_and_restarts(tmp_path):
    from agentshield.provenance import mint_token

    secret = "s" * 32
    token = mint_token("user", secret=secret)
    state = str(tmp_path / "state.sqlite")
    out = _CTX.Queue()
    procs = [_CTX.Process(target=_resolve_once, args=(state, token, secret, out))
             for _ in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(30)
        assert p.exitcode == 0
    levels = [out.get(timeout=5) for _ in procs]
    assert levels.count("user") == 1, levels
    # A "restarted" gateway (fresh process, same store) still refuses it.
    p = _CTX.Process(target=_resolve_once, args=(state, token, secret, out))
    p.start()
    p.join(30)
    assert out.get(timeout=5) == "untrusted"


def test_shared_rate_counter_and_backend_validation(tmp_path, monkeypatch):
    from agentshield.shared_state import SqliteState, state_from_env

    a, b = SqliteState(tmp_path / "s.sqlite"), SqliteState(tmp_path / "s.sqlite")
    assert [a.hit("ip", 1), b.hit("ip", 1), a.hit("ip", 1)] == [1, 2, 3]
    assert b.hit("ip", 2) == 1  # new window resets
    monkeypatch.setenv("AGENTSHIELD_STATE_BACKEND", "bogus")
    with pytest.raises(ValueError):
        state_from_env(tmp_path / "a.jsonl")


def test_tail_cache_sees_writes_from_another_instance(tmp_path):
    """M97: tail() is memoized, but an append by another worker/process
    (a second AuditLog on the same file) must show up on the next call."""
    from agentshield.audit.log import AuditLog
    path = tmp_path / "audit.log.jsonl"
    a, b = AuditLog(path), AuditLog(path)
    a.append_raw({"event": "one"})
    first = a.tail(10)
    first[0]["mutated"] = True  # callers get copies
    assert "mutated" not in a.tail(10)[0]
    b.append_raw({"event": "two"})
    assert [e.get("event") for e in a.tail(10)] == ["one", "two"]

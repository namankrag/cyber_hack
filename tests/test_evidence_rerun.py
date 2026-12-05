"""M73 (admin re-run of evidence) and M85 (newest VALID benchmark file)."""
import importlib
import json
import sys
import time

from fastapi.testclient import TestClient


def _client(tmp_path, monkeypatch):
    for var in ("AGENTSHIELD_API_KEY", "AGENTSHIELD_ADMIN_KEY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AGENTSHIELD_API_KEY", "api-key-test")
    monkeypatch.setenv("AGENTSHIELD_ADMIN_KEY", "admin-key-test")
    monkeypatch.setenv("AGENTSHIELD_AUDIT_PATH", str(tmp_path / "audit.log.jsonl"))
    import agentshield.gateway.app as appmod
    importlib.reload(appmod)
    return TestClient(appmod.app), appmod


def test_rerun_requires_admin_and_reports_completion(tmp_path, monkeypatch):
    client, appmod = _client(tmp_path, monkeypatch)
    monkeypatch.setitem(appmod.jobs.COMMANDS, "bench",
                        [sys.executable, "-c", "print('bench ok')"])
    assert client.post("/v1/admin/rerun/bench",
                       headers={"x-api-key": "api-key-test"}).status_code == 401
    r = client.post("/v1/admin/rerun/bench", headers={"x-api-key": "admin-key-test"})
    assert r.status_code == 200 and r.json()["state"] == "running"
    for _ in range(100):
        status = client.get("/v1/rerun/bench", headers={"x-api-key": "api-key-test"}).json()
        if status["state"] != "running":
            break
        time.sleep(0.1)
    assert status["state"] == "done" and status["exit_code"] == 0
    assert "bench ok" in status["output_tail"]
    assert client.post("/v1/admin/rerun/nope",
                       headers={"x-api-key": "admin-key-test"}).status_code == 404
    audit = client.get("/v1/audit?limit=20", headers={"x-api-key": "api-key-test"}).json()
    assert any(e.get("arguments", {}).get("action") == "rerun" for e in audit["entries"])


def test_latest_bench_skips_a_malformed_newer_file(tmp_path, monkeypatch):
    from agentshield.gateway.dashboard import latest_bench_results

    monkeypatch.setenv("AGENTSHIELD_BENCH_DIR", str(tmp_path))
    (tmp_path / "results_20260101T000000Z.json").write_text(
        json.dumps({"summary": {"n": 1}}), encoding="utf-8")
    (tmp_path / "results_20260202T000000Z.json").write_text("{not json", encoding="utf-8")
    latest = latest_bench_results()
    assert latest["summary"] == {"n": 1}
    assert latest["source_file"] == "results_20260101T000000Z.json"

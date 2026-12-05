"""Admin-triggered evidence re-runs (M73): benchmark and SecureAI eval.

Each kind runs as a child process from the repo root, one at a time, and
writes its normal output file (bench/results_*.json, reports/scorecard.json)
so the console panels show the fresh run. Status lives in a JSON file in the
gateway's state directory, so every worker reports the same job.

shortcut: status is host-local (pid check); replicas on different hosts each
see only their own job. Upgrade to the shared state store if that matters.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

COMMANDS: dict[str, list[str]] = {
    "bench": [sys.executable, "scripts/benchmark.py"],
    "eval": [sys.executable, "-m", "secureai", "eval", "--once", "--out-dir", "reports"],
}
_LOCK = threading.Lock()


def _status_path(state_dir: Path, kind: str) -> Path:
    return state_dir / f"rerun-{kind}.json"


def _alive(pid: int | None) -> bool:
    if not pid:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def status(state_dir: Path, kind: str) -> dict:
    path = _status_path(state_dir, kind)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"kind": kind, "state": "idle"}
    if data.get("state") == "running" and not _alive(data.get("pid")):
        data["state"] = "lost"  # the worker that owned it died mid-run
    data.pop("pid", None)
    return data


def _write(path: Path, data: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    os.replace(tmp, path)


def start(state_dir: Path, kind: str) -> dict:
    if kind not in COMMANDS:
        raise ValueError(f"unknown re-run kind {kind!r}; use one of {sorted(COMMANDS)}")
    path = _status_path(state_dir, kind)
    with _LOCK:
        current = status(state_dir, kind)
        if current.get("state") == "running":
            return current
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(
            filter(None, [str(REPO_ROOT), str(REPO_ROOT / "patchproof"),
                          os.environ.get("PYTHONPATH", "")])))
        proc = subprocess.Popen(COMMANDS[kind], cwd=REPO_ROOT, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True)
        record = {"kind": kind, "state": "running", "pid": proc.pid,
                  "started_at": time.time()}
        _write(path, record)

    def wait() -> None:
        out, _ = proc.communicate()
        _write(path, {**record, "pid": None,
                      "state": "done" if proc.returncode == 0 else "failed",
                      "exit_code": proc.returncode, "finished_at": time.time(),
                      "output_tail": (out or "")[-2000:]})

    threading.Thread(target=wait, name=f"rerun-{kind}", daemon=True).start()
    return {k: v for k, v in record.items() if k != "pid"}

"""Gateway state shared by every worker and replica (M31, M32, M87, M90).

Two operations must hold across processes, restarts and replicas:

* ``claim_nonce`` - atomically mark a provenance-token nonce used, so a
  token is single-use even after a restart or on another worker (M31).
* ``hit`` - count one request in a per-minute rate bucket shared by all
  workers (M32).

Backends (``AGENTSHIELD_STATE_BACKEND``):

* ``sqlite`` (default) - one SQLite file (``AGENTSHIELD_STATE_PATH``,
  default ``<audit path>.state.sqlite``). Safe for many processes on one
  host or one shared volume.
* ``redis`` - ``AGENTSHIELD_REDIS_URL``; for replicas on different hosts.
* ``memory`` - single process only (tests, one-off scripts).

Anything else, or a backend that cannot start, raises: no silent downgrade.
"""
from __future__ import annotations

import os
import sqlite3
import threading
import time
from pathlib import Path

STATE_BACKEND_ENV = "AGENTSHIELD_STATE_BACKEND"
STATE_PATH_ENV = "AGENTSHIELD_STATE_PATH"
_PRUNE_EVERY = 500


class MemoryState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._nonces: dict[str, float] = {}
        self._hits: dict[str, tuple[int, int]] = {}

    def claim_nonce(self, nonce: str, expires_at: float) -> bool:
        now = time.time()
        with self._lock:
            if self._nonces.get(nonce, 0.0) > now:
                return False
            self._nonces[nonce] = expires_at
            if len(self._nonces) > 65536:
                self._nonces = {n: e for n, e in self._nonces.items() if e > now}
            return True

    def nonce_seen(self, nonce: str) -> bool:
        with self._lock:
            return self._nonces.get(nonce, 0.0) > time.time()

    def hit(self, bucket: str, window: int) -> int:
        with self._lock:
            win, count = self._hits.get(bucket, (window, 0))
            count = count + 1 if win == window else 1
            self._hits[bucket] = (window, count)
            if len(self._hits) > 4096:
                self._hits.pop(next(iter(self._hits)))
            return count

    def clear(self) -> None:
        with self._lock:
            self._nonces.clear()
            self._hits.clear()


class SqliteState:
    def __init__(self, path: str | os.PathLike) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._ops = 0
        with self._conn() as db:
            db.execute("CREATE TABLE IF NOT EXISTS nonces "
                       "(nonce TEXT PRIMARY KEY, exp REAL NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS hits "
                       "(bucket TEXT PRIMARY KEY, win INTEGER NOT NULL, "
                       "n INTEGER NOT NULL)")

    def _conn(self) -> sqlite3.Connection:
        db = getattr(self._local, "db", None)
        if db is None:
            db = sqlite3.connect(self.path, timeout=10.0, isolation_level=None)
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            self._local.db = db
        return db

    def _maybe_prune(self, db: sqlite3.Connection, now: float) -> None:
        self._ops += 1
        if self._ops % _PRUNE_EVERY == 0:
            db.execute("DELETE FROM nonces WHERE exp <= ?", (now,))
            db.execute("DELETE FROM hits WHERE win < ?", (int(now // 60) - 1,))

    def claim_nonce(self, nonce: str, expires_at: float) -> bool:
        now = time.time()
        db = self._conn()
        # Inserts a new nonce, or re-claims one whose expiry has passed;
        # rowcount 0 means a live claim already exists (a replay).
        cur = db.execute(
            "INSERT INTO nonces (nonce, exp) VALUES (?, ?) "
            "ON CONFLICT(nonce) DO UPDATE SET exp = excluded.exp "
            "WHERE nonces.exp <= ?", (nonce, float(expires_at), now))
        self._maybe_prune(db, now)
        return cur.rowcount == 1

    def nonce_seen(self, nonce: str) -> bool:
        row = self._conn().execute("SELECT exp FROM nonces WHERE nonce = ?",
                                   (nonce,)).fetchone()
        return bool(row and row[0] > time.time())

    def hit(self, bucket: str, window: int) -> int:
        db = self._conn()
        row = db.execute(
            "INSERT INTO hits (bucket, win, n) VALUES (?, ?, 1) "
            "ON CONFLICT(bucket) DO UPDATE SET "
            "n = CASE WHEN hits.win = excluded.win THEN hits.n + 1 ELSE 1 END, "
            "win = excluded.win RETURNING n", (bucket, window)).fetchone()
        self._maybe_prune(db, time.time())
        return int(row[0])

    def clear(self) -> None:
        db = self._conn()
        db.execute("DELETE FROM nonces")
        db.execute("DELETE FROM hits")


class RedisState:
    def __init__(self, url: str) -> None:
        try:
            import redis  # noqa: PLC0415 - optional driver
        except ImportError:
            raise RuntimeError(
                f"{STATE_BACKEND_ENV}=redis needs the `redis` package; "
                "refusing to downgrade silently.") from None
        self._r = redis.Redis.from_url(url, socket_timeout=5.0)
        try:
            self._r.ping()
        except Exception as exc:
            raise RuntimeError(f"cannot reach Redis for shared state: {exc}") from exc

    def claim_nonce(self, nonce: str, expires_at: float) -> bool:
        ttl = max(1, int(expires_at - time.time()) + 1)
        return bool(self._r.set(f"agentshield:nonce:{nonce}", 1, nx=True, ex=ttl))

    def nonce_seen(self, nonce: str) -> bool:
        return bool(self._r.exists(f"agentshield:nonce:{nonce}"))

    def hit(self, bucket: str, window: int) -> int:
        key = f"agentshield:hits:{bucket}:{window}"
        pipe = self._r.pipeline()
        pipe.incr(key)
        pipe.expire(key, 120)
        return int(pipe.execute()[0])

    def clear(self) -> None:
        for key in self._r.scan_iter("agentshield:*"):
            self._r.delete(key)


def state_from_env(audit_path: str | os.PathLike):
    backend = (os.getenv(STATE_BACKEND_ENV) or "sqlite").strip().lower()
    if backend == "sqlite":
        return SqliteState(os.getenv(STATE_PATH_ENV)
                           or f"{os.fspath(audit_path)}.state.sqlite")
    if backend == "redis":
        url = os.getenv("AGENTSHIELD_REDIS_URL")
        if not url:
            raise RuntimeError(f"{STATE_BACKEND_ENV}=redis needs AGENTSHIELD_REDIS_URL")
        return RedisState(url)
    if backend == "memory":
        return MemoryState()
    raise ValueError(f"{STATE_BACKEND_ENV}={backend!r}: use sqlite, redis or memory")

"""Fail if requirements.lock drifted from requirements.txt (M102, C25).

Every top-level pin in requirements.txt (name==version) must appear in the
lock with the same version, and every lock entry must carry hashes. The CI
install itself (`pip install --require-hashes -r requirements.lock`) then
proves the lock is complete: pip refuses an unpinned transitive dependency.

    python scripts/check_lock.py [requirements.txt] [requirements.lock]
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

_PIN = re.compile(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?==([^\s;#\\]+)")


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pins(path: Path) -> dict[str, str]:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = _PIN.match(line.strip())
        if m:
            out[_norm(m.group(1))] = m.group(3)
    return out


def unhashed(path: Path) -> list[str]:
    """Lock entries (name==version lines) not followed by a --hash line."""
    lines = path.read_text(encoding="utf-8").splitlines()
    bad = []
    for i, line in enumerate(lines):
        m = _PIN.match(line)
        if m and not any("--hash=" in nxt for nxt in lines[i + 1:i + 3]):
            bad.append(m.group(1))
    return bad


def main(argv: list[str]) -> int:
    req = Path(argv[1] if len(argv) > 1 else "requirements.txt")
    lock = Path(argv[2] if len(argv) > 2 else "requirements.lock")
    wanted, locked = pins(req), pins(lock)
    problems = []
    for name, version in sorted(wanted.items()):
        if name not in locked:
            problems.append(f"{name}=={version} is in {req} but missing from {lock}")
        elif locked[name] != version:
            problems.append(f"{name}: {req} pins {version}, {lock} has {locked[name]}")
    problems += [f"{name} has no --hash in {lock}" for name in unhashed(lock)]
    for p in problems:
        print(f"LOCK DRIFT: {p}")
    if not problems:
        print(f"lock ok: {len(wanted)} top-level pins match {lock} ({len(locked)} entries, all hashed)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

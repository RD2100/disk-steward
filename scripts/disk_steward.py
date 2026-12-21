#!/usr/bin/env python3
"""Thin compatibility launcher for disk-steward-core (Rust).

No scanning, classification, approval, recycle or ledger business logic lives
here: this file only locates the compiled Rust executable, supplies the
default rules config path via DISK_STEWARD_RULES when the caller did not set
one, and forwards argv/stdin/stdout/stderr and the exit code unchanged.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parent.parent
RUST_BIN = SKILL_ROOT / "scripts" / "bin" / "disk-steward-core.exe"
RULES_CONFIG = SKILL_ROOT / "config" / "rules.json"


def main() -> int:
    if not RUST_BIN.is_file():
        print(f"disk-steward-core binary is missing: {RUST_BIN}", file=sys.stderr)
        return 1
    env = os.environ.copy()
    if not env.get("DISK_STEWARD_RULES", "").strip():
        env["DISK_STEWARD_RULES"] = str(RULES_CONFIG)
    completed = subprocess.run([str(RUST_BIN), *sys.argv[1:]], env=env)
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
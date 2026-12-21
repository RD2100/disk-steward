#!/usr/bin/env python3
"""Smoke test for disk-steward.

Safety rules baked into this test:
- fixtures live only in the OS temp directory (tempfile);
- the real data disks and the user profile are never scanned or touched;
- no recycle operation is ever allowed to succeed (only refusal paths are exercised).

Requires a built core binary at scripts/bin/disk-steward-core.exe (or the path in
the DISK_STEWARD_CORE_EXE environment variable).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LAUNCHER = ROOT / "scripts" / "disk_steward.py"
RULES = ROOT / "config" / "rules.json"
RECYCLE_PS1 = ROOT / "scripts" / "recycle_exact.ps1"
CORE_EXE = Path(os.environ.get("DISK_STEWARD_CORE_EXE", "")) if os.environ.get("DISK_STEWARD_CORE_EXE") else (
    ROOT / "scripts" / "bin" / "disk-steward-core.exe"
)


def _run(args: list[str], env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        args,
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _pwsh() -> str:
    exe = shutil.which("pwsh")
    if not exe:
        raise AssertionError("pwsh (PowerShell 7) not found on PATH")
    return exe


def _snapshot(root: Path) -> dict[str, str]:
    snap: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_dir():
            snap[rel + "/"] = "dir"
        else:
            snap[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return snap


def _scan_env() -> dict[str, str]:
    return {"DISK_STEWARD_RULES": str(RULES)}


def test_version() -> None:
    r = _run([sys.executable, str(LAUNCHER), "version"], _scan_env())
    assert r.returncode == 0, f"version rc={r.returncode}: {r.stdout} {r.stderr}"
    assert "disk-steward-core" in r.stdout, r.stdout


def test_scan_plan_precheck_dry_run(td: Path) -> None:
    fixture = td / "fixture"
    (fixture / "__pycache__").mkdir(parents=True)
    (fixture / "__pycache__" / "a.pyc").write_bytes(b"x" * 64)
    (fixture / "node_modules" / "pkg").mkdir(parents=True)
    (fixture / "node_modules" / "pkg" / "index.js").write_text("console.log(1);\n", encoding="utf-8")
    (fixture / "build").mkdir()
    (fixture / "build" / "out.bin").write_bytes(b"y" * 128)
    (fixture / "plain.txt").write_text("keep me\n", encoding="utf-8")

    before = _snapshot(fixture)
    out = td / "out"

    # 1) scan
    r = _run(
        [sys.executable, str(LAUNCHER), "scan", str(fixture), "--out", str(out)],
        _scan_env(),
    )
    assert r.returncode == 0, f"scan rc={r.returncode}: {r.stdout} {r.stderr}"
    summary_path = out / "summary.json"
    inventory_path = out / "inventory.json"
    assert summary_path.is_file() and inventory_path.is_file(), "scan outputs missing"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["truncated"] is False, summary
    assert summary["entries"] > 0, summary
    assert summary["candidates_count"] >= 1, summary

    # 2) plan
    r = _run(
        [sys.executable, str(LAUNCHER), "plan", str(inventory_path), "--out", str(out)],
        _scan_env(),
    )
    assert r.returncode == 0, f"plan rc={r.returncode}: {r.stdout} {r.stderr}"
    plan_path = out / "plan.json"
    assert plan_path.is_file(), "plan.json missing"
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    assert plan["candidates"], "plan has no candidates"
    cid = plan["candidates"][0]["id"]

    # 3) precheck
    precheck_path = out / "precheck.json"
    r = _run(
        [
            sys.executable,
            str(LAUNCHER),
            "precheck",
            str(plan_path),
            "--ids",
            cid,
            "--out",
            str(precheck_path),
        ],
        _scan_env(),
    )
    assert r.returncode == 0, f"precheck rc={r.returncode}: {r.stdout} {r.stderr}"
    pre = json.loads(precheck_path.read_text(encoding="utf-8"))
    assert pre["ok"] is True, pre

    # 4) apply --dry-run must not change the fixture
    r = _run(
        [sys.executable, str(LAUNCHER), "apply", str(plan_path), "--ids", cid, "--dry-run"],
        _scan_env(),
    )
    assert r.returncode == 0, f"apply --dry-run rc={r.returncode}: {r.stdout} {r.stderr}"
    after = _snapshot(fixture)
    assert before == after, "dry-run changed the fixture"


def test_protected_scan_refusals(td: Path) -> None:
    out2 = td / "out_windows"
    r = _run([sys.executable, str(LAUNCHER), "scan", "C:\\Windows", "--out", str(out2)], _scan_env())
    assert r.returncode != 0, f"scan C:\\Windows should be refused: {r.stdout} {r.stderr}"

    drive_root = os.environ.get("SystemDrive", "C:") + "\\"
    out3 = td / "out_root"
    r = _run([sys.executable, str(LAUNCHER), "scan", drive_root, "--out", str(out3)], _scan_env())
    assert r.returncode != 0, f"scan drive root should be refused: {r.stdout} {r.stderr}"


def test_recycle_refusals(td: Path) -> None:
    pwsh = _pwsh()
    drive_root = os.environ.get("SystemDrive", "C:") + "\\"
    r = _run([pwsh, "-NoProfile", "-NonInteractive", "-File", str(RECYCLE_PS1), "-LiteralPath", drive_root])
    assert r.returncode == 1, f"drive root recycle rc={r.returncode}: {r.stdout} {r.stderr}"
    payload = json.loads(r.stdout.strip().splitlines()[-1])
    assert payload["status"] == "error" and "drive root is refused" in payload["message"], payload

    # extra protected dir via env: must be refused and the fixture must survive
    prot = td / "prot"
    sub = prot / "sub"
    sub.mkdir(parents=True)
    (sub / "keep.txt").write_text("keep\n", encoding="utf-8")
    env = os.environ.copy()
    env["DISK_STEWARD_EXTRA_PROTECTED"] = str(prot)
    r = subprocess.run(
        [pwsh, "-NoProfile", "-NonInteractive", "-File", str(RECYCLE_PS1), "-LiteralPath", str(sub)],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert r.returncode == 1, f"extra-protected rc={r.returncode}: {r.stdout} {r.stderr}"
    payload = json.loads(r.stdout.strip().splitlines()[-1])
    assert payload["status"] == "error" and "protected path overlap" in payload["message"], payload
    assert (sub / "keep.txt").is_file(), "fixture was moved!"

    # blank env value must not break parsing and must not trigger a protection error
    missing = td / "definitely-missing"
    env = os.environ.copy()
    env["DISK_STEWARD_EXTRA_PROTECTED"] = "  ;  "
    r = subprocess.run(
        [pwsh, "-NoProfile", "-NonInteractive", "-File", str(RECYCLE_PS1), "-LiteralPath", str(missing)],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert r.returncode == 1, f"missing path rc={r.returncode}: {r.stdout} {r.stderr}"
    payload = json.loads(r.stdout.strip().splitlines()[-1])
    assert payload["status"] == "error" and "protected path overlap" not in payload["message"], payload


def main() -> int:
    print(f"repo root: {ROOT}")
    print(f"core binary: {CORE_EXE}")
    if not CORE_EXE.is_file():
        print(f"ERROR: core binary missing: {CORE_EXE}", file=sys.stderr)
        print("Build it first: cargo build --release --locked --manifest-path scripts/disk_steward_core/Cargo.toml", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="disk-steward-smoke-") as tmp:
        td = Path(tmp)
        test_version()
        print("OK version")
        test_scan_plan_precheck_dry_run(td)
        print("OK scan -> plan -> precheck -> apply --dry-run")
        test_protected_scan_refusals(td)
        print("OK protected scan refusals")
        test_recycle_refusals(td)
        print("OK recycle refusals (drive root / extra protected / blank env)")
    print("ALL SMOKE TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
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

import ctypes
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


def _long_path(path: Path) -> str:
    buf = ctypes.create_unicode_buffer(1024)
    n = ctypes.windll.kernel32.GetLongPathNameW(str(path), buf, len(buf))
    return buf.value if n else str(path)


def _short_path(path: Path) -> str:
    buf = ctypes.create_unicode_buffer(1024)
    n = ctypes.windll.kernel32.GetShortPathNameW(str(path), buf, len(buf))
    return buf.value if n else str(path)


def _run_recycle(
    pwsh: str,
    target: str | Path,
    extra: str | None = None,
    env_extra: dict[str, str] | None = None,
    check_only: bool = False,
) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    if extra is None:
        env.pop("DISK_STEWARD_EXTRA_PROTECTED", None)
    else:
        env["DISK_STEWARD_EXTRA_PROTECTED"] = extra
    if env_extra:
        env.update(env_extra)
    args = [pwsh, "-NoProfile", "-NonInteractive", "-File", str(RECYCLE_PS1), "-LiteralPath", str(target)]
    if check_only:
        args.append("-CheckOnly")
    return subprocess.run(
        args,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _payload(r: subprocess.CompletedProcess) -> dict:
    return json.loads(r.stdout.strip().splitlines()[-1])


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


def test_recycle_short_path_protection(td: Path) -> None:
    pwsh = _pwsh()
    base = Path(_long_path(td))

    def fixture(name: str) -> tuple[Path, Path, Path]:
        root = base / name
        prot = root / "protected-long-directory"
        sub = prot / "sub"
        sub.mkdir(parents=True)
        marker = sub / "keep.txt"
        marker.write_text("keep\n", encoding="utf-8")
        return prot, sub, marker

    def assert_refused(r: subprocess.CompletedProcess, marker: Path, label: str) -> None:
        assert r.returncode == 1, f"{label}: rc={r.returncode}: {r.stdout} {r.stderr}"
        payload = _payload(r)
        assert payload["status"] == "error", f"{label}: {payload}"
        assert "protected path overlap" in payload["message"], f"{label}: {payload}"
        assert marker.is_file(), f"{label}: fixture was moved!"

    # 1) short env + long target (inside protected)
    prot, sub, marker = fixture("short_enpv_long_target")
    short_prot, short_sub = _short_path(prot), _short_path(sub)
    alias_active = (short_prot.lower() != str(prot).lower()) or (short_sub.lower() != str(sub).lower())
    print(f"  8.3 alias probe: long={prot} short={short_prot} active={alias_active}")
    assert alias_active, "8.3 short names are unavailable; cannot validate short-path regression"
    r = _run_recycle(pwsh, sub, extra=short_prot)
    assert_refused(r, marker, "short env + long target")

    # 2) long env + short target (inside protected)
    r = _run_recycle(pwsh, short_sub, extra=str(prot))
    assert_refused(r, marker, "long env + short target")

    # 3) short env + short target (inside protected)
    r = _run_recycle(pwsh, short_sub, extra=short_prot)
    assert_refused(r, marker, "short env + short target")

    # 4) env with mixed case, forward slashes and trailing slash
    prot4, sub4, marker4 = fixture("separator_variants")
    posix = prot4.as_posix()
    formatted_env = posix[0].lower() + posix[1:].upper() + "/"
    r = _run_recycle(pwsh, sub4, extra=formatted_env)
    assert_refused(r, marker4, "env separator/case/trailing slash variants")

    # 5) protected directory itself and ancestors (short and long directions)
    prot5, sub5, marker5 = fixture("self_and_ancestor")
    short_prot5 = _short_path(prot5)
    short_parent5 = _short_path(prot5.parent)
    r = _run_recycle(pwsh, short_prot5, extra=short_prot5)
    assert_refused(r, marker5, "protected directory itself (short)")
    r = _run_recycle(pwsh, prot5.parent, extra=short_prot5)
    assert_refused(r, marker5, "ancestor target (long) + short protected env")
    r = _run_recycle(pwsh, short_parent5, extra=str(prot5))
    assert_refused(r, marker5, "ancestor target (short) + long protected env")

    # 6) short target outside protected must not be misclassified as overlap
    prot6, sub6, marker6 = fixture("outside_target")
    outside = prot6.parent / "outside-long-dir"
    outside.mkdir()
    outside_target = Path(_short_path(outside)) / "missing-leaf"
    r = _run_recycle(pwsh, outside_target, extra=str(prot6))
    assert r.returncode == 1, f"outside target rc={r.returncode}: {r.stdout} {r.stderr}"
    payload = _payload(r)
    assert payload["status"] == "error", payload
    assert "path missing" in payload["message"], payload
    assert "protected path overlap" not in payload["message"], payload
    assert marker6.is_file(), "outside-target probe moved protected fixture!"

    # 7) default protected path (C:\Program Files) via long and 8.3 short alias,
    #    using -CheckOnly so even a regression cannot recycle a real system dir.
    prog = Path(r"C:\Program Files")
    prog_short = _short_path(prog)
    r = _run_recycle(pwsh, prog, extra=None, check_only=True)
    assert r.returncode == 1, f"default Program Files long: rc={r.returncode}: {r.stdout} {r.stderr}"
    payload = _payload(r)
    assert payload["status"] == "error" and "protected path overlap" in payload["message"], payload
    prog_target = prog_short.lower()
    if not prog_target.endswith("\\"):
        prog_target += "\\"
    r = _run_recycle(pwsh, prog_target, extra=None, check_only=True)
    assert r.returncode == 1, f"default Program Files short: rc={r.returncode}: {r.stdout} {r.stderr}"
    payload = _payload(r)
    assert payload["status"] == "error" and "protected path overlap" in payload["message"], payload

    # 8) USERPROFILE default protection (env override, temp fixture only)
    prof_root = base / "profile-long-directory"
    prof_root.mkdir(parents=True)
    short_prof = _short_path(prof_root)
    r = _run_recycle(pwsh, prof_root, extra=None, env_extra={"USERPROFILE": short_prof}, check_only=True)
    assert r.returncode == 1, f"USERPROFILE short env: rc={r.returncode}: {r.stdout} {r.stderr}"
    payload = _payload(r)
    assert payload["status"] == "error" and "protected user profile root" in payload["message"], payload
    r = _run_recycle(pwsh, short_prof, extra=None, env_extra={"USERPROFILE": str(prof_root)}, check_only=True)
    assert r.returncode == 1, f"USERPROFILE long env + short target: rc={r.returncode}: {r.stdout} {r.stderr}"
    payload = _payload(r)
    assert payload["status"] == "error" and "protected user profile root" in payload["message"], payload

    # 9) legal existing target outside protected still passes checks (check-only, no recycle)
    legal_root = base / "legal_long_directory"
    legal_sub = legal_root / "cache"
    legal_sub.mkdir(parents=True)
    legal_marker = legal_sub / "keep.txt"
    legal_marker.write_text("keep\n", encoding="utf-8")
    r = _run_recycle(pwsh, Path(_short_path(legal_sub)), extra=str(prot), check_only=True)
    assert r.returncode == 0, f"legal outside target rc={r.returncode}: {r.stdout} {r.stderr}"
    payload = _payload(r)
    assert payload["status"] == "checked", payload
    assert legal_marker.is_file(), "legal outside target was moved!"

    # 10) missing multi-level descendant under protected still matches protected path
    prot8, sub8, marker8 = fixture("missing_descendant")
    r = _run_recycle(pwsh, prot8 / "missing-level-1" / "missing-level-2", extra=str(prot8))
    assert_refused(r, marker8, "missing descendant under protected")

    # 11) malformed extra protected entry fails closed (does not silently skip)
    r = _run_recycle(pwsh, base / "nonexistent-outside", extra=r"relative\protected", check_only=True)
    assert r.returncode == 1, f"malformed extra protected: rc={r.returncode}: {r.stdout} {r.stderr}"
    payload = _payload(r)
    assert payload["status"] == "error" and "invalid protected path" in payload["message"], payload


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
        test_recycle_short_path_protection(td)
        print("OK recycle short/long path protection regressions")
    print("ALL SMOKE TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
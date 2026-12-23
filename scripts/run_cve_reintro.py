#!/usr/bin/env python3
"""Isolated TemporaryDirectory() CVE-reintroduction runner for RusshCodeCert (`Eugeny/russh v0.67.1`).

Supports:
- `--verify-case HXX`: runs the exact witness test in `harness/` against the current checkout
  (invoked inside an isolated `TemporaryDirectory()` by `rc trust-audit cve-reintro`).
- Full standalone run: executes the clean baseline in a fresh `TemporaryDirectory()`, then
  applies each `patches/H01..H12.diff` inside its own `TemporaryDirectory()` and asserts
  `12/12 PASS_BUG_CAUGHT` + dynamic W3 Lean-vs-Rust correlation (`pearson_r == 1.0`).
"""

from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.trust_audit import evaluate_reintro_verdict  # noqa: E402

CASE_TO_TEST: dict[str, str] = {
    "H01": "test_witness_h01_agent_confirm_bypass",
    "H02": "test_witness_h02_agent_lock_race",
    "H03": "test_witness_h03_agent_constraint_unbounded",
    "H04": "test_witness_h04_agent_lifetime_expiry",
    "H05": "test_witness_h05_cipher_mac_none",
    "H06": "test_witness_h06_pageant_oversized_frame",
    "H07": "test_witness_h07_pageant_mmap_oob_read",
    "H08": "test_witness_h08_curve25519_low_order_kex",
    "H09": "test_witness_h09_unexpected_channel_callbacks",
    "H10": "test_witness_h10_zero_max_packet_size",
    "H11": "test_witness_h11_pty_modes_panic",
    "H12": "test_witness_h12_non_pending_open_reply",
}


def cargo_env(base_dir: Path | None = None, nonce: str = "") -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["CARGO_NET_OFFLINE"] = "true"
    if nonce:
        env["RUSSH_CODECERT_REBUILD_NONCE"] = nonce
    shared = env.get("RUSSH_CODECERT_SHARED_TARGET_DIR", "")
    if shared:
        env["CARGO_TARGET_DIR"] = shared
    elif base_dir is not None:
        env["CARGO_TARGET_DIR"] = str(base_dir / "target_cache")
    return env


def run_verify_case(case_id: str, repo_dir: Path) -> int:
    test_fn = CASE_TO_TEST.get(case_id)
    if not test_fn:
        sys.stderr.write(f"Unknown case_id: {case_id}\n")
        return 2
    harness_dir = repo_dir / "harness"
    env = cargo_env(nonce=f"{case_id}:{repo_dir.resolve()}")
    # Force fresh build.rs / harness rebuild against THIS directory's patched third_party/russh
    cmd = [
        "cargo",
        "test",
        "--offline",
        "--locked",
        "--test",
        "bug_injection_witnesses",
        test_fn,
        "--",
        "--exact",
        "--nocapture",
        "--test-threads=1",
    ]
    proc = subprocess.run(cmd, cwd=str(harness_dir), env=env, capture_output=True, text=True)
    if proc.stdout:
        sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    return proc.returncode


def pearson_r(xs: list[float], ys: list[float]) -> float:
    n = len(xs)
    if n < 2:
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if dx == 0.0 or dy == 0.0:
        return 0.0
    return round(num / (dx * dy), 6)


def copy_repo_to(src: Path, dst: Path, ignore_names: set[str]) -> None:
    def _ignore(_dir: str, names: list[str]) -> set[str]:
        return {nm for nm in names if nm in ignore_names}

    shutil.copytree(src, dst, ignore=_ignore)


def run_full_suite(repo: Path) -> dict[str, Any]:
    spec = json.loads((repo / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    ignore_names = set(spec.get("copy_ignore", []))

    with tempfile.TemporaryDirectory(prefix="russh_reintro_cache_") as cache_td:
        env = cargo_env(Path(cache_td))
        env["RUSSH_CODECERT_SHARED_TARGET_DIR"] = env["CARGO_TARGET_DIR"]

        # 1. Executed clean baseline inside isolated TemporaryDirectory
        with tempfile.TemporaryDirectory(prefix="russh_clean_") as clean_td:
            clean_repo = Path(clean_td) / "repo"
            copy_repo_to(repo, clean_repo, ignore_names)
            clean_env = dict(env)
            clean_env["RUSSH_CODECERT_REBUILD_NONCE"] = f"clean:{clean_repo.resolve()}"
            base_proc = subprocess.run(
                [
                    "cargo",
                    "test",
                    "--offline",
                    "--locked",
                    "--test",
                    "bug_injection_witnesses",
                    "--",
                    "--test-threads=1",
                ],
                cwd=str(clean_repo / "harness"),
                env=clean_env,
                capture_output=True,
                text=True,
            )
            clean_baseline_passed = base_proc.returncode == 0

        # 2. Per-case isolated CVE reintroduction
        case_results: list[dict[str, Any]] = []
        lean_vec: list[float] = [0.0]  # clean control
        rust_vec: list[float] = [0.0 if clean_baseline_passed else 1.0]

        for c in spec["cases"]:
            cid = c["case_id"]
            token = c["expected_witness_token"]
            patch_rel = c["patch"]
            lean_disproof = repo / "lean" / "RusshCodeCert" / "BugInjection" / "Historical" / cid / "Disproof.lean"
            lean_disproved = lean_disproof.is_file() and "buggy_not_safe" in lean_disproof.read_text(encoding="utf-8")

            with tempfile.TemporaryDirectory(prefix=f"russh_{cid}_") as case_td:
                tmp_repo = Path(case_td) / "repo"
                copy_repo_to(repo, tmp_repo, ignore_names)
                apply_proc = subprocess.run(
                    ["git", "apply", str(tmp_repo / patch_rel)],
                    cwd=str(tmp_repo / c["patch_cwd"]),
                    capture_output=True,
                    text=True,
                )
                if apply_proc.returncode != 0:
                    verdict = "FAIL_PATCH_APPLY"
                    rc = apply_proc.returncode
                else:
                    case_env = dict(env)
                    case_env["RUSSH_CODECERT_REBUILD_NONCE"] = f"{cid}:{tmp_repo.resolve()}"
                    ver_proc = subprocess.run(
                        [
                            "cargo",
                            "test",
                            "--offline",
                            "--locked",
                            "--test",
                            "bug_injection_witnesses",
                            CASE_TO_TEST[cid],
                            "--",
                            "--exact",
                            "--nocapture",
                            "--test-threads=1",
                        ],
                        cwd=str(tmp_repo / "harness"),
                        env=case_env,
                        capture_output=True,
                        text=True,
                    )
                    rc = ver_proc.returncode
                    combined = (ver_proc.stdout or "") + "\n" + (ver_proc.stderr or "")
                    verdict = evaluate_reintro_verdict(rc, combined, token)

            lean_vec.append(1.0 if lean_disproved else 0.0)
            rust_vec.append(1.0 if verdict == "PASS_BUG_CAUGHT" else 0.0)
            case_results.append(
                {
                    "case_id": cid,
                    "advisory_id": c["advisory_id"],
                    "expected_witness_token": token,
                    "returncode": rc,
                    "verdict": verdict,
                    "lean_disproved": lean_disproved,
                }
            )

    passed_cases = sum(1 for r in case_results if r["verdict"] == "PASS_BUG_CAUGHT")
    total_cases = len(case_results)
    w3_r = pearson_r(lean_vec, rust_vec)
    all_ok = clean_baseline_passed and passed_cases == total_cases and total_cases > 0 and w3_r == 1.0
    return {
        "schema_version": "russh-cve-reintro-run-v1",
        "ok": all_ok,
        "verdict": "PASS_ALL_BUGS_CAUGHT" if all_ok else "FAIL",
        "clean_baseline_passed": clean_baseline_passed,
        "passed_cases": passed_cases,
        "total_cases": total_cases,
        "w3_pearson_r": w3_r,
        "cases": case_results,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="RusshCodeCert Isolated CVE-Reintroduction Runner")
    ap.add_argument("--verify-case", type=str, default="")
    ap.add_argument("--repo", type=str, default=".")
    ap.add_argument("--write", type=str, default="")
    ap.add_argument("--pretty", action="store_true")
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    if args.verify_case:
        return run_verify_case(args.verify_case, repo)

    report = run_full_suite(repo)
    out = json.dumps(report, indent=2 if args.pretty else None) + "\n"
    if args.write:
        Path(args.write).write_text(out, encoding="utf-8", newline="\n")
    sys.stdout.write(out)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

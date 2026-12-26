#!/usr/bin/env python3
"""Read-only live upstream security surface & pin auditor for `Eugeny/russh v0.67.1`.

Checks:
1. All pinned upstream files in `artifacts/upstream_pin.json` match exact LF-normalized SHA-256.
2. Comment-stripped upstream source contains every patched guard across Slots A, B, and C.
3. Fail-closed `ghsa_patched_verified` gated strictly on `artifacts/rc_cve_reintro_receipt.json`
   (`verdict == "PASS_ALL_BUGS_CAUGHT"`, `live_repo_unchanged is True`, `passed_cases == total_cases == 12`).
4. Emits `"status": "CLEAR_PUBLIC_PATCHED_UPSTREAM"` and `"auto_embargo_latched": false` when zero
   unpatched defects exist. Defaults to `--write ""` (stdout only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.trust_audit import strip_rust_comments  # noqa: E402

SURFACE_CHECKS: list[tuple[str, str, str]] = [
    ("H01", "russh/src/keys/agent/server.rs", "agent.confirm(key.clone()).await"),
    ("H02_lock", "russh/src/keys/agent/server.rs", "if !lock.is_empty() || password.is_empty()"),
    ("H02_sign", "russh/src/keys/agent/server.rs", "if locked || !present"),
    ("H03", "russh/src/keys/agent/server.rs", "if !c.contains(&Constraint::Confirm)"),
    ("H04", "russh/src/keys/agent/server.rs", "fn purge_expired(&self)"),
    ("H05_mac", "russh/src/negotiation.rs", "Ok((_, m)) if need_mac && m == mac::NONE"),
    ("H05_probe", "russh/src/cipher/mod.rs", "cipher.packet_length_to_read_for_block_length()"),
    ("H06", "pageant/src/wmmessage.rs", "if len.saturating_add(4) > _AGENT_MAX_MSGLEN"),
    ("H07", "pageant/src/wmmessage.rs", "self.pos.checked_add(n).is_none_or(|end| end > self.length)"),
    ("H08_c25519", "russh/src/kex/curve25519.rs", "if shared.0 == [0u8; 32]"),
    ("H08_hybrid", "russh/src/kex/hybrid_mlkem.rs", "if *k_cl == [0u8; 32]"),
    ("H09", "russh/src/session.rs", "pub(crate) fn is_established_channel"),
    ("H10", "russh/src/parsing.rs", "if maxpacket == 0"),
    ("H11", "russh/src/server/encrypted.rs", "if i >= modes.len()"),
    ("H12", "russh/src/session.rs", "pub(crate) fn is_pending_channel_open"),
]


def lf_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def run_live_audit(repo: Path) -> dict[str, Any]:
    pin_path = repo / "artifacts" / "upstream_pin.json"
    pin: dict[str, Any] = (
        json.loads(pin_path.read_text(encoding="utf-8"))
        if pin_path.is_file()
        else {
            "upstream_repo": "https://github.com/Eugeny/russh",
            "upstream_tag": "v0.67.1",
            "upstream_commit": "44cdd087752f990b02e32ed6558c39050d3bc715",
            "pinned_files_count": 0,
            "file_sha256": {},
        }
    )
    up = repo / "third_party" / "russh"
    upstream_present = up.is_dir()

    pin_mismatches: list[str] = []
    if upstream_present:
        for rel, expected_sha in pin["file_sha256"].items():
            p = up / rel
            if not p.is_file() or lf_sha256(p) != expected_sha:
                pin_mismatches.append(rel)
    else:
        pin_mismatches = sorted(pin["file_sha256"].keys())

    surface_results: dict[str, bool] = {}
    if upstream_present:
        cache: dict[str, str] = {}
        for check_id, rel, needle in SURFACE_CHECKS:
            fp = up / rel
            if not fp.is_file():
                surface_results[check_id] = False
                continue
            if rel not in cache:
                raw = fp.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
                cache[rel] = strip_rust_comments(raw, mask_strings=False)
            surface_results[check_id] = needle in cache[rel]
    else:
        for check_id, _, _ in SURFACE_CHECKS:
            surface_results[check_id] = False

    rc_receipt_path = repo / "artifacts" / "rc_cve_reintro_receipt.json"
    ghsa_patched_verified = False
    reintro_summary: dict[str, Any] = {"present": False}
    if rc_receipt_path.is_file():
        rc_data = json.loads(rc_receipt_path.read_text(encoding="utf-8"))
        passed = int(rc_data.get("passed_cases", 0))
        total = int(rc_data.get("total_cases", 0))
        verdict = rc_data.get("verdict", "")
        unchanged = rc_data.get("live_repo_unchanged") is True
        ghsa_patched_verified = (
            verdict == "PASS_ALL_BUGS_CAUGHT" and unchanged and total == 12 and passed == total
        )
        reintro_summary = {
            "present": True,
            "verdict": verdict,
            "live_repo_unchanged": unchanged,
            "passed_cases": passed,
            "total_cases": total,
        }

    unpatched_defects = sum(1 for v in surface_results.values() if not v)
    auto_embargo_latched = (not upstream_present) or (unpatched_defects > 0)
    all_surfaces_ok = upstream_present and unpatched_defects == 0
    pins_ok = upstream_present and len(pin_mismatches) == 0
    ok = upstream_present and pins_ok and all_surfaces_ok and ghsa_patched_verified and not auto_embargo_latched
    if ok:
        status = "CLEAR_PUBLIC_PATCHED_UPSTREAM"
    elif not upstream_present:
        status = "FAIL_UPSTREAM_CHECKOUT_MISSING"
    elif unpatched_defects > 0:
        status = "EMBARGO_UNPATCHED_DEFECT"
    else:
        status = "FAIL_AUDIT_GATE"
    return {
        "schema_version": "russh-live-audit-v1",
        "upstream_repo": pin["upstream_repo"],
        "upstream_tag": pin["upstream_tag"],
        "upstream_commit": pin["upstream_commit"],
        "upstream_checkout_present": upstream_present,
        "pinned_files_count": pin["pinned_files_count"],
        "pin_mismatches": pin_mismatches,
        "surface_checks_passed": sum(1 for v in surface_results.values() if v),
        "surface_checks_total": len(surface_results),
        "surface_checks": surface_results,
        "reintro_gate": reintro_summary,
        "ghsa_patched_verified": ghsa_patched_verified,
        "unpatched_defects_found": unpatched_defects,
        "auto_embargo_latched": auto_embargo_latched,
        "status": status,
        "ok": ok,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="RusshCodeCert Read-Only Live Upstream Auditor")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--write", type=str, default="")
    ap.add_argument("--pretty", action="store_true")
    args = ap.parse_args()

    report = run_live_audit(Path(args.repo).resolve())
    out = json.dumps(report, indent=2 if args.pretty else None) + "\n"
    if args.write:
        Path(args.write).write_text(out, encoding="utf-8", newline="\n")
    sys.stdout.write(out)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

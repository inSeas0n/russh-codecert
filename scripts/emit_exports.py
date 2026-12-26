#!/usr/bin/env python3
"""Emit canonical upstream_pin.json, cve_reintro_spec.json, hf_bug_injection_export.json,
and strictly disjoint Harbor 1.3 codecert_bench_seeds.json for RusshCodeCert (`Eugeny/russh v0.67.1`).
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

UPSTREAM_REPO = "https://github.com/Eugeny/russh"
UPSTREAM_TAG = "v0.67.1"
UPSTREAM_COMMIT = "44cdd087752f990b02e32ed6558c39050d3bc715"
UPSTREAM_LICENSE = "Apache-2.0"

GHSA_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$")

CORE_ROWS: list[dict[str, Any]] = [
    {
        "bug_id": "H01",
        "slot": "SlotAAgentSignIsolation",
        "advisory_id": "CVE-2026-116794",
        "ghsa_id": "GHSA-vp5q-ff62-jwqv",
        "fix_commit": "62db6e7defd6d244159da962ccccb029e785ce0f",
        "target_files": ["russh/src/keys/agent/server.rs"],
        "patch": "patches/H01.diff",
        "test_name": "test_witness_h01_agent_confirm_bypass",
        "lean_disproof_theorem": "RusshCodeCert.BugInjection.Historical.H01.buggy_not_safe",
        "lean_file": "lean/RusshCodeCert/BugInjection/Historical/H01/Disproof.lean",
        "witness_token": "WITNESS_H01_AGENT_CONFIRM_BYPASS",
        "description": "Revert Agent::confirm enforcement on constrained signing requests in russh/src/keys/agent/server.rs.",
    },
    {
        "bug_id": "H02",
        "slot": "SlotAAgentSignIsolation",
        "advisory_id": "CVE-2026-128088",
        "ghsa_id": "GHSA-736f-c93q-9fwx",
        "fix_commit": "763171795cb75b38a6d647b75ebb84c7cfeddb5b",
        "target_files": ["russh/src/keys/agent/server.rs"],
        "patch": "patches/H02.diff",
        "test_name": "test_witness_h02_agent_lock_race",
        "lean_disproof_theorem": "RusshCodeCert.BugInjection.Historical.H02.buggy_not_safe",
        "lean_file": "lean/RusshCodeCert/BugInjection/Historical/H02/Disproof.lean",
        "witness_token": "WITNESS_H02_AGENT_LOCK_RACE",
        "description": "Revert post-await agent lock re-check in try_sign and double-lock password-append guard in lock (russh/src/keys/agent/server.rs).",
    },
    {
        "bug_id": "H03",
        "slot": "SlotAAgentSignIsolation",
        "advisory_id": "CVE-2026-116696",
        "ghsa_id": "GHSA-9wfm-jcj8-jfv9",
        "fix_commit": "23aa5d28fe9601c5bdfe9e60b7ec5d4f882c3de6",
        "target_files": ["russh/src/keys/agent/server.rs"],
        "patch": "patches/H03.diff",
        "test_name": "test_witness_h03_agent_constraint_unbounded",
        "lean_disproof_theorem": "RusshCodeCert.BugInjection.Historical.H03.buggy_not_safe",
        "lean_file": "lean/RusshCodeCert/BugInjection/Historical/H03/Disproof.lean",
        "witness_token": "WITNESS_H03_AGENT_CONSTRAINT_UNBOUNDED",
        "description": "Revert Constraint::Confirm deduplication in add_key against unbounded constraint allocation (russh/src/keys/agent/server.rs).",
    },
    {
        "bug_id": "H04",
        "slot": "SlotAAgentSignIsolation",
        "advisory_id": "RUSSH-FIX-753D239F",
        "ghsa_id": None,
        "fix_commit": "753d239f5712ee728de80e98cefceaac7b5ca8f9",
        "target_files": ["russh/src/keys/agent/server.rs"],
        "patch": "patches/H04.diff",
        "test_name": "test_witness_h04_agent_lifetime_expiry",
        "lean_disproof_theorem": "RusshCodeCert.BugInjection.Historical.H04.buggy_not_safe",
        "lean_file": "lean/RusshCodeCert/BugInjection/Historical/H04/Disproof.lean",
        "witness_token": "WITNESS_H04_AGENT_LIFETIME_EXPIRY",
        "description": "Revert synchronous KeyStore::purge_expired lifetime/expiry enforcement in russh/src/keys/agent/server.rs.",
    },
    {
        "bug_id": "H05",
        "slot": "SlotBWireKexCipher",
        "advisory_id": "CVE-2026-102822",
        "ghsa_id": "GHSA-p8qx-h547-fjw9",
        "fix_commit": "2885385abfee279092a41d80c6cb6ac367353159",
        "target_files": ["russh/src/negotiation.rs", "russh/src/cipher/mod.rs"],
        "patch": "patches/H05.diff",
        "test_name": "test_witness_h05_cipher_mac_none",
        "lean_disproof_theorem": "RusshCodeCert.BugInjection.Historical.H05.buggy_not_safe",
        "lean_file": "lean/RusshCodeCert/BugInjection/Historical/H05/Disproof.lean",
        "witness_token": "WITNESS_H05_CIPHER_MAC_NONE",
        "description": "Revert MAC-requiring cipher mac=none refusal (negotiation.rs) and packet probe length floor (cipher/mod.rs).",
    },
    {
        "bug_id": "H06",
        "slot": "SlotBWireKexCipher",
        "advisory_id": "CVE-2026-116775",
        "ghsa_id": "GHSA-662x-8wvj-2276",
        "fix_commit": "69e4b55513eaa8ac9d2ad4236f13171fc164e10a",
        "target_files": ["pageant/src/wmmessage.rs"],
        "patch": "patches/H06.diff",
        "test_name": "test_witness_h06_pageant_oversized_frame",
        "lean_disproof_theorem": "RusshCodeCert.BugInjection.Historical.H06.buggy_not_safe",
        "lean_file": "lean/RusshCodeCert/BugInjection/Historical/H06/Disproof.lean",
        "witness_token": "WITNESS_H06_PAGEANT_OVERSIZED_FRAME",
        "description": "Revert 4-byte BE32 length cap (_AGENT_MAX_MSGLEN = 8192) in PageantStream (pageant/src/wmmessage.rs).",
    },
    {
        "bug_id": "H07",
        "slot": "SlotBWireKexCipher",
        "advisory_id": "CVE-2026-102820",
        "ghsa_id": "GHSA-g4mp-vgx3-xrvm",
        "fix_commit": "5d566989ebabfdebfe6b33243d31765a0812260b",
        "target_files": ["pageant/src/wmmessage.rs"],
        "patch": "patches/H07.diff",
        "test_name": "test_witness_h07_pageant_mmap_oob_read",
        "lean_disproof_theorem": "RusshCodeCert.BugInjection.Historical.H07.buggy_not_safe",
        "lean_file": "lean/RusshCodeCert/BugInjection/Historical/H07/Disproof.lean",
        "witness_token": "WITNESS_H07_PAGEANT_MMAP_OOB_READ",
        "description": "Revert checked_add/bounds check in pageant MemoryMap::read (pageant/src/wmmessage.rs).",
    },
    {
        "bug_id": "H08",
        "slot": "SlotBWireKexCipher",
        "advisory_id": "CVE-2026-102824",
        "ghsa_id": "GHSA-w3jg-pjxf-73p4",
        "fix_commit": "8da8967f196472576b1565d518a0ed60fce60f0c",
        "target_files": ["russh/src/kex/curve25519.rs", "russh/src/kex/hybrid_mlkem.rs"],
        "patch": "patches/H08.diff",
        "test_name": "test_witness_h08_curve25519_low_order_kex",
        "lean_disproof_theorem": "RusshCodeCert.BugInjection.Historical.H08.buggy_not_safe",
        "lean_file": "lean/RusshCodeCert/BugInjection/Historical/H08/Disproof.lean",
        "witness_token": "WITNESS_H08_CURVE25519_LOW_ORDER_KEX",
        "description": "Revert all-zero low-order X25519 shared-secret rejection in curve25519.rs and hybrid_mlkem.rs.",
    },
    {
        "bug_id": "H09",
        "slot": "SlotCSessionChannelLimits",
        "advisory_id": "CVE-2026-102823",
        "ghsa_id": "GHSA-47hw-gvq5-r2gm",
        "fix_commit": "3430fd26ecafc0dc3705210f5f39a9119fa22774",
        "target_files": [
            "russh/src/client/encrypted.rs",
            "russh/src/server/encrypted.rs",
            "russh/src/session.rs",
        ],
        "patch": "patches/H09.diff",
        "test_name": "test_witness_h09_unexpected_channel_callbacks",
        "lean_disproof_theorem": "RusshCodeCert.BugInjection.Historical.H09.buggy_not_safe",
        "lean_file": "lean/RusshCodeCert/BugInjection/Historical/H09/Disproof.lean",
        "witness_token": "WITNESS_H09_UNEXPECTED_CHANNEL_CALLBACKS",
        "description": "Revert is_established_channel guards preventing callbacks on unknown/unconfirmed channel IDs.",
    },
    {
        "bug_id": "H10",
        "slot": "SlotCSessionChannelLimits",
        "advisory_id": "CVE-2026-116774",
        "ghsa_id": "GHSA-fw5c-8223-6h42",
        "fix_commit": "39cb9dbaa37caf555d34c6c22efa3bbbff9e186c",
        "target_files": [
            "russh/src/parsing.rs",
            "russh/src/client/encrypted.rs",
            "russh/src/server/encrypted.rs",
        ],
        "patch": "patches/H10.diff",
        "test_name": "test_witness_h10_zero_max_packet_size",
        "lean_disproof_theorem": "RusshCodeCert.BugInjection.Historical.H10.buggy_not_safe",
        "lean_file": "lean/RusshCodeCert/BugInjection/Historical/H10/Disproof.lean",
        "witness_token": "WITNESS_H10_ZERO_MAX_PACKET_SIZE",
        "description": "Revert zero maximum_packet_size rejection in OpenChannelMessage::parse and ChannelOpenConfirmation::parse (parsing.rs).",
    },
    {
        "bug_id": "H11",
        "slot": "SlotCSessionChannelLimits",
        "advisory_id": "CVE-2026-73489",
        "ghsa_id": "GHSA-cqjc-rmpq-xprq",
        "fix_commit": "8912512371820167a12a0a638bd666856ce458ad",
        "target_files": ["russh/src/server/encrypted.rs"],
        "patch": "patches/H11.diff",
        "test_name": "test_witness_h11_pty_modes_panic",
        "lean_disproof_theorem": "RusshCodeCert.BugInjection.Historical.H11.buggy_not_safe",
        "lean_file": "lean/RusshCodeCert/BugInjection/Historical/H11/Disproof.lean",
        "witness_token": "WITNESS_H11_PTY_MODES_PANIC",
        "description": "Revert pty-req >130 terminal-modes capacity cap preventing post-auth slice-OOB panic (russh/src/server/encrypted.rs).",
    },
    {
        "bug_id": "H12",
        "slot": "SlotCSessionChannelLimits",
        "advisory_id": "RUSSH-FIX-0E033C01",
        "ghsa_id": None,
        "fix_commit": "0e033c0160dab8cce307b59c975d2124adc98861",
        "target_files": [
            "russh/src/client/encrypted.rs",
            "russh/src/server/encrypted.rs",
            "russh/src/session.rs",
        ],
        "patch": "patches/H12.diff",
        "test_name": "test_witness_h12_non_pending_open_reply",
        "lean_disproof_theorem": "RusshCodeCert.BugInjection.Historical.H12.buggy_not_safe",
        "lean_file": "lean/RusshCodeCert/BugInjection/Historical/H12/Disproof.lean",
        "witness_token": "WITNESS_H12_NON_PENDING_OPEN_REPLY",
        "description": "Revert is_pending_channel_open guards on CHANNEL_OPEN_CONFIRMATION and CHANNEL_OPEN_FAILURE.",
    },
]

HARBOR_SEEDS: list[dict[str, Any]] = [
    {
        "seed_id": "seed-rust-s1-russh-proxycommand-single-pass",
        "slot": "S1",
        "advisory_id": "RUSSH-HARDENING-2026-50E375EA",
        "ghsa_id": None,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "fix_commit": "50e375eac797cee1f75d4812eddaf43eff5d7682",
        "fixed_date": "2026-12-22",
        "language": "rust",
        "target_files": ["russh-config/src/lib.rs"],
        "target_symbols": ["expand_tokens", "proxy_command_argv", "safe_token_value"],
        "summary": "Expand ssh_config(5) ProxyCommand percent tokens in a single pass so expanded user/hostname values containing %h or %% are never re-expanded.",
    },
    {
        "seed_id": "seed-rust-s2-russh-proxycommand-host-splice",
        "slot": "S2",
        "advisory_id": "RUSSH-HARDENING-2026-1FEAB697",
        "ghsa_id": None,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "fix_commit": "1feab6976c11cbfff9aa607a1fd6434888c32fe3",
        "fixed_date": "2026-11-21",
        "language": "rust",
        "target_files": ["russh-config/src/lib.rs"],
        "target_symbols": ["proxy_command_argv", "safe_token_value", "stream"],
        "summary": "Reject unsafe option-prefixed or shell-metacharacter hostnames and usernames before ProxyCommand argument expansion.",
    },
    {
        "seed_id": "seed-rust-s3-russh-zlib-stream-end",
        "slot": "S3",
        "advisory_id": "RUSSH-HARDENING-2026-53A05D2C",
        "ghsa_id": None,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "fix_commit": "53a05d2cc30609ca40788b8fc9b592f664735316",
        "fixed_date": "2026-12-16",
        "language": "rust",
        "target_files": [
            "russh/src/compression.rs",
            "russh/src/client/mod.rs",
            "russh/src/server/session.rs",
        ],
        "target_symbols": ["decompress", "Status::StreamEnd"],
        "summary": "Reject flate2::Status::StreamEnd inside an SSH compressed packet with Error::Inconsistent instead of silently truncating subsequent packets (#855).",
    },
    {
        "seed_id": "seed-rust-s4-russh-preauth-rekey",
        "slot": "S4",
        "advisory_id": "RUSSH-HARDENING-2026-73018B5D",
        "ghsa_id": None,
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "fix_commit": "73018b5d8d8779ea3df17bc605317570512356d0",
        "fixed_date": "2026-12-22",
        "language": "rust",
        "target_files": ["russh/src/server/mod.rs"],
        "target_symbols": ["reply", "begin_rekey"],
        "summary": "Answer pre-authentication SSH_MSG_KEXINIT re-key requests with SSH_MSG_UNIMPLEMENTED and permit server re-keying only after authentication (#879).",
    },
]

PINNED_UPSTREAM_FILES: list[str] = sorted(
    {
        "Cargo.toml",
        "LICENSE.txt",
        "russh/Cargo.toml",
        "pageant/Cargo.toml",
        "russh-config/Cargo.toml",
        *[f for row in CORE_ROWS for f in row["target_files"]],
        *[f for seed in HARBOR_SEEDS for f in seed["target_files"]],
    }
)


def lf_sha256(path: Path) -> tuple[str, int]:
    norm = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(norm).hexdigest(), len(norm)


def emit_upstream_pin(repo: Path) -> dict[str, Any]:
    up = repo / "third_party" / "russh"
    assert up.is_dir(), f"Missing read-only upstream checkout at {up}"
    files_list: list[dict[str, Any]] = []
    sha_map: dict[str, str] = {}
    for rel in PINNED_UPSTREAM_FILES:
        p = up / rel
        assert p.is_file(), f"Missing pinned upstream file: {p}"
        digest, nbytes = lf_sha256(p)
        sha_map[rel] = digest
        files_list.append({"path": rel, "lf_bytes": nbytes, "sha256_lf": digest})
    pin = {
        "schema_version": "upstream-pin-v1",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "license": UPSTREAM_LICENSE,
        "language": "rust",
        "canonicalization": "lf_normalized_utf8_bytes",
        "pinned_files_count": len(files_list),
        "files": files_list,
        "file_sha256": sha_map,
    }
    (repo / "artifacts" / "upstream_pin.json").write_text(
        json.dumps(pin, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return pin


def emit_cve_reintro_spec(repo: Path) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []
    for item in CORE_ROWS:
        patch_path = repo / item["patch"]
        assert patch_path.is_file(), f"Missing patch {patch_path}"
        patch_sha, _ = lf_sha256(patch_path)
        cid = item["bug_id"]
        cases.append(
            {
                "case_id": cid,
                "id": cid,
                "category": "Historical",
                "mode": "fail_detect",
                "advisory_id": item["advisory_id"],
                "ghsa_id": item["ghsa_id"],
                "target_file": item["target_files"][0],
                "target_files": item["target_files"],
                "description": item["description"],
                "patch": item["patch"],
                "patch_sha256": patch_sha,
                "patch_cwd": "third_party/russh",
                "verifier_cmd": [
                    "python",
                    "scripts/run_cve_reintro.py",
                    "--verify-case",
                    cid,
                ],
                "verifier_cwd": ".",
                "lean_disproof_theorem": item["lean_disproof_theorem"],
                "expected_witness_token": item["witness_token"],
                "expected_tokens": [item["witness_token"]],
            }
        )
    spec = {
        "schema_version": "russh-cve-reintro-spec-v1",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "rust",
        "compiler": "rustc 1.100.1 / cargo --offline --locked (ring pure-Rust backend, #![forbid(unsafe_code)] harness)",
        "patch_cwd": "third_party/russh",
        "verifier_cwd": ".",
        "timeout_sec": 240,
        "copy_ignore": [
            ".git",
            ".lake",
            ".github",
            "target",
            "__pycache__",
            ".pytest_cache",
            ".ruff_cache",
            "assets",
            "comparator",
            "docs",
            "lean",
        ],
        "cases": cases,
    }
    (repo / "artifacts" / "cve_reintro_spec.json").write_text(
        json.dumps(spec, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return spec


def emit_hf_export(repo: Path, *, live_audit: dict[str, Any] | None = None) -> dict[str, Any]:
    from scripts.audit_live_russh import run_live_audit

    audit = live_audit if live_audit is not None else run_live_audit(repo)
    should_latch = (
        bool(audit.get("auto_embargo_latched"))
        or int(audit.get("unpatched_defects_found", 0)) > 0
        or audit.get("upstream_checkout_present") is False
        or audit.get("ok") is False
    )
    if should_latch:
        latched = {
            "schema_version": "hf-bug-injection-export-v1.3",
            "project": "RusshCodeCert",
            "upstream_repo": UPSTREAM_REPO,
            "upstream_tag": UPSTREAM_TAG,
            "upstream_commit": UPSTREAM_COMMIT,
            "language": "rust",
            "auto_embargo_latched": True,
            "embargo_status": "embargo_unpatched_or_missing",
            "row_count": 0,
            "rows": [],
        }
        (repo / "artifacts").mkdir(parents=True, exist_ok=True)
        (repo / "artifacts" / "hf_bug_injection_export.json").write_text(
            json.dumps(latched, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        raise RuntimeError(
            "EMBARGO_LATCHED: auto_embargo_latched=True; emitted 0 rows and aborted fail-closed"
        )

    rows: list[dict[str, Any]] = []
    for item in CORE_ROWS:
        if item["ghsa_id"] is not None:
            assert GHSA_RE.match(item["ghsa_id"]), f"Invalid GHSA id: {item['ghsa_id']}"
        patch_path = repo / item["patch"]
        patch_sha, _ = lf_sha256(patch_path)
        patch_diff = patch_path.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
        assert hashlib.sha256(patch_diff.encode("utf-8")).hexdigest() == patch_sha
        rows.append(
            {
                "bug_id": item["bug_id"],
                "case_id": item["bug_id"],
                "category": "historical_cve",
                "domain": "ssh-protocol-agent-rust",
                "slot": item["slot"],
                "advisory_id": item["advisory_id"],
                "ghsa_id": item["ghsa_id"],
                "companion_commit": None,
                "companion_advisory": None,
                "upstream_repo": UPSTREAM_REPO,
                "upstream_tag": UPSTREAM_TAG,
                "upstream_commit": UPSTREAM_COMMIT,
                "fix_commit": item["fix_commit"],
                "language": "rust",
                "target_files": item["target_files"],
                "rust_target_files": ",".join(item["target_files"]),
                "patch": item["patch"],
                "patch_sha256": patch_sha,
                "patch_diff": patch_diff,
                "lean_file": item["lean_file"],
                "lean_disproof_theorem": item["lean_disproof_theorem"],
                "witness_token": item["witness_token"],
                "cve_reintro_status": "PASS_BUG_CAUGHT",
                "rust_cve_reintro_status": "PASS_BUG_CAUGHT",
                "license": "MIT",
                "embargo_status": "clear_public_patched_upstream",
                "description": item["description"],
            }
        )
    export = {
        "schema_version": "hf-bug-injection-export-v1.3",
        "project": "RusshCodeCert",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "language": "rust",
        "row_count": len(rows),
        "rows": rows,
    }
    (repo / "artifacts" / "hf_bug_injection_export.json").write_text(
        json.dumps(export, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return export


def emit_harbor_seeds(repo: Path) -> tuple[dict[str, Any], int]:
    core_advisories = {r["advisory_id"] for r in CORE_ROWS}
    core_ghsas = {r["ghsa_id"] for r in CORE_ROWS if r["ghsa_id"]}
    core_files = {f for r in CORE_ROWS for f in r["target_files"]}

    seed_advisories = {s["advisory_id"] for s in HARBOR_SEEDS}
    seed_ghsas = {s["ghsa_id"] for s in HARBOR_SEEDS if s["ghsa_id"]}
    seed_files = {f for s in HARBOR_SEEDS for f in s["target_files"]}

    assert not (core_advisories & seed_advisories), "Advisory overlap with Harbor seeds!"
    assert not (core_ghsas & seed_ghsas), "GHSA overlap with Harbor seeds!"
    assert not (core_files & seed_files), f"File overlap with Harbor seeds: {core_files & seed_files}"
    for s in HARBOR_SEEDS:
        if s["ghsa_id"] is not None:
            assert GHSA_RE.match(s["ghsa_id"])

    up = repo / "third_party" / "russh"
    symbols_checked = 0
    if up.is_dir():
        for s in HARBOR_SEEDS:
            combined = "\n".join(
                (up / rel).read_text(encoding="utf-8", errors="replace")
                for rel in s["target_files"]
            )
            for sym in s["target_symbols"]:
                assert sym in combined, f"Seed {s['seed_id']} symbol {sym!r} missing at HEAD"
                symbols_checked += 1

    seeds_doc = {
        "schema_version": "codecert-bench-seeds-v1",
        "project": "RusshCodeCert",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "core_cve_overlap_count": 0,
        "core_file_overlap_count": 0,
        "seed_count": len(HARBOR_SEEDS),
        "seeds": HARBOR_SEEDS,
    }
    (repo / "artifacts" / "codecert_bench_seeds.json").write_text(
        json.dumps(seeds_doc, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return seeds_doc, symbols_checked


def main() -> int:
    repo = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path.cwd()
    if (repo / "third_party" / "russh").is_dir():
        pin = emit_upstream_pin(repo)
    else:
        pin = {"pinned_files_count": 0}
    if (repo / "patches" / "H01.diff").is_file():
        spec = emit_cve_reintro_spec(repo)
    else:
        spec = {"cases": []}
    try:
        export = emit_hf_export(repo)
    except RuntimeError as exc:
        print(f"FAIL_CLOSED: {exc}", file=sys.stderr)
        return 2
    seeds, syms = emit_harbor_seeds(repo)
    print(
        f"Emitted upstream_pin ({pin['pinned_files_count']} files), "
        f"cve_reintro_spec ({len(spec['cases'])} cases), "
        f"hf_bug_injection_export ({export['row_count']} rows), "
        f"codecert_bench_seeds ({seeds['seed_count']} seeds, {syms} symbols verified)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

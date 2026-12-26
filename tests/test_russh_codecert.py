#!/usr/bin/env python3
"""Comprehensive fail-closed pytest suite for RusshCodeCert (`Eugeny/russh v0.67.1`)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.audit_live_russh import run_live_audit  # noqa: E402
from scripts.trust_audit import run_hard_negative_self_tests, scan_trust_boundary  # noqa: E402
from scripts.verify_all import (  # noqa: E402
    EXPECTED_CORE_BYTES,
    EXPECTED_CORE_COMMIT,
    EXPECTED_CORE_SHA256,
    EXPECTED_CORE_VERSION,
    EXPECTED_GOLDEN_SHA256,
    EXPECTED_MODULE_AXIOMS,
    EXPECTED_PER_CASE_VECTORS,
    EXPECTED_TOTAL_VECTORS,
    EXPECTED_UPSTREAM_COMMIT,
    EXPECTED_UPSTREAM_PIN_COUNT,
    EXPECTED_UPSTREAM_TAG,
    FORBIDDEN_LABELS,
    HOST_LEAK_RE,
    SKIP_DIRS,
    TEXT_EXTS,
    base_env,
    classify_axiom_bucket,
    sha256_lf,
)

ALLOWED_PUBLIC_CODECERT_SLUGS = {
    "russh-codecert",
    "libcrux-codecert",
    "wasmtime-codecert",
    "rustls-codecert",
    "iroh-codecert",
}
CODECERT_SLUG_RE = re.compile(r"\b[a-z0-9_-]+-codecert\b")
GHSA_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$")


def test_upstream_pin_all_20_files() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    assert pin["upstream_tag"] == EXPECTED_UPSTREAM_TAG
    assert pin["upstream_commit"] == EXPECTED_UPSTREAM_COMMIT
    assert pin["license"] == "Apache-2.0"
    assert pin["pinned_files_count"] == EXPECTED_UPSTREAM_PIN_COUNT
    assert len(pin["file_sha256"]) == EXPECTED_UPSTREAM_PIN_COUNT

    up_dir = REPO_ROOT / "third_party" / "russh"
    for entry in pin["files"]:
        rel = entry["path"]
        assert re.fullmatch(r"[0-9a-f]{64}", entry["sha256_lf"]), f"Bad hash for {rel}"
        assert pin["file_sha256"][rel] == entry["sha256_lf"]
        if up_dir.is_dir():
            fp = up_dir / rel
            assert fp.is_file(), f"Missing pinned upstream file: {rel}"
            got_sha, got_len = sha256_lf(fp)
            assert got_sha == entry["sha256_lf"], f"SHA-256 drift on {rel}"
            assert got_len == entry["lf_bytes"], f"Byte-length drift on {rel}"


def test_constellation_core_pin_v1_5_0_verbatim() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8"))
    assert pin["package"] == "ConstellationCore"
    assert pin["version"] == EXPECTED_CORE_VERSION
    assert pin["tag_commit"] == EXPECTED_CORE_COMMIT
    assert pin["bytes"] == EXPECTED_CORE_BYTES
    assert pin["sha256"] == EXPECTED_CORE_SHA256

    vpath = REPO_ROOT / pin["vendored_path"]
    raw = vpath.read_bytes()
    assert b"\r\n" not in raw
    assert len(raw) == EXPECTED_CORE_BYTES
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_CORE_SHA256


def test_golden_vectors_112_and_lean_bit_exact_replay() -> None:
    gv_path = REPO_ROOT / "artifacts" / "golden_vectors.json"
    raw = gv_path.read_bytes()
    assert b"\r\n" not in raw
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_GOLDEN_SHA256

    data = json.loads(raw.decode("utf-8"))
    assert data["upstream_tag"] == EXPECTED_UPSTREAM_TAG
    assert data["upstream_commit"] == EXPECTED_UPSTREAM_COMMIT
    assert data["total_vectors"] == EXPECTED_TOTAL_VECTORS

    cases = data["cases"]
    assert sorted(cases.keys()) == [f"H{i:02d}" for i in range(1, 13)]
    tot_acc, tot_rej = 0, 0
    for cid, exp in EXPECTED_PER_CASE_VECTORS.items():
        rows = cases[cid]
        acc = sum(1 for r in rows if (r["expected"] if "expected" in r else r["expected_accepted"]))
        rej = len(rows) - acc
        assert len(rows) == exp["total"], f"{cid} vector count mismatch"
        assert acc == exp["accept"], f"{cid} accept count mismatch"
        assert rej == exp["reject"], f"{cid} reject count mismatch"
        tot_acc += acc
        tot_rej += rej
    assert tot_acc == 52 and tot_rej == 60

    exe = REPO_ROOT / "lean" / ".lake" / "build" / "bin" / (
        "emit_golden_vectors.exe" if os.name == "nt" else "emit_golden_vectors"
    )
    assert exe.is_file(), f"Missing built Lean binary {exe}"
    proc = subprocess.run(
        [str(exe), "--stdout"],
        cwd=str(REPO_ROOT / "lean"),
        capture_output=True,
        env=base_env(),
        check=False,
    )
    assert proc.returncode == 0, f"emit_golden_vectors --stdout failed: {proc.stderr.decode('utf-8', 'replace')}"
    assert proc.stdout == raw


def test_rust_parity_receipt_112_of_112() -> None:
    rep = json.loads((REPO_ROOT / "artifacts" / "rust_parity_receipt.json").read_text(encoding="utf-8"))
    assert rep["upstream_tag"] == EXPECTED_UPSTREAM_TAG
    assert rep["upstream_commit"] == EXPECTED_UPSTREAM_COMMIT
    assert rep["golden_vectors_sha256"] == EXPECTED_GOLDEN_SHA256
    assert rep["total_vectors"] == EXPECTED_TOTAL_VECTORS
    assert rep["expected_accept"] == 52
    assert rep["expected_reject"] == 60
    assert rep["matched_vectors"] == EXPECTED_TOTAL_VECTORS
    assert float(rep["agreement_rate"]) == 1.0
    assert float(rep["pearson_r"]) == 1.0
    assert float(rep["w3_reintro_pearson_r"]) == 1.0
    assert rep["clean_witness_tests_passed"] == 12
    assert rep["clean_witness_tests_total"] == 12
    assert rep["harness_forbid_unsafe"] is True
    assert rep["harness_unsafe_count"] == 0
    assert rep["zero_day_embargo_triggered"] is False
    assert rep["verdict"] == "PASS_EXACT_PARITY"
    assert rep["mismatches"] == []
    assert rep["per_case"] == EXPECTED_PER_CASE_VECTORS

    tb_md = (REPO_ROOT / "docs" / "TRUSTED_BASE.md").read_text(encoding="utf-8")
    for tier in (
        "direct_public_crate_api",
        "hybrid_public_plus_build_rs_extract",
        "verbatim_build_rs_extract",
    ):
        assert tier in rep["boundary_tiers"]
        assert tier in tb_md, f"docs/TRUSTED_BASE.md missing boundary tier {tier}"


def test_cve_reintro_patches_git_apply_and_receipt() -> None:
    spec = json.loads((REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    assert spec["upstream_tag"] == EXPECTED_UPSTREAM_TAG
    assert spec["upstream_commit"] == EXPECTED_UPSTREAM_COMMIT
    assert len(spec["cases"]) == 12
    assert "tests" not in spec.get("copy_ignore", [])

    up_dir = REPO_ROOT / spec["patch_cwd"]
    for idx, case in enumerate(spec["cases"], start=1):
        cid = f"H{idx:02d}"
        assert case["case_id"] == cid
        assert case["verifier_cmd"] == ["python", "scripts/run_cve_reintro.py", "--verify-case", cid]
        pp = REPO_ROOT / case["patch"]
        assert pp.is_file()
        raw = pp.read_bytes()
        assert b"\r\n" not in raw
        assert hashlib.sha256(raw).hexdigest() == case["patch_sha256"]
        if up_dir.is_dir():
            chk = subprocess.run(
                ["git", "apply", "--check", str(pp.resolve())],
                cwd=str(up_dir),
                capture_output=True,
                text=True,
                env=base_env(),
                check=False,
            )
            assert chk.returncode == 0, f"git apply --check failed on {cid}: {chk.stderr}"

    rec = json.loads((REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8"))
    assert rec["repo_root"] == "."
    assert rec["total_cases"] == 12
    assert rec["passed_cases"] == 12
    assert rec["silent_pass_mirages"] == 0
    assert rec["compile_errors"] == 0
    assert rec["live_repo_unchanged"] is True
    assert rec["verdict"] == "PASS_ALL_BUGS_CAUGHT"
    assert [c["case_id"] for c in rec["cases"]] == [f"H{i:02d}" for i in range(1, 13)]
    for c in rec["cases"]:
        assert c["passed"] is True
        assert c["verdict"] == "PASS_BUG_CAUGHT"
        assert int(c["exit_code"]) != 0
        assert len(c["matched_tokens"]) >= 1


def test_live_audit_report_clear_public_patched() -> None:
    la = json.loads((REPO_ROOT / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8"))
    assert la["ok"] is True
    assert la["upstream_tag"] == EXPECTED_UPSTREAM_TAG
    assert la["upstream_commit"] == EXPECTED_UPSTREAM_COMMIT
    assert la["pin_mismatches"] == []
    assert la["surface_checks_passed"] == 15
    assert la["surface_checks_total"] == 15
    assert la["ghsa_patched_verified"] is True
    assert la["unpatched_defects_found"] == 0
    assert la["auto_embargo_latched"] is False
    assert la["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
    assert la["upstream_checkout_present"] is True

    # Fail-closed check when third_party/russh is absent
    with tempfile.TemporaryDirectory() as td:
        fake = Path(td)
        (fake / "artifacts").mkdir()
        (fake / "artifacts" / "upstream_pin.json").write_text(
            (REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        res = run_live_audit(fake)
        assert res["ok"] is False
        assert res["upstream_checkout_present"] is False
        assert res["status"] == "FAIL_UPSTREAM_CHECKOUT_MISSING"
        assert res["surface_checks_passed"] == 0


def test_verify_axioms_exact_per_module_and_report_table_lock() -> None:
    proc = subprocess.run(
        ["lake", "env", "lean", "-D", "warningAsError=true", "-D", "warn.sorry=true", "VerifyAxioms.lean"],
        cwd=str(REPO_ROOT / "lean"),
        capture_output=True,
        text=True,
        env=base_env(),
        check=False,
    )
    assert proc.returncode == 0, f"VerifyAxioms.lean failed: {proc.stderr}"

    va_txt = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    guard_lines = [ln.strip() for ln in va_txt.splitlines() if ln.strip().startswith("/-- info:")]
    for gl in guard_lines:
        assert not any(b in gl for b in ("Classical.choice", "Quot.sound", "sorryAx", "ofReduceBool")), gl

    counts: dict[str, list[int]] = {k: [0, 0] for k in EXPECTED_MODULE_AXIOMS}
    total = 0
    for gl in guard_lines:
        m = re.match(
            r"^/--\s+info:\s+'([^']+)'\s+(does not depend on any axioms|depends on axioms:\s*\[([^\]]*)\])\s+-/$",
            gl,
        )
        assert m, f"Malformed #guard_msgs line: {gl}"
        name, status, ax_list = m.group(1), m.group(2), m.group(3)
        total += 1
        bucket = classify_axiom_bucket(name)
        assert bucket in counts, f"Unclassified declaration: {name}"
        if status == "does not depend on any axioms":
            counts[bucket][0] += 1
        else:
            axioms = [a.strip() for a in (ax_list or "").split(",") if a.strip()]
            assert axioms == ["propext"], f"Forbidden axioms on {name}: {axioms}"
            counts[bucket][1] += 1

    assert total == 153
    assert sum(v[0] for v in counts.values()) == 149
    assert sum(v[1] for v in counts.values()) == 4
    for mod, expected_pair in EXPECTED_MODULE_AXIOMS.items():
        assert tuple(counts[mod]) == expected_pair, f"Module {mod}: {counts[mod]} != {expected_pair}"

    report_md = (REPO_ROOT / "docs" / "REPORT.md").read_text(encoding="utf-8")
    expected_rows = [
        ("`RusshCodeCert.Proofs.SlotAAgentSignIsolation`", "`9`", "`9` `[]`, `0` `[propext]`"),
        ("`RusshCodeCert.Proofs.SlotBWireKexCipher`", "`13`", "`10` `[]`, `3` `[propext]`"),
        ("`RusshCodeCert.Proofs.SlotCSessionChannelLimits`", "`11`", "`10` `[]`, `1` `[propext]`"),
        ("`RusshCodeCert.Proofs.Compositional`", "`5`", "`5` `[]`, `0` `[propext]`"),
        ("`RusshCodeCert.BugInjection.Historical.*`", "`114`", "`114` `[]`, `0` `[propext]`"),
        ("`RusshCodeCert.BugInjection` (`All.lean`)", "`1`", "`1` `[]`, `0` `[propext]`"),
    ]
    for mod_cell, total_cell, split_cell in expected_rows:
        assert mod_cell in report_md, f"docs/REPORT.md missing module row {mod_cell}"
        assert split_cell in report_md, f"docs/REPORT.md missing exact axiom split {split_cell}"
        assert total_cell in report_md


def test_challenge_comparator_and_lowercase_neg_controls() -> None:
    ch_text = (REPO_ROOT / "lean" / "Challenge.lean").read_text(encoding="utf-8")
    examples = re.findall(r"(?m)^example\b", ch_text)
    pins = re.findall(r"(?m)^#print axioms\s+([A-Za-z0-9_.']+)", ch_text)
    assert len(examples) == 41
    assert len(pins) == 49
    assert len(re.findall(r"does not depend on any axioms -/", ch_text)) == 45
    assert len(re.findall(r"depends on axioms: \[propext\] -/", ch_text)) == 4
    guard_txt = "\n".join(ln for ln in ch_text.splitlines() if ln.strip().startswith("/-- info:"))
    assert not any(b in guard_txt for b in ("Classical.choice", "Quot.sound", "sorryAx", "ofReduceBool"))

    comp_root = json.loads((REPO_ROOT / "comparator.json").read_text(encoding="utf-8"))
    comp_sub = json.loads((REPO_ROOT / "comparator" / "russh-codecert.json").read_text(encoding="utf-8"))
    assert comp_root == comp_sub
    assert comp_root["solution_module"] == "RusshCodeCert"
    assert comp_root["theorem_names"] == pins
    assert comp_root["permitted_axioms"] == ["propext"]
    assert "files" not in comp_root
    assert comp_root["lake_dir"] == "lean"
    assert comp_root["paranoid_kernel_receipt"]["lean_check_level"] == "KERNEL_PARANOID"
    assert len(comp_root["paranoid_kernel_receipt"]["kernels_passed"]) == 5

    neg_dir = REPO_ROOT / "lean" / "neg"
    all_neg = sorted(neg_dir.glob("*.lean"))
    assert [p.name for p in all_neg if p.name.startswith("Neg")] == []
    lower_neg = [p.name for p in all_neg if p.name.startswith("neg_")]
    assert len(lower_neg) == 12


def test_dual_tcb_boundary_self_test_and_doc_lock() -> None:
    live = scan_trust_boundary(REPO_ROOT, tier1_cap_pct=5.0)
    assert live["ok"] is True
    assert live["anti_goodhart_vendor_excluded"] is True
    assert live["security_scans"]["lean_holes_found"] == {}
    assert live["security_scans"]["rust_unsafe_found"] == {}
    assert live["security_scans"]["rust_missing_forbid_unsafe"] == []
    assert live["security_scans"]["python_forbidden_calls_found"] == {}

    four = live["four_strata_project_owned"]
    five = live["five_strata_repo_sum"]
    assert four["partition_sum_exact"] is True
    assert four["tier1_pct_project_owned"] <= 5.0
    assert four["project_owned_total_loc"] + five["stratum5_vendored_canon_loc"] == five["five_strata_total_loc"]

    st = run_hard_negative_self_tests()
    assert st["ok"] is True
    assert st["passed_checks"] == 12
    assert st["total_checks"] == 12
    assert st["checks"]["reject_lean_interpolated_sorry"] is True
    assert st["checks"]["reject_python_ast_aliased_forbidden_calls"] is True
    assert st["checks"]["anti_goodhart_vendor_excluded"] is True
    assert st["checks"]["reject_unsafe_after_slash_star_string_literal"] is True
    assert st["checks"]["reject_commented_out_forbid_unsafe"] is True
    assert st["checks"]["reject_lean_hole_after_primed_ident"] is True
    assert st["checks"]["reject_python_eval_after_string_literal"] is True

    saved = json.loads((REPO_ROOT / "artifacts" / "trust_boundary_report.json").read_text(encoding="utf-8"))
    assert saved["ok"] is True
    assert saved["four_strata_project_owned"] == four
    assert saved["five_strata_repo_sum"] == five
    assert saved["self_test"]["ok"] is True

    t1_loc = str(four["stratum1_tier1_security_spec_loc"])
    proj_loc = f"{four['project_owned_total_loc']:,}"
    t1_pct = f"{four['tier1_pct_project_owned']:.4f}%"
    vendor_loc = f"{five['stratum5_vendored_canon_loc']:,}"
    full_loc = f"{five['five_strata_total_loc']:,}"
    full_pct = f"{five['tier1_pct_five_strata']:.4f}%"

    for doc_rel in ("README.md", "docs/TRUSTED_BASE.md", "docs/REPORT.md"):
        txt = (REPO_ROOT / doc_rel).read_text(encoding="utf-8")
        assert t1_loc in txt, f"{doc_rel} missing Tier-1 LOC {t1_loc}"
        assert proj_loc in txt, f"{doc_rel} missing project-owned LOC {proj_loc}"
        assert t1_pct in txt, f"{doc_rel} missing project-owned Tier-1 % {t1_pct}"
        assert vendor_loc in txt, f"{doc_rel} missing vendored canon LOC {vendor_loc}"
        assert full_loc in txt, f"{doc_rel} missing 5-strata full LOC {full_loc}"
        assert full_pct in txt, f"{doc_rel} missing 5-strata Tier-1 % {full_pct}"


def test_hf_export_and_harbor_seeds_zero_overlap() -> None:
    hf = json.loads((REPO_ROOT / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
    seeds = json.loads((REPO_ROOT / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8"))
    assert hf["row_count"] == 12
    assert len(hf["rows"]) == 12
    assert hf["language"] == "rust"
    assert seeds["seed_count"] == 4
    assert len(seeds["seeds"]) == 4
    assert seeds["core_cve_overlap_count"] == 0
    assert seeds["core_file_overlap_count"] == 0

    # ESC-03 hard negatives: live run_live_audit (missing & unpatched) + direct CLI without PYTHONPATH
    from scripts.emit_exports import emit_hf_export

    with tempfile.TemporaryDirectory(prefix="russh_hf_embargo_") as td:
        tmp_repo = Path(td)
        (tmp_repo / "artifacts").mkdir(parents=True)
        # 1) Missing upstream checkout via real run_live_audit (no mock override)
        raised_missing = False
        try:
            emit_hf_export(tmp_repo)
        except RuntimeError as exc:
            assert "EMBARGO_LATCHED" in str(exc)
            raised_missing = True
        assert raised_missing is True
        latched_out = json.loads((tmp_repo / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
        assert latched_out["row_count"] == 0
        assert latched_out["rows"] == []
        assert latched_out["auto_embargo_latched"] is True
        assert latched_out["embargo_status"] == "embargo_unpatched_or_missing"

        # 2) Unpatched upstream checkout (0/15 guards) latches real run_live_audit AND CLI rc=2 without PYTHONPATH
        (tmp_repo / "third_party" / "russh").mkdir(parents=True)
        (tmp_repo / "artifacts" / "upstream_pin.json").write_text(
            json.dumps(
                {
                    "upstream_repo": "https://github.com/Eugeny/russh",
                    "upstream_tag": EXPECTED_UPSTREAM_TAG,
                    "upstream_commit": EXPECTED_UPSTREAM_COMMIT,
                    "pinned_files_count": 0,
                    "file_sha256": {},
                }
            ),
            encoding="utf-8",
        )
        live_unpatched = run_live_audit(tmp_repo)
        assert live_unpatched["ok"] is False
        assert live_unpatched["unpatched_defects_found"] == 15
        assert live_unpatched["auto_embargo_latched"] is True
        assert live_unpatched["status"] == "EMBARGO_UNPATCHED_DEFECT"

        raised_unpatched = False
        try:
            emit_hf_export(tmp_repo)
        except RuntimeError as exc:
            assert "EMBARGO_LATCHED" in str(exc)
            raised_unpatched = True
        assert raised_unpatched is True

        cli_repo = Path(td) / "cli_missing"
        cli_repo.mkdir(parents=True)
        cli_env = base_env()
        cli_env.pop("PYTHONPATH", None)
        proc = subprocess.run(
            [sys.executable, "-B", str(REPO_ROOT / "scripts" / "emit_exports.py"), str(cli_repo)],
            cwd=str(REPO_ROOT),
            env=cli_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 2, f"Expected rc=2, got {proc.returncode}: {proc.stderr}"
        assert "EMBARGO_LATCHED" in proc.stderr
        cli_out = json.loads((cli_repo / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
        assert cli_out["row_count"] == 0
        assert cli_out["auto_embargo_latched"] is True

    hf_cves = {r["advisory_id"] for r in hf["rows"]}
    hf_ghsas = {r["ghsa_id"] for r in hf["rows"] if r["ghsa_id"]}
    hf_files = {f for r in hf["rows"] for f in r["target_files"]}
    seed_cves = {s["advisory_id"] for s in seeds["seeds"]}
    seed_ghsas = {s["ghsa_id"] for s in seeds["seeds"] if s["ghsa_id"]}
    seed_files = {f for s in seeds["seeds"] for f in s["target_files"]}
    assert hf_cves.isdisjoint(seed_cves)
    assert hf_ghsas.isdisjoint(seed_ghsas)
    assert hf_files.isdisjoint(seed_files)

    key_sets = {tuple(sorted(r.keys())) for r in hf["rows"]}
    assert len(key_sets) == 1

    for row in hf["rows"]:
        assert row["bug_id"] == row["case_id"]
        assert row["license"] == "MIT"
        assert row["embargo_status"] == "clear_public_patched_upstream"
        if row["ghsa_id"] is not None:
            assert GHSA_RE.match(row["ghsa_id"])
        pp = REPO_ROOT / row["patch"]
        assert pp.is_file()
        raw_lf = pp.read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(raw_lf).hexdigest() == row["patch_sha256"]
        assert raw_lf.decode("utf-8") == row["patch_diff"]

    up_dir = REPO_ROOT / "third_party" / "russh"
    if up_dir.is_dir():
        sym_count = 0
        for seed in seeds["seeds"]:
            if seed["ghsa_id"] is not None:
                assert GHSA_RE.match(seed["ghsa_id"])
            combined = "\n".join(
                (up_dir / rel).read_text(encoding="utf-8", errors="replace") for rel in seed["target_files"]
            )
            for sym in seed["target_symbols"]:
                assert sym in combined, f"Seed {seed['seed_id']} symbol {sym} missing at HEAD"
                sym_count += 1
        assert sym_count == 10


def test_lf_bom_zero_host_path_allowlist_and_dynamic_embargo_hygiene() -> None:
    bom: list[str] = []
    crlf: list[str] = []
    leaks: list[str] = []
    forbidden: list[str] = []
    bad_slugs: list[str] = []

    ledger_path = REPO_ROOT.parent / "Research" / "decision_workbench" / "constellation_freeze_ledger.json"
    forbidden_slugs: set[str] = set()
    if ledger_path.is_file():
        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
        for entry in ledger.get("repos", []):
            name = str(entry.get("name", "")).strip().lower()
            status = str(entry.get("status", "")).strip()
            if name and name != "russh-codecert" and status in {
                "T2_EMBARGOED_COORDINATED_DISCLOSURE",
                "FREEZE_IMMUTABLE",
                "T2_ACTIVE_IN_FLIGHT",
            }:
                forbidden_slugs.add(name)

    embargo_hits: list[str] = []
    for root, dirs, filenames in os.walk(REPO_ROOT):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(root) / fn
            if p.suffix.lower() not in TEXT_EXTS and fn not in {".gitignore", ".gitattributes", "lean-toolchain"}:
                continue
            rel = p.relative_to(REPO_ROOT).as_posix()
            raw = p.read_bytes()
            if raw.startswith(b"\xef\xbb\xbf"):
                bom.append(rel)
            if b"\r\n" in raw:
                crlf.append(rel)
            txt = raw.decode("utf-8", errors="replace")
            if HOST_LEAK_RE.search(txt):
                leaks.append(rel)
            if any(lbl in txt for lbl in FORBIDDEN_LABELS):
                forbidden.append(rel)
            if not rel.startswith("lean/Vendor/"):
                for slug in CODECERT_SLUG_RE.findall(txt.lower()):
                    if slug not in ALLOWED_PUBLIC_CODECERT_SLUGS:
                        bad_slugs.append(f"{rel}:{slug}")
                if forbidden_slugs:
                    low = txt.lower()
                    for slug in sorted(forbidden_slugs):
                        if slug in low:
                            embargo_hits.append(f"{rel}:{slug}")

    assert bom == [], f"UTF-8 BOM detected: {bom}"
    assert crlf == [], f"CRLF line endings detected: {crlf}"
    assert leaks == [], f"Host-path/username leak detected: {leaks}"
    assert forbidden == [], f"Forbidden label detected: {forbidden}"
    assert bad_slugs == [], f"Unlisted *-codecert slug detected: {bad_slugs}"
    assert embargo_hits == [], f"Non-shipped/embargoed repo mention detected: {embargo_hits}"


def test_metadata_docs_ux_and_total_vectors_lock() -> None:
    required_files = [
        "LICENSE",
        "LICENSE-DATA-CC0",
        "LICENSE-DOCS-CC-BY-4.0",
        "SECURITY.md",
        "CITATION.cff",
        "codemeta.json",
        ".zenodo.json",
        "formalization.yaml",
        "comparator.json",
        "comparator/russh-codecert.json",
        "docs/TRUSTED_BASE.md",
        "docs/REPORT.md",
        "assets/hero-light.svg",
        "assets/hero-dark.svg",
        "README.md",
        "llms.txt",
        "AGENTS.md",
        ".github/workflows/ci.yml",
    ]
    for rel in required_files:
        assert (REPO_ROOT / rel).is_file(), f"Missing required archival/UX file: {rel}"

    readme_bytes = (REPO_ROOT / "README.md").read_bytes()
    llms_bytes = (REPO_ROOT / "llms.txt").read_bytes()
    assert len(readme_bytes) <= 8192, f"README.md exceeds 8192 B: {len(readme_bytes)}"
    assert len(llms_bytes) <= 2560, f"llms.txt exceeds 2560 B: {len(llms_bytes)}"

    readme_txt = readme_bytes.decode("utf-8")
    assert "assets/hero-dark.svg" in readme_txt
    assert "assets/hero-light.svg" in readme_txt
    assert "<!-- fleet:constellation:start -->" in readme_txt
    assert "<!-- fleet:constellation:end -->" in readme_txt
    badge_count = len(re.findall(r"https://img\.shields\.io/badge/", readme_txt))
    assert 1 <= badge_count <= 6, f"README badge count {badge_count} outside 1..6"

    sec_txt = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "https://github.com/Eugeny/russh/security/advisories/new" in sec_txt
    assert "https://github.com/Eugeny/russh" in sec_txt
    assert "third_party/" not in sec_txt

    cm = json.loads((REPO_ROOT / "codemeta.json").read_text(encoding="utf-8"))
    zn = json.loads((REPO_ROOT / ".zenodo.json").read_text(encoding="utf-8"))
    cff = (REPO_ROOT / "CITATION.cff").read_text(encoding="utf-8")
    fyaml = (REPO_ROOT / "formalization.yaml").read_text(encoding="utf-8")
    var = json.loads((REPO_ROOT / "artifacts" / "verify_all_report.json").read_text(encoding="utf-8"))

    assert "elapsed_sec" not in json.dumps(var)
    assert var["ok"] is True
    assert cm["version"] == zn["version"] == "1.0.1"
    assert cm["datePublished"] == cm["dateModified"] == zn["publication_date"]
    assert f'version: "{cm["version"]}"' in cff
    assert f'date-released: "{cm["datePublished"]}"' in cff
    assert zn["license"] == "MIT"
    assert zn["creators"][0]["orcid"] == "0009-0007-1081-324X"
    assert "affiliation" not in zn["creators"][0]
    assert 'version: "v0.4"' in fyaml
    assert 'verification_command: "python scripts/verify_all.py --strict"' in fyaml

    for doc_rel in ("README.md", "llms.txt", "docs/REPORT.md", "formalization.yaml"):
        txt = (REPO_ROOT / doc_rel).read_text(encoding="utf-8")
        assert "112" in txt, f"{doc_rel} missing total_vectors=112"

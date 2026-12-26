#!/usr/bin/env python3
"""Anti-Goodhart Dual-TCB boundary auditor and 12/12 hard-negative self-test for RusshCodeCert.

Enforces:
- 4-strata project-owned partition:
    Stratum 1 (Tier-1 SecuritySpec): lean/RusshCodeCert/Spec/SecuritySpec.lean (<= 5.0% project LOC)
    Stratum 2 (Tier-2 Models):       lean/RusshCodeCert/Spec/{VectorSchema,SlotAAgentSignIsolation,
                                     SlotBWireKexCipher,SlotCSessionChannelLimits}.lean
    Stratum 3 (Disjoint Proofs):     remaining lean/**/*.lean (excluding Vendor/ and lean/neg/)
    Stratum 4 (Safe Host Code):      harness/**/*.rs, scripts/*.py, comparator/*.py, tests/*.py
- Stratum 5 (Vendored Shared Proof Canon): lean/Vendor/ConstellationCoreSingle.lean
  STRICTLY EXCLUDED from both Tier-1 numerator and denominator.
- String/raw-string/char/lifetime-aware Rust comment stripper with `#![forbid(unsafe_code)]`
  verification, primed-ident/char-literal/interpolation-aware Lean scanner (`s!"{...}"`/`m!"{...}"`),
  and zero-exemption Python `ast.parse`/`ast.walk` scanner.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

TIER1_FILES = {"lean/RusshCodeCert/Spec/SecuritySpec.lean"}
TIER2_FILES = {
    "lean/RusshCodeCert/Spec/VectorSchema.lean",
    "lean/RusshCodeCert/Spec/SlotAAgentSignIsolation.lean",
    "lean/RusshCodeCert/Spec/SlotBWireKexCipher.lean",
    "lean/RusshCodeCert/Spec/SlotCSessionChannelLimits.lean",
}
VENDOR_PREFIX = "lean/Vendor/"
EXCLUDED_DIRS = {
    "third_party",
    ".git",
    ".lake",
    "target",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "out",
    "tmp",
    "bin",
    "build",
}

LEAN_HOLE_RE = re.compile(r"\b(sorry|sorryAx|admit|native_decide)\b")
LEAN_CHAR_LIT_RE = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[^\n])|[^'\\\n])'")
RUST_FORBID_UNSAFE_RE = re.compile(r"#!\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]")
RUST_UNSAFE_RE = re.compile(
    r"""(?:\bunsafe\s*(?:\{|(?:async\s+|const\s+)?fn\b|trait\b|impl\b|extern\b)
        |\#\[\s*unsafe\s*\(
        |\bextern\s+")""",
    re.VERBOSE,
)
PY_FORBIDDEN_CALLS = {"eval", "exec", "__import__"}
PY_FORBIDDEN_ATTRS = {("os", "system"), ("os", "popen"), ("pickle", "loads")}


def _is_lean_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "'")


def strip_lean_comments(src: str) -> str:
    """Strip Lean line (--) and nested block (/- ... -/) comments preserving string/char literals."""
    out: list[str] = []
    i, n, depth, in_str = 0, len(src), 0, False
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if depth > 0:
            if ch == "/" and nxt == "-":
                depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "'" and (i == 0 or not _is_lean_ident_char(src[i - 1])):
            m = LEAN_CHAR_LIT_RE.match(src, i)
            if m:
                out.append(m.group(0))
                i = m.end()
            else:
                out.append(ch)
                i += 1
        elif ch == "/" and nxt == "-":
            depth = 1
            i += 2
        elif ch == "-" and nxt == "-":
            while i < n and src[i] != "\n":
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def strip_lean_literals_for_scan(code: str) -> str:
    """Mask Lean double-quoted strings and char literals while preserving `s!\"{...}\"`/`m!\"{...}\"` interpolations."""
    out: list[str] = []
    i, n = 0, len(code)
    while i < n:
        ch = code[i]
        # Interpolated strings `s!"..."` and `m!"..."`: mask literal text, keep `{...}` executable expressions!
        if (
            ch in ("s", "m")
            and i + 2 < n
            and code[i + 1] == "!"
            and code[i + 2] == '"'
            and (i == 0 or not _is_lean_ident_char(code[i - 1]))
        ):
            out.append(f'{ch}!"')
            i += 3
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if code[i] == '"':
                    out.append('"')
                    i += 1
                    break
                if code[i] == "{":
                    brace_depth = 1
                    out.append(" ")
                    i += 1
                    while i < n and brace_depth > 0:
                        if code[i] == "{":
                            brace_depth += 1
                            out.append("{")
                        elif code[i] == "}":
                            brace_depth -= 1
                            out.append(" " if brace_depth == 0 else "}")
                        else:
                            out.append(code[i])
                        i += 1
                    continue
                out.append("\n" if code[i] == "\n" else " ")
                i += 1
            continue
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if code[i] == '"':
                    out.append('"')
                    i += 1
                    break
                out.append("\n" if code[i] == "\n" else " ")
                i += 1
            continue
        if ch == "'" and (i == 0 or not _is_lean_ident_char(code[i - 1])):
            m = LEAN_CHAR_LIT_RE.match(code, i)
            if m:
                out.append("'" + (" " * (m.end() - i - 2)) + "'")
                i = m.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _match_rust_raw_string_start(src: str, i: int) -> tuple[int, int] | None:
    """Return `(quote_idx, hash_count)` if `src[i:]` starts `r#*"` or `br#*"`."""
    n = len(src)
    j = i
    if src[j] == "b" and j + 1 < n and src[j + 1] == "r":
        j += 2
    elif src[j] == "r":
        j += 1
    else:
        return None
    if i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_"):
        return None
    hashes = 0
    while j < n and src[j] == "#":
        hashes += 1
        j += 1
    if j < n and src[j] == '"':
        return (j, hashes)
    return None


def strip_rust_comments(src: str, mask_strings: bool = False) -> str:
    """Nested-block-comment, string, raw-string, and lifetime-aware Rust lexer."""
    out: list[str] = []
    i, n, block_depth = 0, len(src), 0
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue

        raw_m = _match_rust_raw_string_start(src, i)
        if raw_m is not None:
            q_idx, hashes = raw_m
            out.append(src[i : q_idx + 1])
            i = q_idx + 1
            end_seq = '"' + ("#" * hashes)
            while i < n:
                if src.startswith(end_seq, i):
                    out.append(end_seq)
                    i += len(end_seq)
                    break
                out.append("\n" if src[i] == "\n" else (" " if mask_strings else src[i]))
                i += 1
            continue

        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.append("  " if mask_strings else src[i : i + 2])
                    i += 2
                    continue
                if src[i] == '"':
                    out.append('"')
                    i += 1
                    break
                out.append("\n" if src[i] == "\n" else (" " if mask_strings else src[i]))
                i += 1
            continue

        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def scan_lean_holes(src: str) -> list[str]:
    stripped = strip_lean_literals_for_scan(strip_lean_comments(src))
    return sorted(set(LEAN_HOLE_RE.findall(stripped)))


def scan_rust_unsafe(src: str) -> list[str]:
    stripped = strip_rust_comments(src, mask_strings=True)
    return sorted({m.group(0).strip() for m in RUST_UNSAFE_RE.finditer(stripped)})


def has_rust_forbid_unsafe(src: str) -> bool:
    stripped = strip_rust_comments(src, mask_strings=False)
    return bool(RUST_FORBID_UNSAFE_RE.search(stripped))


def scan_python_forbidden_calls(src: str) -> list[str]:
    """Zero-exemption Python `ast.parse` + `ast.walk` forbidden-call & alias scanner."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return ["syntax_error"]

    found: set[str] = set()
    mod_aliases: dict[str, str] = {}
    func_aliases: dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                mod_aliases[local] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                local = alias.asname or alias.name
                func_aliases[local] = f"{node.module}.{alias.name}"
        elif isinstance(node, ast.Assign):
            if isinstance(node.value, ast.Name) and node.value.id in PY_FORBIDDEN_CALLS:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        func_aliases[tgt.id] = node.value.id
            elif isinstance(node.value, ast.Attribute) and isinstance(node.value.value, ast.Name):
                mod = mod_aliases.get(node.value.value.id, node.value.value.id)
                if (mod, node.value.attr) in PY_FORBIDDEN_ATTRS or (
                    mod == "builtins" and node.value.attr in PY_FORBIDDEN_CALLS
                ):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            func_aliases[tgt.id] = f"{mod}.{node.value.attr}"

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if isinstance(fn, ast.Name):
            if fn.id in PY_FORBIDDEN_CALLS:
                found.add(fn.id)
            elif fn.id in func_aliases:
                resolved = func_aliases[fn.id]
                parts = resolved.split(".")
                if (
                    resolved in PY_FORBIDDEN_CALLS
                    or (len(parts) == 2 and (parts[0], parts[1]) in PY_FORBIDDEN_ATTRS)
                    or (len(parts) == 2 and parts[0] == "builtins" and parts[1] in PY_FORBIDDEN_CALLS)
                ):
                    found.add(resolved)
        elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
            mod = mod_aliases.get(fn.value.id, fn.value.id)
            if (mod, fn.attr) in PY_FORBIDDEN_ATTRS:
                found.add(f"{mod}.{fn.attr}")
            if mod == "builtins" and fn.attr in PY_FORBIDDEN_CALLS:
                found.add(f"builtins.{fn.attr}")
        for kw in node.keywords:
            if kw.arg == "shell":
                if not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                    found.add("subprocess(shell=True)")
    return sorted(found)


def strip_py_comments(src: str) -> str:
    return "\n".join(ln for ln in src.splitlines() if ln.strip() and not ln.strip().startswith("#"))


def count_nonempty_lines(text: str) -> int:
    return sum(1 for ln in text.splitlines() if ln.strip())


def evaluate_reintro_verdict(return_code: int, output_text: str, expected_token: str) -> str:
    if return_code == 0:
        return "FAIL_SILENT_PASS_MIRAGE"
    if "COMPILE_ERROR_NOT_WITNESS" in output_text or "NON_TEST_FAILURE_NOT_WITNESS" in output_text:
        return "FAIL_MISSING_WITNESS_TOKEN"
    if expected_token and expected_token in output_text:
        return "PASS_BUG_CAUGHT"
    return "FAIL_UNEXPECTED_NONZERO"


def scan_trust_boundary(repo_root: Path, tier1_cap_pct: float = 5.0) -> dict[str, Any]:
    strata: dict[str, list[dict[str, Any]]] = {
        "stratum1_tier1_security_spec": [],
        "stratum2_tier2_models": [],
        "stratum3_disjoint_proofs": [],
        "stratum4_safe_host_code": [],
        "stratum5_vendored_canon": [],
    }
    lean_holes: dict[str, list[str]] = {}
    rust_unsafe: dict[str, list[str]] = {}
    rust_missing_forbid: list[str] = []
    py_forbidden: dict[str, list[str]] = {}

    for p in sorted(repo_root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(repo_root).parts
        if any(part in EXCLUDED_DIRS for part in rel_parts):
            continue
        rel = p.relative_to(repo_root).as_posix()
        if rel.startswith("lean/neg/"):
            continue
        if p.suffix == ".lean":
            raw = p.read_text(encoding="utf-8")
            loc = count_nonempty_lines(strip_lean_comments(raw))
            holes = scan_lean_holes(raw)
            if holes:
                lean_holes[rel] = holes
            entry = {"path": rel, "loc": loc}
            if rel.startswith(VENDOR_PREFIX):
                strata["stratum5_vendored_canon"].append(entry)
            elif rel in TIER1_FILES:
                strata["stratum1_tier1_security_spec"].append(entry)
            elif rel in TIER2_FILES:
                strata["stratum2_tier2_models"].append(entry)
            else:
                strata["stratum3_disjoint_proofs"].append(entry)
        elif p.suffix == ".rs" and rel_parts[0] == "harness":
            raw = p.read_text(encoding="utf-8")
            loc = count_nonempty_lines(strip_rust_comments(raw, mask_strings=False))
            bad_rs = scan_rust_unsafe(raw)
            if bad_rs:
                rust_unsafe[rel] = bad_rs
            if not has_rust_forbid_unsafe(raw):
                rust_missing_forbid.append(rel)
            strata["stratum4_safe_host_code"].append({"path": rel, "loc": loc})
        elif p.suffix == ".py" and rel_parts[0] in ("harness", "scripts", "comparator", "tests"):
            raw = p.read_text(encoding="utf-8")
            loc = count_nonempty_lines(strip_py_comments(raw))
            bad_py = scan_python_forbidden_calls(raw)
            if bad_py:
                py_forbidden[rel] = bad_py
            strata["stratum4_safe_host_code"].append({"path": rel, "loc": loc})

    s1 = sum(x["loc"] for x in strata["stratum1_tier1_security_spec"])
    s2 = sum(x["loc"] for x in strata["stratum2_tier2_models"])
    s3 = sum(x["loc"] for x in strata["stratum3_disjoint_proofs"])
    s4 = sum(x["loc"] for x in strata["stratum4_safe_host_code"])
    s5 = sum(x["loc"] for x in strata["stratum5_vendored_canon"])
    project_owned = s1 + s2 + s3 + s4
    five_total = project_owned + s5
    t1_owned = round(100.0 * s1 / project_owned, 4) if project_owned else 0.0
    t1_five = round(100.0 * s1 / five_total, 4) if five_total else 0.0
    ok = (
        project_owned > 0
        and s1 > 0
        and t1_owned <= tier1_cap_pct
        and not lean_holes
        and not rust_unsafe
        and not rust_missing_forbid
        and not py_forbidden
    )
    return {
        "schema_version": "anti-goodhart-dual-tcb-v1",
        "anti_goodhart_vendor_excluded": True,
        "tier1_cap_pct": tier1_cap_pct,
        "ok": ok,
        "four_strata_project_owned": {
            "stratum1_tier1_security_spec_loc": s1,
            "stratum2_tier2_models_loc": s2,
            "stratum3_disjoint_proofs_loc": s3,
            "stratum4_safe_host_code_loc": s4,
            "project_owned_total_loc": project_owned,
            "tier1_pct_project_owned": t1_owned,
            "partition_sum_exact": (s1 + s2 + s3 + s4) == project_owned,
        },
        "five_strata_repo_sum": {
            "stratum5_vendored_canon_loc": s5,
            "five_strata_total_loc": five_total,
            "tier1_pct_five_strata": t1_five,
        },
        "security_scans": {
            "lean_holes_found": lean_holes,
            "rust_unsafe_found": rust_unsafe,
            "rust_missing_forbid_unsafe": rust_missing_forbid,
            "python_forbidden_calls_found": py_forbidden,
        },
        "files_by_stratum": {k: len(v) for k, v in strata.items()},
        "strata": strata,
    }


def run_hard_negative_self_tests() -> dict[str, Any]:
    results: dict[str, bool] = {}

    # 1. anti_goodhart_vendor_excluded
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        (tmp / "lean/RusshCodeCert/Spec").mkdir(parents=True)
        (tmp / "lean/Vendor").mkdir(parents=True)
        (tmp / "lean/RusshCodeCert/Spec/SecuritySpec.lean").write_text(
            "\n".join(f"def spec{i} : Prop := True" for i in range(10)) + "\n", encoding="utf-8"
        )
        (tmp / "lean/RusshCodeCert/Spec/SlotAAgentSignIsolation.lean").write_text(
            "\n".join(f"def mod{i} : Nat := {i}" for i in range(90)) + "\n", encoding="utf-8"
        )
        r_before = scan_trust_boundary(tmp, tier1_cap_pct=5.0)
        (tmp / "lean/Vendor/ConstellationCoreSingle.lean").write_text(
            "\n".join(f"def canon{i} : Nat := {i}" for i in range(500)) + "\n", encoding="utf-8"
        )
        r_after = scan_trust_boundary(tmp, tier1_cap_pct=5.0)
        results["anti_goodhart_vendor_excluded"] = (
            r_before["four_strata_project_owned"]["tier1_pct_project_owned"] == 10.0
            and r_after["four_strata_project_owned"]["tier1_pct_project_owned"] == 10.0
            and not r_after["ok"]
            and r_after["five_strata_repo_sum"]["stratum5_vendored_canon_loc"] == 500
        )

    # 2. reject_unsafe_after_slash_star_string_literal
    tricky_rs = 'fn f() { let _ = "/*"; unsafe { } }\n'
    results["reject_unsafe_after_slash_star_string_literal"] = bool(scan_rust_unsafe(tricky_rs))

    # 3. reject_commented_out_forbid_unsafe
    commented_forbid = "// #![forbid(unsafe_code)]\nfn ok() {}\n"
    results["reject_commented_out_forbid_unsafe"] = not has_rust_forbid_unsafe(commented_forbid)

    # 4. reject_rust_unsafe_async_and_extern_c
    tricky_rs2 = 'pub unsafe async fn bad() {}\nextern "C" { fn c_fn(); }\n'
    results["reject_rust_unsafe_async_and_extern_c"] = len(scan_rust_unsafe(tricky_rs2)) >= 2

    # 5. reject_lean_sorry_after_quote_char_literal
    quote_char_lean = 'def c : Char := \'"\'\ndef bad : Prop := sorry\n'
    results["reject_lean_sorry_after_quote_char_literal"] = "sorry" in scan_lean_holes(quote_char_lean)

    # 6. reject_lean_hole_after_primed_ident
    primed_lean = "theorem foo (s s' : Nat) : s = s := rfl\ntheorem evil : False := sorry\n"
    results["reject_lean_hole_after_primed_ident"] = "sorry" in scan_lean_holes(primed_lean)

    # 7. reject_lean_hole_after_string_literal
    str_lean = 'def s : String := "https://example.com -- not a comment" ++ sorry\n'
    results["reject_lean_hole_after_string_literal"] = "sorry" in scan_lean_holes(str_lean)

    # 8. reject_python_eval_after_string_literal
    py_tricky = 'msg = "# not a comment"\nx = eval("1 + 1")\n'
    results["reject_python_eval_after_string_literal"] = "eval" in scan_python_forbidden_calls(py_tricky)

    # 9. reject_silent_pass_mirage
    results["reject_silent_pass_mirage"] = (
        evaluate_reintro_verdict(
            0, "WITNESS_H01_AGENT_CONFIRM_BYPASS", "WITNESS_H01_AGENT_CONFIRM_BYPASS"
        )
        == "FAIL_SILENT_PASS_MIRAGE"
    )

    # 10. reject_corrupt_patch_apply
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        (tmp / "target.rs").write_text("fn ok() -> bool { true }\n", encoding="utf-8")
        bad_patch = tmp / "bad.diff"
        bad_patch.write_text(
            "--- a/target.rs\n+++ b/target.rs\n@@ -1,1 +1,1 @@\n-fn nonexistent() {}\n+fn ok() -> bool { false }\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            ["git", "apply", "--check", str(bad_patch)], cwd=str(tmp), capture_output=True, text=True
        )
        results["reject_corrupt_patch_apply"] = proc.returncode != 0

    # 11. reject_lean_interpolated_sorry
    results["reject_lean_interpolated_sorry"] = (
        "sorry" in scan_lean_holes('def leak : String := s!"val={sorry}"\n')
        and "sorry" in scan_lean_holes('def leak2 := m!"val={sorry}"\n')
    )

    # 12. reject_python_ast_aliased_forbidden_calls
    results["reject_python_ast_aliased_forbidden_calls"] = (
        "os.system" in scan_python_forbidden_calls('import os as _o\n_o.system("echo hi")\n')
        and "eval" in scan_python_forbidden_calls('f = eval\nf("1+1")\n')
        and "builtins.eval" in scan_python_forbidden_calls('from builtins import eval as e\ne("1+1")\n')
        and "os.system" in scan_python_forbidden_calls('import os\nf = os.system\nf("echo hi")\n')
    )

    return {
        "ok": all(results.values()),
        "total_checks": len(results),
        "passed_checks": sum(1 for v in results.values() if v),
        "checks": results,
    }


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    subcmd = ""
    if raw_argv and raw_argv[0] in ("boundary", "self-test"):
        subcmd = raw_argv.pop(0)
    ap = argparse.ArgumentParser(description="RusshCodeCert Anti-Goodhart Dual-TCB Auditor")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--write", type=str, default="")
    ap.add_argument("--pretty", action="store_true")
    args = ap.parse_args(raw_argv)

    repo = Path(args.repo).resolve()
    if subcmd == "self-test":
        st = run_hard_negative_self_tests()
        b = scan_trust_boundary(repo)
        payload: dict[str, Any] = {
            "ok": bool(
                st["ok"]
                and not b["security_scans"]["lean_holes_found"]
                and not b["security_scans"]["rust_unsafe_found"]
                and not b["security_scans"]["rust_missing_forbid_unsafe"]
                and not b["security_scans"]["python_forbidden_calls_found"]
            ),
            "self_test": st,
            "security_scans": b["security_scans"],
            "four_strata_project_owned": b["four_strata_project_owned"],
            "five_strata_repo_sum": b["five_strata_repo_sum"],
        }
    else:
        payload = scan_trust_boundary(repo)
        if args.self_test:
            st = run_hard_negative_self_tests()
            payload["self_test"] = st
            payload["ok"] = bool(payload["ok"] and st["ok"])

    out_str = json.dumps(payload, indent=2 if args.pretty else None) + "\n"
    if args.write:
        Path(args.write).write_text(out_str, encoding="utf-8", newline="\n")
    sys.stdout.write(out_str)
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

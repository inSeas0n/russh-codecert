# Trusted Computing Base & Human-Audit Boundary (`docs/TRUSTED_BASE.md`)

`RusshCodeCert` partitions human-audited security specifications, line-anchored executable models,
machine-checked Pure-`Init` Lean `4.37.0` proofs, safe `#![forbid(unsafe_code)]` Rust + Python
host verification harnesses, and vendored shared proof libraries under a strict **post-freeze
Anti-Goodhart Dual-TCB accounting contract** computed directly from
[`artifacts/trust_boundary_report.json`](../artifacts/trust_boundary_report.json) after freezing
all `.lean`, `.rs`, and `.py` source files.

## 1. Anti-Goodhart Dual-TCB Partition (`62` Frozen Code Files)

To prevent TCB denominator inflation ("Goodharting") via vendored shared libraries,
[`scripts/trust_audit.py`](../scripts/trust_audit.py) enforces **`anti_goodhart_vendor_excluded = true`**:
the verbatim vendored `ConstellationCore v1.5.0` canon (`4,109` stripped code LOC) is **strictly
excluded** from both the numerator and denominator of the project-owned Tier-1 audit budget
(`<= 5.00%`). Both the strict 4-strata project-owned partition and the 5-strata full-repository
sum are reported transparently below.

### 1.1 Strict 4-Strata Project-Owned Partition (`7,518` LOC across `61` Project Files)

| Stratum | Scope & Files | Code LOC | Share of Project LOC | Human Audit Role |
| :--- | :--- | :---: | :---: | :--- |
| **Stratum 1 — Tier-1 Security Spec** | [`lean/RusshCodeCert/Spec/SecuritySpec.lean`](../lean/RusshCodeCert/Spec/SecuritySpec.lean) (`1` file, `16` Tier-1 predicates/invariants covering `H01`–`H12`) | **102** | **1.3567%** (`<= 5.00%`) | Direct line-by-line human review (`3.5739%` of `2,854` project Lean LOC; `0` imports, `0` forbidden holes) |
| **Stratum 2 — Tier-2 Executable Models** | `lean/RusshCodeCert/Spec/{SlotAAgentSignIsolation,SlotBWireKexCipher,SlotCSessionChannelLimits,VectorSchema}.lean` (`4` files) | **334** | **4.4427%** | Line-anchored semantic correspondence vs. pinned `v0.67.1` + `112/112` live safe-Rust golden-vector parity |
| **Stratum 3 — Disjoint Lean Proofs** | `Proofs/*.lean` (`4` files, `873` LOC), `BugInjection/{All,Historical/H01..H12/*}.lean` (`37` files, `726` LOC), `{RusshCodeCert,Challenge,VerifyAxioms,EmitGoldenVectors}.lean` (`4` files, `819` LOC) (`45` files) | **2,418** | **32.1628%** | Machine-checked by **5/5** independent Lean `4.37.0` kernels (`153` project public theorems: `149 []`, `4 [propext]`; `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`) |
| **Stratum 4 — Safe Host Code** | `4` `#![forbid(unsafe_code)]` Rust files (`2,233` LOC) + `7` Python runner/audit/verifier/test files (`2,431` LOC) (`11` files) | **4,664** | **62.0378%** | Live safe-Rust parity (`112/112`, `0` `unsafe`), isolated `TemporaryDirectory()` CVE-reintro (`12/12`), deterministic replay & `12/12` hard-negative self-tests |
| **Project-Owned Disjoint Sum** | **`102 + 334 + 2,418 + 4,664 = 7,518` LOC (`61` project files)** | **7,518** | **100.0000%** | **Combined Tier-1 + Tier-2 manual audit surface: `436 / 7,518 = 5.7994%`** (`partition_sum_exact = true`) |

### 1.2 Full 5-Strata Repository Total (`11,627` LOC across `62` Code Files)

| Stratum | Scope & Files | Code LOC | Share of Full Repo | Audit Role |
| :--- | :--- | :---: | :---: | :--- |
| **Strata 1–4 — Project-Owned Code** | All `61` project-owned `.lean`, `.rs`, and `.py` files | **7,518** | **64.6598%** | Tier-1 (`102`), Tier-2 (`334`), Disjoint Proofs (`2,418`), Safe Host (`4,664`) |
| **Stratum 5 — Vendored Canon (Excluded from Tier-1 Denominator)** | [`lean/Vendor/ConstellationCoreSingle.lean`](../lean/Vendor/ConstellationCoreSingle.lean) (`ConstellationCore v1.5.0`, verbatim unmodified, `225,993 B`, `5,019` raw lines, `254` public canon theorems + `51` private canon lemmas) | **4,109** | **35.3402%** | SHA-256 pinned in [`artifacts/constellation_core_pin.json`](../artifacts/constellation_core_pin.json) (`81612c0a...56fc`, commit `a48bb7a7...e7d2`); machine-checked under the same `5/5` Lean `4.37.0` kernels |
| **5-Strata Full-Repo Sum** | **`7,518 + 4,109 = 11,627` LOC (`62` frozen code files)** | **11,627** | **100.0000%** | **Full-repo Tier-1 ratio: `102 / 11,627 = 0.8773%`** (informational only; gate enforced on `1.3567%`) |

- **Security Scans (`artifacts/trust_boundary_report.json`):** `lean_holes_found = {}` (`0` occurrences of `sorry`, `sorryAx`, `admit`, `native_decide` across all `51` positive `.lean` modules), `rust_unsafe_found = {}` (`0` `unsafe` blocks/fns/traits/impls/attrs/`extern "..."`), `rust_missing_forbid_unsafe = []` (`4/4` harness `.rs` files enforce `#![forbid(unsafe_code)]`), and `python_forbidden_calls_found = {}` (`0` occurrences of `eval`, `exec`, `__import__`, `os.system`, `os.popen`, `pickle.loads` via zero-exemption stdlib `ast.parse`/`ast.walk` with alias & `shell=` tracking).
- **Hard-Negative Self-Test (`12/12` Passed):** `anti_goodhart_vendor_excluded`, `reject_unsafe_after_slash_star_string_literal`, `reject_commented_out_forbid_unsafe`, `reject_rust_unsafe_async_and_extern_c`, `reject_lean_sorry_after_quote_char_literal`, `reject_lean_hole_after_primed_ident`, `reject_lean_hole_after_string_literal`, `reject_python_eval_after_string_literal`, `reject_silent_pass_mirage`, `reject_corrupt_patch_apply`, `reject_lean_interpolated_sorry` (`s!"..."`/`m!"..."`), and `reject_python_ast_aliased_forbidden_calls`.

### 1.3 Exact Reconciliation vs. `rc trust-audit boundary`

Both [`scripts/trust_audit.py`](../scripts/trust_audit.py) (`artifacts/trust_boundary_report.json`) and
`rc trust-audit boundary . --exclude-dir third_party --exclude-dir neg --pretty`
([`artifacts/rc_trust_boundary_receipt.json`](../artifacts/rc_trust_boundary_receipt.json)) scan the
exact same **`62`** code files (`51` positive `.lean` + `4` Rust `.rs` + `7` Python `.py`),
reporting `0` `sorry`, `0` critical Lean holes, and `beta_audit = 0.0` (`PASS_BOUNDARY_WITHIN_BUDGET`):

| Metric | `scripts/trust_audit.py` | `rc trust-audit boundary` | Exact Delta & Explanation |
| :--- | :---: | :---: | :--- |
| **Files Scanned** | `62` | `62` | `0` (identical file set; `third_party/` and `lean/neg/` excluded) |
| **Lean Code LOC (`51` files)** | `6,963` (`102 + 334 + 2,418 + 4,109`) | `6,963` (`machine_verified_loc`) | **`0` LOC delta** (exact Lean comment-stripping parity) |
| **Safe Host LOC (`11` files)** | `4,664` (`2,233` Rust + `2,431` Python) | `4,594` (`safe_host_loc`) | **`+70` LOC** — `rc` strips Python triple-quoted docstrings (`"""..."""`), whereas `scripts/trust_audit.py` strips `#` comments only and audits all Python calls/aliases via `ast.parse`/`ast.walk` |
| **Full-Repo Code LOC** | `11,627` | `11,557` (`total_loc`) | **`+70` LOC** (100% attributable to Python docstrings above) |

## 2. Line-Anchored Tier-2 Model & Safe Host Breakdown

### 2.1 Tier-2 Executable Models (`334` LOC across `4` Files)

| Tier-2 Model File | Code LOC | Pinned `v0.67.1` Source Anchor | Covered CVEs |
| :--- | :---: | :--- | :--- |
| [`lean/RusshCodeCert/Spec/SlotAAgentSignIsolation.lean`](../lean/RusshCodeCert/Spec/SlotAAgentSignIsolation.lean) | **89** | `russh/src/keys/agent/server.rs` | `H01`, `H02`, `H03`, `H04` |
| [`lean/RusshCodeCert/Spec/SlotBWireKexCipher.lean`](../lean/RusshCodeCert/Spec/SlotBWireKexCipher.lean) | **53** | `russh/src/negotiation.rs`, `russh/src/cipher/mod.rs`, `pageant/src/wmmessage.rs`, `russh/src/kex/{curve25519,hybrid_mlkem}.rs` | `H05`, `H06`, `H07`, `H08` |
| [`lean/RusshCodeCert/Spec/SlotCSessionChannelLimits.lean`](../lean/RusshCodeCert/Spec/SlotCSessionChannelLimits.lean) | **96** | `russh/src/client/encrypted.rs`, `russh/src/server/encrypted.rs`, `russh/src/session.rs`, `russh/src/parsing.rs` | `H09`, `H10`, `H11`, `H12` |
| [`lean/RusshCodeCert/Spec/VectorSchema.lean`](../lean/RusshCodeCert/Spec/VectorSchema.lean) | **96** | Shared Lean golden-vector JSON schema consuming `ConstellationCore.WireJson` | `H01`–`H12` |
| **Tier-2 Subtotal** | **334** | **20 SHA-256-Locked Upstream Files (`artifacts/upstream_pin.json`)** | **`112 / 112` Parity (`r = 1.0`)** |

### 2.2 Safe Host Surface Breakdown (`4,664` LOC across `11` Files)

| File | Language | Code LOC | Verification Role |
| :--- | :---: | :---: | :--- |
| [`harness/build.rs`](../harness/build.rs) | Rust (`forbid(unsafe)`) | **122** | Unique-anchor verbatim extractor for private `MemoryMap::read` (`H07`) & `cipher::read` probe floor (`H05` hunk 2) with `cargo:rerun-if-env-changed` |
| [`harness/src/lib.rs`](../harness/src/lib.rs) | Rust (`forbid(unsafe)`) | **226** | Safe SSH-2 & SSH-agent wire encoder/framing helpers + `$OUT_DIR/extracted_*.rs` module re-exports |
| [`harness/golden_vectors_parity.rs`](../harness/golden_vectors_parity.rs) | Rust (`forbid(unsafe)`) | **1,043** | Live `112/112` differential parity test driving unmodified `russh` + `pageant` (`v0.67.1`) over in-memory `tokio::io::duplex` streams |
| [`harness/tests/bug_injection_witnesses.rs`](../harness/tests/bug_injection_witnesses.rs) | Rust (`forbid(unsafe)`) | **842** | `12/12` `WITNESS_*`-wrapped multi-hunk live regression suite for isolated TempDir CVE-reintroduction (all hunks across `H01`–`H12`) |
| [`scripts/audit_live_russh.py`](../scripts/audit_live_russh.py) | Python | **141** | Read-only fail-closed live upstream pin + comment-stripped 15-guard surface auditor (`CLEAR_PUBLIC_PATCHED_UPSTREAM`) |
| [`scripts/build_comparator.py`](../scripts/build_comparator.py) | Python | **100** | Deterministic Palomar `comparator.json` & `comparator/russh-codecert.json` builder |
| [`scripts/emit_exports.py`](../scripts/emit_exports.py) | Python | **515** | Emits `upstream_pin.json`, `cve_reintro_spec.json`, `hf_bug_injection_export.json` & `codecert_bench_seeds.json` |
| [`scripts/run_cve_reintro.py`](../scripts/run_cve_reintro.py) | Python | **209** | Isolated `TemporaryDirectory()` `12/12` CVE-reintroduction callback & standalone runner with per-case build nonces |
| [`scripts/trust_audit.py`](../scripts/trust_audit.py) | Python | **543** | Anti-Goodhart Dual-TCB scanner, literal-aware Lean/Rust/Python lexers & `12/12` hard-negative self-test |
| [`scripts/verify_all.py`](../scripts/verify_all.py) | Python | **391** | Deterministic single-entry `--strict` verifier (`artifacts/verify_all_report.json`, zero volatile timestamps) |
| [`tests/test_russh_codecert.py`](../tests/test_russh_codecert.py) | Python | **532** | Fail-closed `pytest` suite locking pins, Lean axioms, parity, CVE-reintro, TCB, allowlist & embargo hygiene |

## 3. Explicit Rust Harness Instrumentation Boundary (`10 + 1 + 1 = 12` CVEs)

Every Rust file in `harness/` compiles under `#![forbid(unsafe_code)]` against the unmodified
upstream `russh` + `pageant` workspace (`third_party/russh`) using the pure-Rust `ring` backend
(`--no-default-features --features "ring,cipher-aes-ctr,cipher-aes-cbc,cipher-aes-gcm,kex-mlkem,flate2"`),
requiring zero CMake or `aws-lc-sys` native toolchains. The `boundary_tiers` classification below
matches [`artifacts/rust_parity_receipt.json`](../artifacts/rust_parity_receipt.json) 1-to-1:

| Boundary Tier (`rust_parity_receipt.json`) | Count | CVEs | Exact Mechanism & Upstream Interface |
| :--- | :---: | :--- | :--- |
| **`direct_public_crate_api`** | **10 / 12** | `H01`, `H02`, `H03`, `H04`, `H06`, `H08`, `H09`, `H10`, `H11`, `H12` | Drives live unmodified `russh::keys::agent::server::serve`, `russh::server::start_stream`, `russh::server::run_stream`, `russh::client::connect_stream`, and `pageant::PageantStream::new` over in-memory `tokio::io::duplex` streams in `golden_vectors_parity.rs` (`112/112` parity). Note: because `KeyStore::purge_expired` (`H04`) reads wall-clock `Instant::now()`, `golden_vectors_parity.rs` maps logical tick deltas to live `ttl = 0` (expired) vs `ttl = 3600` (active), while `H03` stored constraint vector cardinality (`<= 2`) is directly asserted by upstream's `duplicate_confirm_constraints_are_stored_once` unit test. In isolated TempDir CVE-reintroduction, every diff hunk across `H01`–`H12` is live-witnessed: `H01`, `H06`, `H08` (hunks 2–4: client `curve25519` + server/client `hybrid_mlkem`), `H09` (hunk 1: `CHANNEL_DATA`), `H11`, and `H12` (hunks 1–2: client `CHANNEL_OPEN_CONFIRMATION` & `CHANNEL_OPEN_FAILURE`) drive live async `russh`/`pageant` endpoints directly from `harness`, while `H02`, `H03`, `H04`, `H08` (hunk 1), `H09` (hunks 2–3), `H10`, and `H12` (hunks 3–4) execute compiled `cargo test --offline -p russh --lib` unit tests inside the patched `third_party/russh` crate. |
| **`hybrid_public_plus_build_rs_extract`** | **1 / 12** | `H05` | Hunk 1 (`russh/src/negotiation.rs` `mac=none` refusal for CTR/CBC ciphers) executes directly through live `russh` KEX negotiation and `negotiation::tests::needs_mac_cipher_rejects_negotiated_none_mac`; hunk 2 (`russh/src/cipher/mod.rs` `cipher::read` initial packet probe length floor, crate-private) is extracted verbatim between unique immutable anchors by `#![forbid(unsafe_code)]` `harness/build.rs` into `$OUT_DIR/extracted_cipher_probe.rs` with `cargo:rerun-if-changed` + `cargo:rerun-if-env-changed=RUSSH_CODECERT_REBUILD_NONCE`. |
| **`verbatim_build_rs_extract`** | **1 / 12** | `H07` | `pageant/src/wmmessage.rs` `MemoryMap::read` is private to `pageant` and performs a Win32 shared-memory `copy_nonoverlapping`. `#![forbid(unsafe_code)]` `harness/build.rs` extracts the exact `fn read(&mut self, n: usize)` body between unique immutable anchors (`impl MemoryMap {` .. `impl Drop for MemoryMap {`) and replaces only the raw pointer copy block with safe `out.copy_from_slice(&self.backing[self.pos..self.pos + n])`, keeping every upstream bounds/overflow guard verbatim. `bug_injection_witnesses.rs` first confirms `cargo check --offline -p pageant` succeeds before testing OOB read rejection (`pos = 4, n = 8189 > 8192`). |

## 4. Modeling Boundaries & Explicit Assumptions

1. **Lean `4.37.0` Kernel & Palomar Replay:** All `153` project public theorems (`149 []`, `4 [propext]`)
   and `254` vendored canon theorems compile in Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0 sorryAx`,
   `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`), and all `49` headline pins in
   `lean/Challenge.lean` replay across `5/5` independent kernels (`con-leche`, `con-ron`,
   `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`).
2. **Compiler & Crypto Backend TCB:** We trust `rustc`, Cargo lockfile resolution, the `ring`
   cryptographic backend, `ml-kem`, `curve25519-dalek`, `tokio`, and OS kernel IPC/networking
   primitives.
3. **Model-to-Rust Correspondence Boundary:** Executable differential parity (`112/112`, `r = 1.0`)
   and `12/12` isolated `TemporaryDirectory()` CVE-reintroduction kills (`W3 r = 1.0`) ground the
   Tier-2 Lean models empirically against live `v0.67.1`, but do not constitute an automatic
   MIR-to-Lean syntactic refinement proof (such as Aeneas/Charon extraction).
4. **Scoped Invariants & Explicit Exclusions:** Each proof covers the exact patched guard invariant
   for `H01`–`H12` (including operational `TransSys` reachability for `H02`, `H09`, and `H12`).
   Timing/power side channels, OS Win32 `WM_COPYDATA` HWND ACLs outside `MemoryMap::read`,
   filesystem permissions, and the alternative `aws-lc-rs` C/assembly backend are outside scope.

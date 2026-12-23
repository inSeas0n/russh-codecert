# Blind Adversarial Deep Review & Resolution Record (`russh-codecert`)

- **Target:** `Eugeny/russh` pinned read-only at `v0.67.1` (`44cdd087752f990b02e32ed6558c39050d3bc715`)
- **Review Protocol:** Independent fresh-context blind adversarial audit across Tier-1 specs, Tier-2 models, Pure-`Init` Lean `4.37.0` proofs, `BugInjection/` disproofs, `#![forbid(unsafe_code)]` Rust parity/witness harnesses, `patches/H01..H12.diff`, CI workflow, Dual-TCB accounting, exports, and metadata.
- **Status:** **PASS — ALL CRITICAL & MAJOR FINDINGS RESOLVED & RE-VERIFIED**

## 1. Findings & Verified Resolutions

| Severity | Finding | Resolution Implemented & Verified |
| :---: | :--- | :--- |
| **Critical #1** | Asymmetric `TransSys` violation-observer updates omitted `doubleLocked` in `AgentCleanStep.concurrentLock` (`lean/RusshCodeCert/Spec/SlotAAgentSignIsolation.lean`) and `confirmedNonPending` / `failureToreDownEstablished` in `ChannelCleanStep.{recvOpenConfirmation,recvOpenFailure}` (`lean/RusshCodeCert/Spec/SlotCSessionChannelLimits.lean`). | Added symmetric violation-observer updates in both clean `TransSys` relations, aligned `BugInjection/Historical/H12/Witness.lean` identically, proved non-trivial inductive preservation in `Proofs/SlotAAgentSignIsolation.lean` & `Proofs/SlotCSessionChannelLimits.lean`, added operational double-lock disproof `H02.buggy_transsys_lock_not_safe` (`lean/RusshCodeCert/BugInjection/Historical/H02/Disproof.lean`), and pinned it in `lean/VerifyAxioms.lean` (`153` theorems: `149 []`, `4 [propext]`) and `lean/Challenge.lean` (`41` examples, `49` pins). Verified `161/161` Lake jobs cleanly. |
| **Critical #2** | Multi-hunk witness gaps in `harness/tests/bug_injection_witnesses.rs`: client-side `compute_shared_secret` hunks in `H08` (`patches/H08.diff`, hunks 2 & 4), `CHANNEL_DATA` hunk in `H09` (`patches/H09.diff`, hunk 1), and client-side `CHANNEL_OPEN_CONFIRMATION`/`CHANNEL_OPEN_FAILURE` hunks in `H12` (`patches/H12.diff`, hunks 1 & 2). | Added live `russh::client::connect_stream` low-order X25519 probes for both Curve25519 and ML-KEM-768+X25519 (`H08`, all `4/4` hunks), live `russh::server::start_stream` `CHANNEL_DATA` probe (`H09`, all `3/3` hunks), and live `russh::client::connect_stream` established-channel duplicate-confirmation and spurious-failure probes (`H12`, all `4/4` hunks). Re-ran isolated `TemporaryDirectory()` `rc trust-audit cve-reintro`: **12/12 `PASS_BUG_CAUGHT`** (`live_repo_unchanged = true`, `W3 r = 1.0`). |
| **Major #1** | `.github/workflows/ci.yml` Windows `pwsh` job lacked `$PSNativeCommandUseErrorActionPreference = $true`, risking silent continuation on earlier native `cargo` non-zero exits. | Added `$PSNativeCommandUseErrorActionPreference = $true` to both `pwsh` blocks in `.github/workflows/ci.yml`. |
| **Major #2** | `scripts/audit_live_russh.py` defaulted `surface_results` to `True` when `third_party/russh` was absent (fail-open). | Hardened `scripts/audit_live_russh.py` to fail closed (`ok = False`, `upstream_checkout_present = False`, `status = "FAIL_UPSTREAM_CHECKOUT_MISSING"`, `surface_checks_passed = 0`) when `third_party/russh` is missing, locked by a regression check in `tests/test_russh_codecert.py`. |
| **Major #3** | `harness/golden_vectors_parity.rs` `H12` `h12_07`/`h12_08` lacked a post-packet server liveness probe, and `H04` `Instant::now()` mapping / `H03` unit-test cardinality observation deserved explicit disclosure. | Added live post-packet `MSG_CHANNEL_OPEN` -> `MSG_CHANNEL_OPEN_CONFIRMATION` session health check for `h12_07`/`h12_08` (re-verified `112/112` `PASS_EXACT_PARITY`) and documented `H04` tick-delta mapping and `H03` unit-test cardinality assertion explicitly in `docs/TRUSTED_BASE.md` §3. |
| **Minor #1** | `docs/TRUSTED_BASE.md` mentioned non-existent symbol `AllTwelveRusshInvariantsHold`. | Replaced with exact count description (`16` Tier-1 predicates/invariants covering `H01`–`H12`) and refreshed all post-freeze Dual-TCB numbers (`102 / 7,317 = 1.3940%` project-owned; `11,426` full-repo = `0.8927%`). |

## 2. Final Post-Revision Audit Verdict

- **Open Critical Issues:** `0`
- **Open Major Issues:** `0`
- **Lean `4.37.0` Build & Axiom Gate:** `161/161` Lake jobs, `153` audited project public theorems (`149 []`, `4 [propext]`, `0` `Classical.choice`, `0` `Quot.sound`, `0 sorryAx`), `49` Palomar pins (`5/5` kernels `KERNEL_PARANOID`), `12/12` lowercase `lean/neg/` refutations.
- **Live Parity & Isolated CVE-Reintro:** `112/112` live safe-Rust parity (`r = 1.0`, `0` `unsafe`) and `12/12` isolated TempDir `PASS_BUG_CAUGHT` (`live_repo_unchanged = true`, `100%` multi-hunk coverage).
- **Verdict:** **APPROVED**

# RusshCodeCert: Pure-Init Lean 4.37.0 & Safe Rust Real-Code Formal Verification Suite for `Eugeny/russh` (`v0.67.1`)

**Author:** Jordan D. Endres (Independent Researcher, Madison, WI · ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X) · [`jordanendres.com`](https://jordanendres.com))  
**Date:** `2026-12-25` · **Version:** `1.0.1` · **Target:** `Eugeny/russh` tag `v0.67.1` (commit `44cdd087752f990b02e32ed6558c39050d3bc715`, `Apache-2.0`)  
**Audit Status:** **`PASS_EXACT_PARITY` / `PASS_ALL_BUGS_CAUGHT` / `CLEAR_PUBLIC_PATCHED_UPSTREAM`** (`auto_embargo_latched = false`; `112/112` live safe-Rust parity, `12/12` isolated TempDir CVE-reintroduction kills; see [`SECURITY.md`](../SECURITY.md))

---

## Abstract

We present **RusshCodeCert**, a Pure-`Init` Lean `4.37.0` [1] real-code formal verification,
`BugInjection/` non-vacuity disproof, and `#![forbid(unsafe_code)]` Rust differential verification
campaign targeting **`Eugeny/russh`** pinned read-only at official release tag **`v0.67.1`**
(commit `44cdd087752f990b02e32ed6558c39050d3bc715`, `20` LF-normalized SHA-256-locked runtime files
in `artifacts/upstream_pin.json`). Spanning three strictly file-disjoint SMAT verification
slots—Agent Sign Isolation (`H01`–`H04`), Wire, KEX & Cipher Bounds (`H05`–`H08`), and Session &
Channel Limits (`H09`–`H12`)—the campaign formalizes twelve already-patched Rust SSH-2 advisories
and hardening fixes atop verbatim vendored **`ConstellationCore v1.5.0`** across seven pillars
(`WireJson`, `ByteSec`, `Protocol`, `CryptoPrim`, `MemLayout`, `CertComb`, `Consensus`; `39` canon
references).

Across `51` positive Pure-`Init` Lean `4.37.0` modules under `lean/` (`50` project-owned + `1`
verbatim vendored `ConstellationCoreSingle.lean`, `161/161` Lake jobs, `0` Mathlib, `0 sorry`,
`0 native_decide`), `lean/VerifyAxioms.lean` audits **153** project-owned public theorems (**149**
zero-axiom `[]`, **4** `[propext]`, `0` `Classical.choice`, `0` `Quot.sound`) alongside **254**
vendored canon theorems (**407** public theorems total). In `lean/Challenge.lean`, **41** anonymous
`example` mirrors and **49** `#guard_msgs` axiom pins (`45 []`, `4 [propext]`) replay cleanly across
**5/5** independent Lean `4.37.0` kernels (`con-leche`, `con-ron`, `lean-kernel-challenge`,
`leanchecker-paranoid`, `nanoda_bin`), while **12/12** lowercase negative controls
(`lean/neg/neg_01.lean`..`neg_12.lean`) are refuted by the kernel (`rc = 1`). Driving unmodified
`v0.67.1` under `#![forbid(unsafe_code)]` Rust with the pure-Rust `ring` backend achieves
**112/112** exact differential parity (`agreement_rate = 1.0`, `pearson_r = 1.0`, `52` accept /
`60` reject, `0` `unsafe`), **12/12 `PASS_BUG_CAUGHT`** in isolated `TemporaryDirectory()`
CVE-reintroduction runs (`live_repo_unchanged = true`, `W3 r = 1.0`), and an Anti-Goodhart Dual-TCB
Tier-1 boundary of **1.3728%** (`102 / 7,430` project-owned code LOC `<= 5.00%`, strictly excluding
`4,109` LOC of vendored canon; `11,539` full-repo LOC, full-repo ratio `0.8840%`).

---

## 1. Motivation & Protocol Scope

`Eugeny/russh` implements an asynchronous SSH-2 transport layer [2], user authentication [3],
multiplexed connection and PTY channels [4], X25519 [5] and hybrid post-quantum ML-KEM-768 [6] key
exchange, SSH-agent server isolation, and Windows Pageant IPC framing in Rust. Although Rust
eliminates most spatial memory errors in safe code, protocol state-machine inversions, async
lock-check TOCTOU races, unauthenticated cipher/MAC negotiation combinations, unbounded wire-length
buffering, low-order Curve25519 non-contributory points, unchecked shared-memory reads in `unsafe`
Win32 FFI helpers, and post-authentication slice-indexing panics remain critical security defects.

**RusshCodeCert** binds universal Pure-`Init` Lean `4.37.0` proofs [1] directly to live pinned
`Eugeny/russh v0.67.1` (`44cdd087752f`) without modifying upstream source:

1. **Two-Tier Pure-`Init` Lean `4.37.0` Proof Tower:** Separates a `102`-LOC human-auditable Tier-1
   specification (`SecuritySpec.lean`, `0` imports) from `334` LOC of line-anchored Tier-2 executable
   models and `2,418` LOC of disjoint soundness proofs and `BugInjection/` non-vacuity disproofs.
2. **Executable Differential Parity (`112` Golden Vectors):** Evaluates all three disjoint slot
   models inside Lean `4.37.0` via `ConstellationCore.WireJson` into `artifacts/golden_vectors.json`
   and drives unmodified `v0.67.1` crates under `#![forbid(unsafe_code)]` Rust (`ring` backend).
3. **Isolated `TemporaryDirectory()` CVE-Reintroduction (`12/12`):** Reverts each fix one surgical
   `.diff` at a time inside disposable directories, rebuilds the patched upstream crate + harness
   with per-case build nonces, and verifies every reversion fails non-zero (`rc = 101`) with its
   canonical `WITNESS_*` token while preserving `live_repo_unchanged = true`.

---

## 2. Complete `H01`–`H12` Coverage Matrix (`v0.67.1`)

| ID | Advisory / Fix | Slot & Standard | Upstream Rust Target (`v0.67.1`) | Harness Boundary | Tier-1 Predicate & Canonical `WITNESS_*` Token (`12/12` Caught) |
| :---: | :--- | :--- | :--- | :---: | :--- |
| `H01` | `CVE-2026-116794` (`GHSA-vp5q-ff62-jwqv`) | Slot A · Agent | `russh/src/keys/agent/server.rs` (`Agent::confirm` on constrained sign) | `direct_public_crate_api` | `AgentConfirmSafe` · `WITNESS_H01_AGENT_CONFIRM_BYPASS` |
| `H02` | `CVE-2026-128088` (`GHSA-736f-c93q-9fwx`) | Slot A · Agent | `russh/src/keys/agent/server.rs` (post-await `try_sign` lock check & `lock` guard) | `direct_public_crate_api` | `AgentCommitGateSafe`, `AgentLockNoAppendSafe` · `WITNESS_H02_AGENT_LOCK_RACE` |
| `H03` | `CVE-2026-116696` (`GHSA-9wfm-jcj8-jfv9`) | Slot A · Agent | `russh/src/keys/agent/server.rs` (`Constraint::Confirm` dedup `<= 2`) | `direct_public_crate_api` | `AgentConstraintDedupSafe` · `WITNESS_H03_AGENT_CONSTRAINT_UNBOUNDED` |
| `H04` | `RUSSH-FIX-753D239F` (`753d239f`) | Slot A · Agent | `russh/src/keys/agent/server.rs` (`KeyStore::purge_expired` lease check) | `direct_public_crate_api` | `AgentLifetimeExpirySafe` · `WITNESS_H04_AGENT_LIFETIME_EXPIRY` |
| `H05` | `CVE-2026-102822` (`GHSA-p8qx-h547-fjw9`) | Slot B · Transport [2] | `russh/src/negotiation.rs` (`mac=none` refuse) & `cipher/mod.rs` (probe floor) | `hybrid_public_plus_build_rs_extract` | `CipherMacNegotiationSafe`, `CipherPacketProbeFloorSafe` · `WITNESS_H05_CIPHER_MAC_NONE` |
| `H06` | `CVE-2026-116775` (`GHSA-662x-8wvj-2276`) | Slot B · Wire IPC | `pageant/src/wmmessage.rs` (`PageantStream` BE32 frame cap `<= 8192`) | `direct_public_crate_api` | `PageantFrameCapSafe` · `WITNESS_H06_PAGEANT_OVERSIZED_FRAME` |
| `H07` | `CVE-2026-102820` (`GHSA-g4mp-vgx3-xrvm`) | Slot B · Win32 IPC | `pageant/src/wmmessage.rs` (`MemoryMap::read` `checked_add` bounds) | `verbatim_build_rs_extract` | `PageantMmapReadSafe` · `WITNESS_H07_PAGEANT_MMAP_OOB_READ` |
| `H08` | `CVE-2026-102824` (`GHSA-w3jg-pjxf-73p4`) | Slot B · KEX [5, 6] | `russh/src/kex/{curve25519,hybrid_mlkem}.rs` (reject all-zero X25519 secret) | `direct_public_crate_api` | `X25519SharedSecretSafe` · `WITNESS_H08_CURVE25519_LOW_ORDER_KEX` |
| `H09` | `CVE-2026-102823` (`GHSA-47hw-gvq5-r2gm`) | Slot C · Channels [4] | `russh/src/{client,server}/encrypted.rs`, `session.rs` (`is_established_channel`) | `direct_public_crate_api` | `ChannelCallbackEstablishedSafe` · `WITNESS_H09_UNEXPECTED_CHANNEL_CALLBACKS` |
| `H10` | `CVE-2026-116774` (`GHSA-fw5c-8223-6h42`) | Slot C · Channels [4] | `russh/src/parsing.rs`, `{client,server}/encrypted.rs` (`maxpacket > 0`) | `direct_public_crate_api` | `ChannelMaxPacketPositiveSafe` · `WITNESS_H10_ZERO_MAX_PACKET_SIZE` |
| `H11` | `CVE-2026-73489` (`GHSA-cqjc-rmpq-xprq`) | Slot C · PTY [4] | `russh/src/server/encrypted.rs` (`pty-req` terminal modes cap `<= 130`) | `direct_public_crate_api` | `PtyModesBoundSafe` · `WITNESS_H11_PTY_MODES_PANIC` |
| `H12` | `RUSSH-FIX-0E033C01` (`0e033c01`) | Slot C · Channels [4] | `russh/src/{client,server}/encrypted.rs`, `session.rs` (`is_pending_channel_open`) | `direct_public_crate_api` | `ChannelOpenReplyPendingSafe` · `WITNESS_H12_NON_PENDING_OPEN_REPLY` |

---

## 3. Pure-`Init` Lean `4.37.0` Architecture & Exact Per-Module Axiom Audit

All `51` positive Lean modules under `lean/` (`50` project-owned + `1` verbatim vendored
`lean/Vendor/ConstellationCoreSingle.lean`, `161/161` Lake jobs) build under `leanprover/lean4:v4.37.0` [1]
with `moreLeanArgs = ["-DwarningAsError=true", "-Dwarn.sorry=true"]`, `0` Mathlib dependencies,
`0 sorry`, and `0 native_decide`.

### 3.1 Consuming `ConstellationCore v1.5.0` (`7` Pillars, `39` Canon Refs)

`lean/Vendor/ConstellationCoreSingle.lean` (`v1.5.0`, commit `a48bb7a7f45f06b4008528ef8910ff870c16e7d2`,
`225,993 B`, `5,019` raw lines / `4,109` stripped code LOC, SHA-256
`81612c0a66d0f6a78d5bf24e82d7f6deb6fae7819a8c57b4f40f1d01357256fc`, `PIN_VERIFIED`) is vendored
verbatim and consumed across seven pillars (`rc trust-audit reuse-audit`: `0` duplicates, `0` errors):

- **`ConstellationCore.WireJson` (`7` refs):** Direct consumer of `wireSliceBE32Valid_sound` and
  `readBE32_writeBE32` for Pageant 4-byte BE32 frame bounds (`H06`), `CHANNEL_OPEN` BE32
  `max_packet_size` round-trip (`H10`), and `escapeJsonChars_noRawCrLf` for deterministic JSON
  vector serialization (`EmitGoldenVectors.lean`).
- **`ConstellationCore.ByteSec` (`6` refs):** `noOverflowWindow` and `noCtlHeader_implies_noCrLf`
  for `MemoryMap::read` window bounds (`H07`) and SSH wire header / JSON CRLF hygiene.
- **`ConstellationCore.Protocol` (`6` refs):** Operational `TransSys`, `Reachable`, and `InvPreserved`
  proving lock-race isolation (`agentCleanSys_safe`, `H02`), channel lifecycle safety
  (`channelCleanSys_safe`, `H09`/`H12`), and joint reachability (`russh_joint_reachability_safe`).
- **`ConstellationCore.CryptoPrim` (`4` refs):** Non-wrapping `UInt64` addition (`addNoOverflowU64_sound`)
  for `MemoryMap::read` 64-bit pointer arithmetic (`pageantMmapReadU64_sound`, `H07`).
- **`ConstellationCore.MemLayout` (`4` refs):** Aligned subrange window composition
  (`pageantMmapSubrangeAllowed_sound`, `H07`) and slice-in-bounds safety (`parsePtyModes_slice_in_bounds`, `H11`).
- **`ConstellationCore.CertComb` (`9` refs):** Compositional multi-predicate certificates
  (`russh_all_twelve_tier1_specs_hold`, `russh_wire_mmap_kex_channel_composition`,
  `russh_agent_lease_dedup_pty_composition`).
- **`ConstellationCore.Consensus` (`3` refs):** `LeaseState` / `leaseActive` time-bounded key expiry
  soundness (`agentKeyAlive_safe`, `agentKeyAlive_zero_ttl_expired`, `H04`).

### 3.2 Exact Per-Module Axiom Table (`lean/VerifyAxioms.lean`)

Every project-owned public theorem is pinned via `#guard_msgs (whitespace := lax) in #print axioms`
in `lean/VerifyAxioms.lean` and locked verbatim against this table in `tests/test_russh_codecert.py`:

| Module / Namespace | Public Theorems | Exact Axiom Footprint (`0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`) |
| :--- | :---: | :--- |
| `RusshCodeCert.Proofs.SlotAAgentSignIsolation` | `9` | `9` `[]`, `0` `[propext]` |
| `RusshCodeCert.Proofs.SlotBWireKexCipher` | `13` | `10` `[]`, `3` `[propext]` |
| `RusshCodeCert.Proofs.SlotCSessionChannelLimits` | `11` | `10` `[]`, `1` `[propext]` |
| `RusshCodeCert.Proofs.Compositional` | `5` | `5` `[]`, `0` `[propext]` |
| `RusshCodeCert.BugInjection.Historical.*` (`H01`–`H12`) | `114` | `114` `[]`, `0` `[propext]` |
| `RusshCodeCert.BugInjection` (`All.lean`) | `1` | `1` `[]`, `0` `[propext]` (`all_twelve_reversions_disproved`) |
| **Project-Owned Public Total (`VerifyAxioms.lean`)** | **153** | **149** `[]` · **4** `[propext]` · **0** other |
| Vendored `ConstellationCoreSingle.lean` (`v1.5.0`) | `254` | Pure-`Init` shared canon (`+51` private canon lemmas) |
| **Repository Public Theorem Total** | **407** | `0` Mathlib, `0 sorry`, `0 native_decide` |
| Palomar `lean/Challenge.lean` (`comparator.json`) | `41` `example`s · `49` pins | `45` `[]`, `4` `[propext]`; **5/5** kernels `KERNEL_PARANOID` (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`) |
| Lowercase Negative Controls (`lean/neg/neg_01..12.lean`) | **12 / 12** rejected (`rc = 1`) | Genuine kernel refutations (`0` syntax/import errors, `0` uppercase `Neg*`) |

---

## 4. Live Safe-Rust Differential Parity & Isolated CVE-Reintroduction

### 4.1 `112/112` Bit-Exact Parity Against Compiled `v0.67.1`

`lean/EmitGoldenVectors.lean` evaluates all three disjoint slot models directly inside Lean `4.37.0`
and emits `112` deterministic golden vectors (`36` Slot A + `42` Slot B + `34` Slot C; `52` accept /
`60` reject; `8`–`12`/CVE) to `artifacts/golden_vectors.json` (SHA-256
`cf371c24cdd0a4d5268b4b1f1349b1b7fc6010eb4c03d5095e30ea1b18bd0c3d`).
`harness/golden_vectors_parity.rs` (`#![forbid(unsafe_code)]`, pure-Rust `ring` backend) executes
live `russh` + `pageant` crates over in-memory `tokio::io::duplex` streams alongside the two
verbatim `build.rs`-extracted guards (`H05` hunk 2 and `H07`):

- **Agreement:** **`112 / 112`** (`agreement_rate = 1.0`, `pearson_r = 1.0`, `0` mismatches).
- **Clean Witness Baseline & Safety:** **`12 / 12`** witness tests pass on clean `v0.67.1`,
  **`0`** `unsafe` occurrences in `harness/`, **`zero_day_embargo_triggered = false`**,
  verdict **`PASS_EXACT_PARITY`**.

### 4.2 Isolated `TemporaryDirectory()` `12/12` CVE-Reintroduction & Disjoint Harbor Seeds

Running `rc trust-audit cve-reintro . --spec artifacts/cve_reintro_spec.json --pretty` reverts each
surgical patch (`patches/H01.diff`..`patches/H12.diff`) inside an ephemeral `TemporaryDirectory()`,
sets `RUSSH_CODECERT_REBUILD_NONCE` so `build.rs` and patched upstream crates always rebuild cleanly
against that TempDir checkout, and confirms **`12 / 12` `PASS_BUG_CAUGHT`** (`exit_code = 101`
across all 12 cases, `silent_pass_mirages = 0`, `compile_errors = 0`, **`live_repo_unchanged = true`**,
`W3 r = 1.0`; `artifacts/rc_cve_reintro_receipt.json`).

In addition, `scripts/emit_exports.py` emits:
- **`artifacts/hf_bug_injection_export.json`:** `12` schema-homogeneous v1.3 Rust bug-injection rows
  (`H01`–`H12`, `language = "rust"`, `license = "MIT"`, `embargo_status = "clear_public_patched_upstream"`,
  3-way LF `patch_sha256` parity).
- **`artifacts/codecert_bench_seeds.json`:** `4` strictly disjoint Harbor benchmark seeds (`0`
  advisory, GHSA, or file overlap with `H01`–`H12`; all `10` `target_symbols` live-verified at
  `v0.67.1` HEAD):
  - **`S1` (`RUSSH-HARDENING-2026-50E375EA`, `russh-config/src/lib.rs`):** Single-pass `ProxyCommand` percent-token expansion (`expand_tokens`, `proxy_command_argv`, `safe_token_value`).
  - **`S2` (`RUSSH-HARDENING-2026-1FEAB697`, `russh-config/src/lib.rs`):** Hostname/username splicing injection guard in `ProxyCommand` (`proxy_command_argv`, `safe_token_value`, `stream`).
  - **`S3` (`RUSSH-HARDENING-2026-53A05D2C`, `russh/src/compression.rs`, `client/mod.rs`, `server/session.rs`):** Reject `flate2::Status::StreamEnd` inside compressed packets (`decompress`, `Status::StreamEnd`).
  - **`S4` (`RUSSH-HARDENING-2026-73018B5D`, `russh/src/server/mod.rs`):** Permit server re-key only after authentication (`reply`, `begin_rekey`).

---

## 5. Anti-Goodhart Dual-TCB Summary & Limitations

Post-freeze Dual-TCB auditing (`scripts/trust_audit.py boundary --repo . --self-test --write artifacts/trust_boundary_report.json`,
`62` code files; full breakdown and `+70`-LOC `rc trust-audit boundary` reconciliation in
[`docs/TRUSTED_BASE.md`](TRUSTED_BASE.md)) establishes:

- **Stratum 1 — Tier-1 Security Spec (`SecuritySpec.lean`):** **`102`** LOC (**`1.3728%`** of `7,430`
  project-owned LOC `<= 5.00%`; `0` Lean holes, `0` Rust `unsafe`, `0` Python forbidden calls).
- **Stratum 2 — Tier-2 Executable Models (`4` files):** **`334`** LOC (`4.4953%`; combined Tier-1 +
  Tier-2 manual audit surface = `436 / 7,430 = 5.8681%`).
- **Stratum 3 — Disjoint Lean Proofs (`45` files):** **`2,418`** LOC (`32.5437%`).
- **Stratum 4 — Safe Host Code (`4` Rust `2,233` LOC + `7` Python `2,343` LOC):** **`4,576`** LOC (`61.5882%`).
- **4-Strata Project-Owned Sum:** `102 + 334 + 2,418 + 4,576 = 7,430` LOC (`100.0000%`,
  `anti_goodhart_vendor_excluded = true`).
- **5-Strata Full-Repo Sum (+ Stratum 5 Vendored Canon `4,109` LOC):** **`11,539`** LOC (full-repo
  Tier-1 ratio `0.8840%`, informational only), plus `12/12` hard-negative self-test checks passing.

**Limitations:** (1) Lean proofs verify source-level models rather than LLVM machine code emitted by
`rustc`; compiler codegen, `ring`, `ml-kem`, `curve25519-dalek`, and `tokio` remain in the execution
TCB. (2) `112/112` differential parity and `12/12` TempDir CVE-reintroduction kills empirically
ground Tier-2 models against `v0.67.1` but are not an automatic Rust-MIR-to-Lean syntactic
refinement proof. (3) Two crate-private guards (`H07` `MemoryMap::read` and `H05` hunk 2
`cipher::read` probe floor) are verified via unique-anchor `#![forbid(unsafe_code)]` `build.rs`
extraction. (4) Constant-time side channels, Win32 `WM_COPYDATA` HWND ACLs, and the `aws-lc-rs`
C/assembly backend are outside scope.

---

## References

[1] L. de Moura and S. Ullrich, "The Lean 4 Theorem Prover and Programming Language," in *Automated Deduction – CADE 28*, Lecture Notes in Computer Science, vol. 12699, pp. 625–635, 2021. DOI: `https://doi.org/10.1007/978-3-030-79876-5_37`

[2] T. Ylonen, "The Secure Shell (SSH) Transport Layer Protocol," IETF RFC 4253 (C. Lonvick, Ed.), January 2006. DOI: `https://doi.org/10.17487/RFC4253`

[3] T. Ylonen, "The Secure Shell (SSH) Authentication Protocol," IETF RFC 4252 (C. Lonvick, Ed.), January 2006. DOI: `https://doi.org/10.17487/RFC4252`

[4] T. Ylonen, "The Secure Shell (SSH) Connection Protocol," IETF RFC 4254 (C. Lonvick, Ed.), January 2006. DOI: `https://doi.org/10.17487/RFC4254`

[5] A. Langley, M. Hamburg, and S. Turner, "Elliptic Curves for Security," IETF RFC 7748, January 2016. DOI: `https://doi.org/10.17487/RFC7748`

[6] National Institute of Standards and Technology, "Module-Lattice-Based Key-Encapsulation Mechanism Standard," Federal Information Processing Standards Publication 203 (FIPS 203), August 2024. DOI: `https://doi.org/10.6028/NIST.FIPS.203`

---

## Attribution & Non-Affiliation Disclaimer

Independent personal research by **Jordan D. Endres** (`Independent Researcher`, Madison, WI ·
ORCID `0009-0007-1081-324X` · [`jordanendres.com`](https://jordanendres.com)) with AI assistance
from **Gemini 4 Neon (XHigh)**; all Pure-`Init` Lean `4.37.0` proofs, `BugInjection/` disproofs,
`lean/neg/` kernel refutations, live `#![forbid(unsafe_code)]` Rust differential parity runs,
isolated `TemporaryDirectory()` CVE-reintroduction runs, and `5/5` independent kernel replays were
independently machine-verified. Not affiliated with, endorsed by, or sponsored by the
`Eugeny/russh` maintainers or contributors, Google LLC, Google DeepMind, Alphabet Inc., or
Springer Nature / Nature Portfolio.

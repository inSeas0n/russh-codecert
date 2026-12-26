<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="RusshCodeCert v1.0.1: Pure-Init Lean 4.37.0 and Safe Rust Real-Code Formal Verification Suite for Eugeny/russh v0.67.1" src="assets/hero-light.svg" width="100%">
  </picture>
</p>

<!-- fleet:constellation:start -->
> **[@inSeas0n Research Constellation](https://github.com/inSeas0n)** · [Pillar III · Formal Verification & Silicon](https://jordanendres.com/systems) · Related: [`constellation-core`](https://doi.org/10.5281/zenodo.25448872) · [`rustls-codecert`](https://doi.org/10.5281/zenodo.25451905) · [`iroh-codecert`](https://doi.org/10.5281/zenodo.25470159) · [Agent Index](llms.txt) · [Security Policy](SECURITY.md)
<!-- fleet:constellation:end -->

# RusshCodeCert: Pure-Init Lean 4.37.0 & Safe Rust Real-Code Formal Verification Suite for `Eugeny/russh` (`v0.67.1`)

[![Lean 4.37.0](https://img.shields.io/badge/Lean-4.37.0%20Pure--Init-1A73E8)](lean/lean-toolchain)
[![Palomar 5/5](https://img.shields.io/badge/Palomar-5%2F5%20Kernels-0D7A44)](comparator.json)
[![Rust Parity](https://img.shields.io/badge/Safe%20Rust%20Parity-112%2F112%20(r%3D1.0)-7C3AED)](artifacts/rust_parity_receipt.json)
[![CVE Reintro](https://img.shields.io/badge/TempDir%20CVE--Reintro-12%2F12%20Caught-0D7A44)](artifacts/rc_cve_reintro_receipt.json)
[![Dual TCB](https://img.shields.io/badge/Tier--1%20Dual%20TCB-1.3728%25-C5221F)](docs/TRUSTED_BASE.md)
[![License](https://img.shields.io/badge/License-MIT%20%7C%20CC0%20%7C%20CC--BY--4.0-465366)](LICENSE)

**Zenodo DOI:** [`10.5281/zenodo.25631993`](https://doi.org/10.5281/zenodo.25631993) (Concept [`25631992`](https://doi.org/10.5281/zenodo.25631992)).

Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0 sorry`, `0 native_decide`, `0 Classical.choice`, `0 Quot.sound`)
real-code formal verification and non-vacuity disproof suite targeting **`Eugeny/russh`**
pinned read-only at release tag **`v0.67.1`** (`44cdd087752f990b02e32ed6558c39050d3bc715`,
`Apache-2.0`). Consumes verbatim vendored **`ConstellationCore v1.5.0`** across `7` pillars
(`WireJson`, `ByteSec`, `Protocol`, `CryptoPrim`, `MemLayout`, `CertComb`, `Consensus`; `39` refs)
and bridges Lean `4.37.0` directly to live `russh` + `pageant` crates under
`#![forbid(unsafe_code)]` Rust with the pure-Rust `ring` backend (`PASS_EXACT_PARITY`,
`CLEAR_PUBLIC_PATCHED_UPSTREAM`, `auto_embargo_latched = false`).

## Key Verified Results

| Gate | Measured Result | Artifact / Command |
|---|---|---|
| **Lean 4.37.0 Proof Tower (`lean/`)** | **161 / 161** Lake jobs (`51` positive modules: `50` project + `1` vendored `ConstellationCore v1.5.0`), **153** project public theorems (`149 []`, `4 [propext]`, `0` choice/`Quot.sound`/`sorryAx`) + **254** canon = **407** public total | `cd lean && lake build` · [`lean/VerifyAxioms.lean`](lean/VerifyAxioms.lean) |
| **Palomar `Challenge.lean` 5-Kernel Replay** | **5 / 5 kernels** (`con-leche`, `con-ron`, `lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`), **41** anonymous `example`s, **49** `#guard_msgs` pins (`45 []`, `4 [propext]`) | [`comparator.json`](comparator.json) · [`lean/Challenge.lean`](lean/Challenge.lean) |
| **Live Safe-Rust Differential Parity** | **112 / 112** Lean-emitted vectors (`52` accept / `60` reject, `agreement_rate = 1.0`, `pearson_r = 1.0`, `0` `unsafe`, `#![forbid(unsafe_code)]`, `ring` backend) | [`artifacts/rust_parity_receipt.json`](artifacts/rust_parity_receipt.json) · [`harness/golden_vectors_parity.rs`](harness/golden_vectors_parity.rs) |
| **`BugInjection/` & Isolated CVE-Reintro** | **12 / 12** constructive disproofs (`0 sorry`) + **12 / 12 `PASS_BUG_CAUGHT`** in isolated `TemporaryDirectory()` (`live_repo_unchanged = true`, `W3 r = 1.0`) | [`artifacts/rc_cve_reintro_receipt.json`](artifacts/rc_cve_reintro_receipt.json) · [`patches/`](patches/) |
| **Anti-Goodhart Dual TCB (`62` Code Files)** | **Tier-1:** `102` LOC (**`1.3728%`** `<= 5.00%` of `7,430` project LOC) · **Tier-2:** `334` LOC · **Proofs:** `2,418` LOC · **Safe Host:** `4,576` LOC · **Vendor (`4,109` LOC):** excluded (`11,539` full-repo, `0.8840%`) | [`docs/TRUSTED_BASE.md`](docs/TRUSTED_BASE.md) · [`artifacts/trust_boundary_report.json`](artifacts/trust_boundary_report.json) |
| **Negative Controls & Disjoint Exports** | **12 / 12** lowercase `lean/neg/neg_01..12.lean` kernel refutations (`rc = 1`); **10 / 10** hard-negative `trust_audit` self-tests; **20** pinned upstream files; **12** v1.3 HF rows + **4** disjoint Harbor seeds (`S1`–`S4`, `0` overlap) | [`scripts/verify_all.py`](scripts/verify_all.py) · [`docs/REPORT.md`](docs/REPORT.md) |

## `12 / 12` Certified Advisory Matrix (`v0.67.1`)

| ID | Advisory / Fix | Upstream Target (3 Disjoint Slots) | Harness Boundary | `WITNESS_*` Token (`12/12` Caught) |
| :---: | :--- | :--- | :---: | :--- |
| `H01` | `CVE-2026-116794` | `agent/server.rs` (`Agent::confirm`) | `direct_public_crate_api` | `WITNESS_H01_AGENT_CONFIRM_BYPASS` |
| `H02` | `CVE-2026-128088` | `agent/server.rs` (`try_sign` lock race & `lock`) | `direct_public_crate_api` | `WITNESS_H02_AGENT_LOCK_RACE` |
| `H03` | `CVE-2026-116696` | `agent/server.rs` (`Constraint::Confirm` dedup) | `direct_public_crate_api` | `WITNESS_H03_AGENT_CONSTRAINT_UNBOUNDED` |
| `H04` | `RUSSH-FIX-753D239F` | `agent/server.rs` (`KeyStore::purge_expired`) | `direct_public_crate_api` | `WITNESS_H04_AGENT_LIFETIME_EXPIRY` |
| `H05` | `CVE-2026-102822` | `negotiation.rs`, `cipher/mod.rs` | `hybrid_public_plus_build_rs_extract` | `WITNESS_H05_CIPHER_MAC_NONE` |
| `H06` | `CVE-2026-116775` | `pageant/src/wmmessage.rs` (BE32 frame cap) | `direct_public_crate_api` | `WITNESS_H06_PAGEANT_OVERSIZED_FRAME` |
| `H07` | `CVE-2026-102820` | `pageant/src/wmmessage.rs` (`MemoryMap::read`) | `verbatim_build_rs_extract` | `WITNESS_H07_PAGEANT_MMAP_OOB_READ` |
| `H08` | `CVE-2026-102824` | `kex/{curve25519,hybrid_mlkem}.rs` (X25519) | `direct_public_crate_api` | `WITNESS_H08_CURVE25519_LOW_ORDER_KEX` |
| `H09` | `CVE-2026-102823` | `{client,server}/encrypted.rs`, `session.rs` | `direct_public_crate_api` | `WITNESS_H09_UNEXPECTED_CHANNEL_CALLBACKS` |
| `H10` | `CVE-2026-116774` | `parsing.rs`, `{client,server}/encrypted.rs` | `direct_public_crate_api` | `WITNESS_H10_ZERO_MAX_PACKET_SIZE` |
| `H11` | `CVE-2026-73489` | `server/encrypted.rs` (`pty-req` `<= 130` modes) | `direct_public_crate_api` | `WITNESS_H11_PTY_MODES_PANIC` |
| `H12` | `RUSSH-FIX-0E033C01` | `{client,server}/encrypted.rs`, `session.rs` | `direct_public_crate_api` | `WITNESS_H12_NON_PENDING_OPEN_REPLY` |

## Quick Local Verification (`0 B` GPU)

```powershell
# Run from the repository root (`russh-codecert/`)
$env:CUDA_VISIBLE_DEVICES = '-1'; $env:HIPPO_TELEMETRY = '0'; $env:CONNECTOME_DISABLE_LEDGER = '1'; $env:ELAN_NO_UPDATE = '1'; $env:PYTHONUTF8 = '1'
Push-Location lean; lake build; Pop-Location
python scripts/trust_audit.py boundary --repo . --self-test --pretty
python scripts/verify_all.py --strict
uv run --no-project --with pytest pytest tests/ -v -p no:cacheprovider
```

## Attribution, Licensing & Non-Affiliation

- **Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI · ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X) · [`jordanendres.com`](https://jordanendres.com))
- **AI Verification Assistance:** Developed with AI assistance from **Gemini 4 Neon (XHigh)**; all Lean `4.37.0` proofs, disproofs, negative controls, `#![forbid(unsafe_code)]` Rust parity checks, isolated TempDir CVE-reintroduction runs, and `5/5` kernel replays were independently machine-verified.
- **Licenses:** Code: [`MIT`](LICENSE) · Data & receipts: [`CC0-1.0`](LICENSE-DATA-CC0) · Documentation: [`CC-BY-4.0`](LICENSE-DOCS-CC-BY-4.0). Upstream `Eugeny/russh` remains under `Apache-2.0`.
- **Affiliation Disclaimer:** Independent personal research by Jordan D. Endres; not affiliated with, endorsed by, or sponsored by the `Eugeny/russh` maintainers or contributors, Google LLC, Google DeepMind, Alphabet Inc., or Springer Nature / Nature Portfolio.

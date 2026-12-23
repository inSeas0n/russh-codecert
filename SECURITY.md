# Security Policy

## Scope

`RusshCodeCert` (`russh-codecert`) is a defensive formal verification and
bug-reintroduction benchmark suite targeting already-patched historical CVEs and
security hardening fixes in `Eugeny/russh` pinned read-only at release tag
`v0.67.1` (commit `44cdd087752f990b02e32ed6558c39050d3bc715`, `Apache-2.0`).

All twelve core cases (`H01`–`H12`) and four disjoint Harbor seeds (`S1`–`S4`)
correspond exclusively to publicly disclosed, upstream-remediated `russh`
vulnerabilities and protocol hardening fixes. This repository contains zero
exploit payloads, zero crash/DoS generators, and zero unpatched zero-day
disclosures (`status: "CLEAR_PUBLIC_PATCHED_UPSTREAM"`,
`auto_embargo_latched: false`).

## Reporting Upstream `russh` Vulnerabilities

If you discover a new or unpatched security vulnerability in `russh`, `pageant`,
or `russh-config` itself, please report it privately to the upstream maintainers
using GitHub's Private Vulnerability Reporting tool, as specified by upstream's
security policy:

- **Upstream Private Vulnerability Reporting:** https://github.com/Eugeny/russh/security/advisories/new
- **Upstream Security Advisories:** https://github.com/Eugeny/russh/security
- **Upstream Repository:** https://github.com/Eugeny/russh

Do **not** open a public GitHub issue or public pull request for an unpatched
upstream `russh` vulnerability.

## Reporting Issues in This Verification Suite

For bugs in the Lean 4 specifications, proofs, `#![forbid(unsafe_code)]` Rust
parity harnesses, or audit scripts in this repository, please contact Jordan D.
Endres via https://jordanendres.com or open an issue on this repository once
published.

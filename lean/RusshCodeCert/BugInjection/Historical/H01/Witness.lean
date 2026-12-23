/-
  RusshCodeCert.BugInjection.Historical.H01.Witness — Reverted H01 (CVE-2026-116794)
  Models `russh/src/keys/agent/server.rs` `try_sign` bypassing `Agent::confirm` via `ready((agent, true))`.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SlotAAgentSignIsolation

namespace RusshCodeCert.BugInjection.Historical.H01

open RusshCodeCert.Spec.SlotAAgentSignIsolation

/-- Reverted `try_sign` confirmation branch: always returns `true` when `keyPresent = true`, ignoring `confirmOk`. -/
def buggyAgentConfirmGate (keyPresent _needsConfirm _confirmOk : Bool) : Bool :=
  keyPresent

theorem buggy_bypasses_confirm_denial :
    buggyAgentConfirmGate true true false = true := rfl

theorem clean_enforces_confirm_denial :
    agentConfirmGate true true false = false := rfl

end RusshCodeCert.BugInjection.Historical.H01

/-
  RusshCodeCert.BugInjection.Historical.H01.Disproof — Reverted H01 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SecuritySpec
import RusshCodeCert.BugInjection.Historical.H01.Witness

namespace RusshCodeCert.BugInjection.Historical.H01

open RusshCodeCert.Spec

theorem buggy_not_safe : ¬ AgentConfirmSafe buggyAgentConfirmGate := by
  intro hSafe
  have hDeny := (hSafe true true false).1 (Or.inr ⟨rfl, rfl⟩)
  rw [buggy_bypasses_confirm_denial] at hDeny
  exact Bool.noConfusion hDeny

end RusshCodeCert.BugInjection.Historical.H01

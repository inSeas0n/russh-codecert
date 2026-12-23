/-
  RusshCodeCert.BugInjection.Historical.H04.Disproof — Reverted H04 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SecuritySpec
import RusshCodeCert.BugInjection.Historical.H04.Witness

namespace RusshCodeCert.BugInjection.Historical.H04

open RusshCodeCert.Spec

theorem buggy_not_safe : ¬ AgentLifetimeExpirySafe buggyAgentKeyAlive := by
  intro hSafe
  have hExp := (hSafe true 100 0 100).2.1 rfl (Nat.le_refl 100)
  rw [buggy_keeps_zero_ttl_alive] at hExp
  exact Bool.noConfusion hExp

end RusshCodeCert.BugInjection.Historical.H04

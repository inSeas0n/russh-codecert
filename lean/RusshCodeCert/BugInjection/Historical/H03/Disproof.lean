/-
  RusshCodeCert.BugInjection.Historical.H03.Disproof — Reverted H03 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SecuritySpec
import RusshCodeCert.BugInjection.Historical.H03.Witness

namespace RusshCodeCert.BugInjection.Historical.H03

open RusshCodeCert.Spec

theorem buggy_not_safe : ¬ AgentConstraintDedupSafe buggyParseConstraintsLen := by
  intro hSafe
  have hEq := (hSafe witnessDupConfirmTags).2 witness_tags_valid
  have hContra : some 3 = some 1 := buggy_stores_three.symm.trans hEq.1
  have h31 : (3 : Nat) = 1 := Option.some.inj hContra
  exact (by decide : (3 : Nat) ≠ 1) h31

end RusshCodeCert.BugInjection.Historical.H03

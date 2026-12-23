/-
  RusshCodeCert.BugInjection.Historical.H08.Disproof — Reverted H08 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SecuritySpec
import RusshCodeCert.BugInjection.Historical.H08.Witness

namespace RusshCodeCert.BugInjection.Historical.H08

open RusshCodeCert.Spec

theorem buggy_not_safe : ¬ X25519SharedSecretSafe buggyX25519SharedSecretValid := by
  intro hSafe
  have hReject := (hSafe witnessAllZero32).1 (Or.inr witness_is_all_zero)
  rw [buggy_accepts_all_zero] at hReject
  exact Bool.noConfusion hReject

end RusshCodeCert.BugInjection.Historical.H08

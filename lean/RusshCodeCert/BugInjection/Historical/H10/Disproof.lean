/-
  RusshCodeCert.BugInjection.Historical.H10.Disproof — Reverted H10 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SecuritySpec
import RusshCodeCert.BugInjection.Historical.H10.Witness

namespace RusshCodeCert.BugInjection.Historical.H10

open RusshCodeCert.Spec

theorem buggy_not_safe : ¬ ChannelMaxPacketPositiveSafe buggyChannelMaxPacketValid := by
  intro hSafe
  have hReject := (hSafe 0).1 rfl
  rw [buggy_accepts_zero_max_packet] at hReject
  exact Bool.noConfusion hReject

end RusshCodeCert.BugInjection.Historical.H10

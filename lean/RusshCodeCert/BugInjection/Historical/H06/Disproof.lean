/-
  RusshCodeCert.BugInjection.Historical.H06.Disproof — Reverted H06 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SecuritySpec
import RusshCodeCert.BugInjection.Historical.H06.Witness

namespace RusshCodeCert.BugInjection.Historical.H06

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotBWireKexCipher

theorem buggy_not_safe : ¬ PageantFrameCapSafe buggyPageantFrameAllowed := by
  intro hSafe
  have hReject := (hSafe witnessOversizedFrameLen pageantMaxMsgLen).1 witness_exceeds_cap
  rw [buggy_accepts_oversized_frame] at hReject
  exact Bool.noConfusion hReject

end RusshCodeCert.BugInjection.Historical.H06

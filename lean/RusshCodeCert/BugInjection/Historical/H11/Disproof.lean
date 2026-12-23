/-
  RusshCodeCert.BugInjection.Historical.H11.Disproof — Reverted H11 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SecuritySpec
import RusshCodeCert.Proofs.SlotCSessionChannelLimits
import RusshCodeCert.BugInjection.Historical.H11.Witness

namespace RusshCodeCert.BugInjection.Historical.H11

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotCSessionChannelLimits
open RusshCodeCert.Proofs.SlotCSessionChannelLimits

private theorem witness131_not_well_formed : ¬ ptyModesWellFormed 0 witness131PtyModes := by
  intro hWf
  cases (parsePtyModes_safe witness131PtyModes).2 hWf with
  | intro i hi =>
    rw [clean_rejects_131] at hi
    cases hi.1

theorem buggy_not_safe : ¬ PtyModesBoundSafe buggyParsePtyModes := by
  intro hSafe
  have hNone := (hSafe witness131PtyModes).1 witness131_not_well_formed
  rw [buggy_returns_131] at hNone
  cases hNone

end RusshCodeCert.BugInjection.Historical.H11

/-
  RusshCodeCert.BugInjection.Historical.H11.NonVacuity — Clean Model Non-Vacuity (CVE-2026-73489)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Proofs.SlotCSessionChannelLimits
import RusshCodeCert.BugInjection.Historical.H11.Witness

namespace RusshCodeCert.BugInjection.Historical.H11

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotCSessionChannelLimits
open RusshCodeCert.Proofs.SlotCSessionChannelLimits

theorem clean_accepts_zero_modes : parsePtyModes (mkPtyRecords 0) = some 0 := rfl
theorem clean_accepts_130_modes : parsePtyModes (mkPtyRecords 130) = some 130 :=
  parsePtyModesAux_mkRecords_le 130 0 (Nat.le_refl 130)
theorem clean_rejects_131_modes : parsePtyModes (mkPtyRecords 131) = none :=
  clean_rejects_131
theorem clean_rejects_trailing_after_end : parsePtyModes [0, 1] = none := rfl
theorem clean_rejects_truncated : parsePtyModes [1, 0, 0] = none := rfl

theorem spec_satisfiable : ∃ fn, PtyModesBoundSafe fn :=
  ⟨parsePtyModes, parsePtyModes_safe⟩

end RusshCodeCert.BugInjection.Historical.H11

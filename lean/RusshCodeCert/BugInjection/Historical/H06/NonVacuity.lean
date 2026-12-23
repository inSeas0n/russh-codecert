/-
  RusshCodeCert.BugInjection.Historical.H06.NonVacuity — Clean Model Non-Vacuity (CVE-2026-116775)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Proofs.SlotBWireKexCipher

namespace RusshCodeCert.BugInjection.Historical.H06

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotBWireKexCipher
open RusshCodeCert.Proofs.SlotBWireKexCipher

theorem clean_accepts_max_payload : pageantFrameAllowed 8188 8192 = true := rfl
theorem clean_accepts_small_payload : pageantFrameAllowed 1 8192 = true := rfl
theorem clean_rejects_8189 : pageantFrameAllowed 8189 8192 = false := rfl
theorem clean_rejects_u32_wrap : pageantFrameAllowed 4294967292 8192 = false := rfl

theorem spec_satisfiable : ∃ fn, PageantFrameCapSafe fn :=
  ⟨pageantFrameAllowed, pageantFrameAllowed_safe⟩

end RusshCodeCert.BugInjection.Historical.H06

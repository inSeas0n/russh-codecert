/-
  RusshCodeCert.BugInjection.Historical.H07.NonVacuity — Clean Model Non-Vacuity (CVE-2026-102820)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Proofs.SlotBWireKexCipher

namespace RusshCodeCert.BugInjection.Historical.H07

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotBWireKexCipher
open RusshCodeCert.Proofs.SlotBWireKexCipher

theorem clean_accepts_header_read : pageantMmapReadAllowed 0 4 8192 18446744073709551615 = true := rfl
theorem clean_accepts_exact_end : pageantMmapReadAllowed 4 8188 8192 18446744073709551615 = true := rfl
theorem clean_rejects_one_past_end : pageantMmapReadAllowed 4 8189 8192 18446744073709551615 = false := rfl
theorem clean_rejects_word_wrap : pageantMmapReadAllowed 4 18446744073709551614 8192 18446744073709551615 = false := rfl

theorem spec_satisfiable : ∃ fn, PageantMmapReadSafe fn :=
  ⟨pageantMmapReadAllowed, pageantMmapReadAllowed_safe⟩

end RusshCodeCert.BugInjection.Historical.H07

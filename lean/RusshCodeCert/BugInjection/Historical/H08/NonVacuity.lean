/-
  RusshCodeCert.BugInjection.Historical.H08.NonVacuity — Clean Model Non-Vacuity (CVE-2026-102824)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Proofs.SlotBWireKexCipher
import RusshCodeCert.BugInjection.Historical.H08.Witness

namespace RusshCodeCert.BugInjection.Historical.H08

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotBWireKexCipher
open RusshCodeCert.Proofs.SlotBWireKexCipher

theorem clean_accepts_nonzero32 : x25519SharedSecretValid witnessValid32 = true := rfl
theorem clean_rejects_zero32 : x25519SharedSecretValid witnessAllZero32 = false := rfl
theorem clean_rejects_short : x25519SharedSecretValid [1, 2, 3] = false := rfl

theorem spec_satisfiable : ∃ fn, X25519SharedSecretSafe fn :=
  ⟨x25519SharedSecretValid, x25519SharedSecretValid_safe⟩

end RusshCodeCert.BugInjection.Historical.H08

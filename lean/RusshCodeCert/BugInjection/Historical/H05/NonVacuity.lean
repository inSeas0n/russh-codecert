/-
  RusshCodeCert.BugInjection.Historical.H05.NonVacuity — Clean Model Non-Vacuity (CVE-2026-102822)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Proofs.SlotBWireKexCipher

namespace RusshCodeCert.BugInjection.Historical.H05

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotBWireKexCipher
open RusshCodeCert.Proofs.SlotBWireKexCipher

theorem clean_accepts_ctr_with_hmac : selectMacGate true true false = true := rfl
theorem clean_rejects_ctr_with_none : selectMacGate true true true = false := rfl
theorem clean_accepts_aead_with_none : selectMacGate false false true = true := rfl
theorem clean_accepts_probe_exact : cipherPacketProbeFloor 12 0 16 = true := rfl
theorem clean_rejects_probe_short : cipherPacketProbeFloor 4 0 16 = false := rfl

theorem spec_satisfiable : ∃ fn, CipherMacNegotiationSafe fn :=
  ⟨selectMacGate, selectMacGate_safe⟩

theorem probe_spec_satisfiable : ∃ fn, CipherPacketProbeFloorSafe fn :=
  ⟨cipherPacketProbeFloor, cipherPacketProbeFloor_safe⟩

end RusshCodeCert.BugInjection.Historical.H05

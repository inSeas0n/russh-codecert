/-
  RusshCodeCert.BugInjection.Historical.H08.Witness — Reverted H08 (CVE-2026-102824)
  Models `russh/src/kex/{curve25519,hybrid_mlkem}.rs` omitting the all-zero shared-secret check
  (`if shared.0 == [0u8; 32] { return Err(Error::Kex); }`).
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SlotBWireKexCipher

namespace RusshCodeCert.BugInjection.Historical.H08

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotBWireKexCipher

/-- Reverted X25519 KEX check: accepts any 32-byte shared secret, including all-zero low-order outputs. -/
def buggyX25519SharedSecretValid (shared : List Nat) : Bool :=
  decide (shared.length = 32)

/-- 32-byte all-zero non-contributory X25519 shared secret produced by order-1/2/4/8 points. -/
def witnessAllZero32 : List Nat :=
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
   0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

/-- Non-zero 32-byte valid shared secret. -/
def witnessValid32 : List Nat :=
  [7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
   0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]

theorem witness_is_all_zero : allZeroBytes witnessAllZero32 := by
  repeat (constructor; rfl)
  trivial

theorem buggy_accepts_all_zero :
    buggyX25519SharedSecretValid witnessAllZero32 = true := rfl

theorem clean_rejects_all_zero :
    x25519SharedSecretValid witnessAllZero32 = false := rfl

end RusshCodeCert.BugInjection.Historical.H08

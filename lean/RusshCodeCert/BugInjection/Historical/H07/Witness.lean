/-
  RusshCodeCert.BugInjection.Historical.H07.Witness — Reverted H07 (CVE-2026-102820)
  Models `pageant/src/wmmessage.rs` `MemoryMap::read` omitting checked addition and bounds validation.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SlotBWireKexCipher

namespace RusshCodeCert.BugInjection.Historical.H07

open RusshCodeCert.Spec.SlotBWireKexCipher

/-- Reverted `MemoryMap::read`: performs unchecked raw pointer copy regardless of `pos + n > length`. -/
def buggyPageantMmapReadAllowed (_pos _n _length _wordBound : Nat) : Bool :=
  true

theorem buggy_allows_oob_mmap_read :
    buggyPageantMmapReadAllowed 4 8189 8192 18446744073709551615 = true := rfl

theorem clean_rejects_oob_mmap_read :
    pageantMmapReadAllowed 4 8189 8192 18446744073709551615 = false := rfl

end RusshCodeCert.BugInjection.Historical.H07

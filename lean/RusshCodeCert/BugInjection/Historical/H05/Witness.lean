/-
  RusshCodeCert.BugInjection.Historical.H05.Witness — Reverted H05 (CVE-2026-102822)
  Models `russh/src/negotiation.rs` permitting `mac=none` for MAC-requiring ciphers and
  `russh/src/cipher/mod.rs` omitting the initial block-probe length floor check.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SlotBWireKexCipher

namespace RusshCodeCert.BugInjection.Historical.H05

open RusshCodeCert.Spec.SlotBWireKexCipher

/-- Reverted `select_mac`: accepts `mac=none` whenever it is a common algorithm, even when `needMac = true`. -/
def buggySelectMacGate (needMac hasCommonMac _selectedIsNone : Bool) : Bool :=
  if needMac then hasCommonMac else true

/-- Reverted `cipher::read`: omits `len + 4 + tagLen >= probeLen`, permitting short-packet slice panics. -/
def buggyCipherPacketProbeFloor (_pktLen _tagLen _probeLen : Nat) : Bool :=
  true

theorem buggy_allows_ctr_mac_none :
    buggySelectMacGate true true true = true := rfl

theorem clean_rejects_ctr_mac_none :
    selectMacGate true true true = false := rfl

theorem buggy_allows_short_probe_packet :
    buggyCipherPacketProbeFloor 4 0 16 = true := rfl

theorem clean_rejects_short_probe_packet :
    cipherPacketProbeFloor 4 0 16 = false := rfl

end RusshCodeCert.BugInjection.Historical.H05

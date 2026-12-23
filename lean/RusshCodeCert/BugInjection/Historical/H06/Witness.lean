/-
  RusshCodeCert.BugInjection.Historical.H06.Witness — Reverted H06 (CVE-2026-116775)
  Models `pageant/src/wmmessage.rs` `PageantStream` omitting `len.saturating_add(4) > _AGENT_MAX_MSGLEN`.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SlotBWireKexCipher

namespace RusshCodeCert.BugInjection.Historical.H06

open RusshCodeCert.Spec.SlotBWireKexCipher

/-- Reverted `PageantStream` ingress check: buffers arbitrary peer-declared BE32 lengths without cap. -/
def buggyPageantFrameAllowed (_frameLen _maxMsgLen : Nat) : Bool :=
  true

/-- First oversized Pageant payload length: `8189 + 4 = 8193 > 8192 = _AGENT_MAX_MSGLEN`. -/
def witnessOversizedFrameLen : Nat := 8189

theorem witness_exceeds_cap : pageantMaxMsgLen < witnessOversizedFrameLen + 4 := by
  decide

theorem buggy_accepts_oversized_frame :
    buggyPageantFrameAllowed witnessOversizedFrameLen pageantMaxMsgLen = true := rfl

theorem clean_rejects_oversized_frame :
    pageantFrameAllowed witnessOversizedFrameLen pageantMaxMsgLen = false := rfl

end RusshCodeCert.BugInjection.Historical.H06

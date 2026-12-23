/-
  RusshCodeCert.BugInjection.Historical.H10.Witness — Reverted H10 (CVE-2026-116774)
  Models `russh/src/parsing.rs` accepting peer-declared `maximum_packet_size == 0`.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SlotCSessionChannelLimits

namespace RusshCodeCert.BugInjection.Historical.H10

open RusshCodeCert.Spec.SlotCSessionChannelLimits

/-- Reverted `OpenChannelMessage::parse` / `ChannelOpenConfirmation::parse`: accepts `0`. -/
def buggyChannelMaxPacketValid (_maxPacketSize : Nat) : Bool :=
  true

theorem buggy_accepts_zero_max_packet :
    buggyChannelMaxPacketValid 0 = true := rfl

theorem clean_rejects_zero_max_packet :
    channelMaxPacketValid 0 = false := rfl

end RusshCodeCert.BugInjection.Historical.H10

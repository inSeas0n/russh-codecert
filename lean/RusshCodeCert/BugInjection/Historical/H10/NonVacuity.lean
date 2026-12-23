/-
  RusshCodeCert.BugInjection.Historical.H10.NonVacuity — Clean Model Non-Vacuity (CVE-2026-116774)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Proofs.SlotCSessionChannelLimits

namespace RusshCodeCert.BugInjection.Historical.H10

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotCSessionChannelLimits
open RusshCodeCert.Proofs.SlotCSessionChannelLimits

theorem clean_rejects_zero : channelMaxPacketValid 0 = false := rfl
theorem clean_accepts_one : channelMaxPacketValid 1 = true := rfl
theorem clean_accepts_32768 : channelMaxPacketValid 32768 = true := rfl

theorem spec_satisfiable : ∃ fn, ChannelMaxPacketPositiveSafe fn :=
  ⟨channelMaxPacketValid, channelMaxPacketValid_safe⟩

end RusshCodeCert.BugInjection.Historical.H10

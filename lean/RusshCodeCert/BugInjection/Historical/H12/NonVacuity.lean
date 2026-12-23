/-
  RusshCodeCert.BugInjection.Historical.H12.NonVacuity — Clean Model Non-Vacuity (R12, fix `0e033c0160da`)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Proofs.SlotCSessionChannelLimits

namespace RusshCodeCert.BugInjection.Historical.H12

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotCSessionChannelLimits
open RusshCodeCert.Proofs.SlotCSessionChannelLimits

theorem clean_accepts_pending : isPendingChannelOpen true false = true := rfl
theorem clean_rejects_established : isPendingChannelOpen true true = false := rfl
theorem clean_rejects_unknown : isPendingChannelOpen false false = false := rfl

theorem spec_satisfiable : ∃ fn, ChannelOpenReplyPendingSafe fn :=
  ⟨isPendingChannelOpen, isPendingChannelOpen_safe⟩

end RusshCodeCert.BugInjection.Historical.H12

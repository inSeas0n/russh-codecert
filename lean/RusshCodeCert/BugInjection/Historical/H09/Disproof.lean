/-
  RusshCodeCert.BugInjection.Historical.H09.Disproof — Reverted H09 Violates Tier-1 Spec & TransSys
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SecuritySpec
import RusshCodeCert.BugInjection.Historical.H09.Witness

namespace RusshCodeCert.BugInjection.Historical.H09

open ConstellationCore.Protocol
open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotCSessionChannelLimits

theorem buggy_not_safe : ¬ ChannelCallbackEstablishedSafe buggyIsEstablishedChannel := by
  intro hSafe
  have hReject := (hSafe true false).1 (Or.inr rfl)
  rw [buggy_dispatches_unconfirmed] at hReject
  exact Bool.noConfusion hReject

theorem buggy_transsys_not_safe :
    ¬ (∀ s, Reachable channelRevertedH09Sys s →
        ChannelLifecycleInvariant
          s.callbackOnUnestablished s.confirmedNonPending s.failureToreDownEstablished) := by
  intro hAll
  have h0 : Reachable channelRevertedH09Sys initChanState :=
    Reachable.init ⟨rfl, rfl, rfl, rfl, rfl⟩
  have h1 := Reachable.step h0 (ChannelRevertedH09Step.localOpenPending initChanState rfl)
  have h2 := Reachable.step h1 (ChannelRevertedH09Step.recvChannelScopedReverted _)
  have hInv := hAll _ h2
  exact Bool.noConfusion hInv.1

end RusshCodeCert.BugInjection.Historical.H09

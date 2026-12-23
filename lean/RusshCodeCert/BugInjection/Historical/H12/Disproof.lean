/-
  RusshCodeCert.BugInjection.Historical.H12.Disproof — Reverted H12 Violates Tier-1 Spec & TransSys
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SecuritySpec
import RusshCodeCert.BugInjection.Historical.H12.Witness

namespace RusshCodeCert.BugInjection.Historical.H12

open ConstellationCore.Protocol
open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotCSessionChannelLimits

theorem buggy_not_safe : ¬ ChannelOpenReplyPendingSafe buggyIsPendingChannelOpen := by
  intro hSafe
  have hReject := (hSafe true true).1 (Or.inr rfl)
  rw [buggy_accepts_confirmed_reply] at hReject
  exact Bool.noConfusion hReject

theorem buggy_transsys_confirm_not_safe :
    ¬ (∀ s, Reachable channelRevertedH12Sys s →
        ChannelLifecycleInvariant
          s.callbackOnUnestablished s.confirmedNonPending s.failureToreDownEstablished) := by
  intro hAll
  have h0 : Reachable channelRevertedH12Sys initChanStateH12 :=
    Reachable.init ⟨rfl, rfl, rfl, rfl, rfl⟩
  have h1 := Reachable.step h0 (ChannelRevertedH12Step.peerOpenEstablished initChanStateH12 rfl)
  have h2 := Reachable.step h1 (ChannelRevertedH12Step.recvOpenConfirmationReverted _)
  have hInv := hAll _ h2
  exact Bool.noConfusion hInv.2.1

theorem buggy_transsys_failure_not_safe :
    ¬ (∀ s, Reachable channelRevertedH12Sys s →
        ChannelLifecycleInvariant
          s.callbackOnUnestablished s.confirmedNonPending s.failureToreDownEstablished) := by
  intro hAll
  have h0 : Reachable channelRevertedH12Sys initChanStateH12 :=
    Reachable.init ⟨rfl, rfl, rfl, rfl, rfl⟩
  have h1 := Reachable.step h0 (ChannelRevertedH12Step.peerOpenEstablished initChanStateH12 rfl)
  have h2 := Reachable.step h1 (ChannelRevertedH12Step.recvOpenFailureReverted _)
  have hInv := hAll _ h2
  exact Bool.noConfusion hInv.2.2

end RusshCodeCert.BugInjection.Historical.H12

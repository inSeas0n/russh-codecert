/-
  RusshCodeCert.BugInjection.Historical.H12.Witness — Reverted H12 (R12, fix `0e033c0160da`)
  Models `russh/src/{session,client/encrypted,server/encrypted}.rs` accepting
  `CHANNEL_OPEN_CONFIRMATION` and `CHANNEL_OPEN_FAILURE` for already-established channels.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SlotCSessionChannelLimits

namespace RusshCodeCert.BugInjection.Historical.H12

open ConstellationCore.Protocol
open RusshCodeCert.Spec.SlotCSessionChannelLimits

/-- Reverted open-reply check: checks only `inTable` and omits `!confirmed`. -/
def buggyIsPendingChannelOpen (inTable _confirmed : Bool) : Bool :=
  inTable

/-- Operational reverted channel system applying `CHANNEL_OPEN_CONFIRMATION` and
    `CHANNEL_OPEN_FAILURE` to any `inTable` channel, even when already confirmed. -/
inductive ChannelRevertedH12Step : ChannelLifecycleState → ChannelLifecycleState → Prop where
  | peerOpenEstablished (s : ChannelLifecycleState) (hAbsent : s.inTable = false) :
      ChannelRevertedH12Step s { s with inTable := true, confirmed := true }
  | recvOpenConfirmationReverted (s : ChannelLifecycleState) :
      ChannelRevertedH12Step s
        (if buggyIsPendingChannelOpen s.inTable s.confirmed then
          { s with
            confirmed := true,
            confirmedNonPending := s.confirmedNonPending || !(s.inTable && !s.confirmed) }
        else
          s)
  | recvOpenFailureReverted (s : ChannelLifecycleState) :
      ChannelRevertedH12Step s
        (if buggyIsPendingChannelOpen s.inTable s.confirmed then
          { s with
            inTable := false,
            confirmed := false,
            failureToreDownEstablished := s.failureToreDownEstablished || (s.inTable && s.confirmed) }
        else
          s)

def channelRevertedH12Sys : TransSys ChannelLifecycleState where
  init := channelCleanSys.init
  step := ChannelRevertedH12Step

def initChanStateH12 : ChannelLifecycleState :=
  { inTable := false, confirmed := false,
    callbackOnUnestablished := false,
    confirmedNonPending := false,
    failureToreDownEstablished := false }

theorem buggy_accepts_confirmed_reply :
    buggyIsPendingChannelOpen true true = true := rfl

theorem clean_rejects_confirmed_reply :
    isPendingChannelOpen true true = false := rfl

end RusshCodeCert.BugInjection.Historical.H12

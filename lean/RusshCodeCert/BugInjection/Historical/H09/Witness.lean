/-
  RusshCodeCert.BugInjection.Historical.H09.Witness — Reverted H09 (CVE-2026-102823)
  Models `russh/src/{client/encrypted,server/encrypted,session}.rs` without `is_established_channel` guard.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SlotCSessionChannelLimits

namespace RusshCodeCert.BugInjection.Historical.H09

open ConstellationCore.Protocol
open RusshCodeCert.Spec.SlotCSessionChannelLimits

/-- Reverted callback dispatch predicate: invokes handler callbacks even on unknown/unconfirmed channels. -/
def buggyIsEstablishedChannel (_inTable _confirmed : Bool) : Bool :=
  true

/-- Operational reverted channel system omitting `is_established_channel` on `recvChannelScoped`. -/
inductive ChannelRevertedH09Step : ChannelLifecycleState → ChannelLifecycleState → Prop where
  | localOpenPending (s : ChannelLifecycleState) (hAbsent : s.inTable = false) :
      ChannelRevertedH09Step s { s with inTable := true, confirmed := false }
  | recvChannelScopedReverted (s : ChannelLifecycleState) :
      ChannelRevertedH09Step s
        { s with
          callbackOnUnestablished :=
            s.callbackOnUnestablished || !(s.inTable && s.confirmed) }

def channelRevertedH09Sys : TransSys ChannelLifecycleState where
  init := channelCleanSys.init
  step := ChannelRevertedH09Step

def initChanState : ChannelLifecycleState :=
  { inTable := false, confirmed := false,
    callbackOnUnestablished := false,
    confirmedNonPending := false,
    failureToreDownEstablished := false }

theorem buggy_dispatches_unconfirmed :
    buggyIsEstablishedChannel true false = true := rfl

theorem clean_blocks_unconfirmed :
    isEstablishedChannel true false = false := rfl

end RusshCodeCert.BugInjection.Historical.H09

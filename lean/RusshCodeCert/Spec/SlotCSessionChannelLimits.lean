/-
  RusshCodeCert.Spec.SlotCSessionChannelLimits — Tier-2 Executable Models (Slot C: H09-H12)
  Target files:
    - `russh/src/session.rs` (H09, H12)
    - `russh/src/client/encrypted.rs` (H09, H10, H12)
    - `russh/src/server/encrypted.rs` (H09, H10, H11, H12)
    - `russh/src/parsing.rs` (H10)
  Consumes `ConstellationCore.Protocol`, `ConstellationCore.WireJson`, `ConstellationCore.ByteSec`,
  `ConstellationCore.CertComb`.
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import Vendor.ConstellationCoreSingle
import RusshCodeCert.Spec.SecuritySpec

namespace RusshCodeCert.Spec.SlotCSessionChannelLimits

open ConstellationCore.Protocol
open ConstellationCore.WireJson
open ConstellationCore.ByteSec
open ConstellationCore.CertComb

/-- H09 (`CVE-2026-102823`, fix `3430fd26ec`): `CommonSession::is_established_channel`
    (`enc.channels.get(&channel).is_some_and(|ch| ch.confirmed)`). -/
def isEstablishedChannel (inTable confirmed : Bool) : Bool :=
  inTable && confirmed

/-- H10 (`CVE-2026-116774`, fix `39cb9dbaa3`): `OpenChannelMessage::parse` and
    `ChannelOpenConfirmation::parse` zero `maximum_packet_size` rejection (`russh/src/parsing.rs`). -/
def channelMaxPacketValid (maxPacketSize : Nat) : Bool :=
  decide (0 < maxPacketSize)

/-- H10 wire-level BE32 decoder consuming `ConstellationCore.WireJson.readBE32`. -/
def parseChannelMaxPacketBE32 (fieldBytes : List Nat) : Option Nat :=
  match readBE32 fieldBytes with
  | none => none
  | some mps => if channelMaxPacketValid mps then some mps else none

/-- Maximum `pty-req` terminal-mode record array capacity (`modes = [(TTY_OP_END, 0); 130]`). -/
def ptyMaxModes : Nat := 130

/-- H11 (`CVE-2026-73489`, fix `8912512371`): single-step structural decoder for `pty-req` terminal
    modes in `russh/src/server/encrypted.rs:1775-1808` (`phase 0` = opcode, `1..4` = 4-byte arg;
    zero `WellFounded`, zero `Quot.sound`, zero `Classical.choice`). -/
def parsePtyModesPhase : Nat → Nat → List Nat → Option Nat
  | 0, count, [] => if decide (count ≤ ptyMaxModes) then some count else none
  | 0, count, b0 :: rest =>
    if decide (b0 = 0) then
      match rest with
      | [] => if decide (count ≤ ptyMaxModes) then some count else none
      | _ :: _ => none
    else if decide (count < ptyMaxModes) then
      parsePtyModesPhase 1 count rest
    else
      none
  | 1, _, [] => none
  | 1, count, _ :: rest => parsePtyModesPhase 2 count rest
  | 2, _, [] => none
  | 2, count, _ :: rest => parsePtyModesPhase 3 count rest
  | 3, _, [] => none
  | 3, count, _ :: rest => parsePtyModesPhase 4 count rest
  | 4, _, [] => none
  | 4, count, _ :: rest => parsePtyModesPhase 0 (count + 1) rest
  | _ + 5, _, _ => none

def parsePtyModesAux (count : Nat) (bs : List Nat) : Option Nat :=
  parsePtyModesPhase 0 count bs

/-- H11 top-level entry point returning `some i` (`i <= 130`) on valid `pty-req` mode bytes. -/
def parsePtyModes (bs : List Nat) : Option Nat :=
  parsePtyModesAux 0 bs

/-- H11 slice-safety witness directly consuming `ConstellationCore.ByteSec.sliceInBounds`. -/
def ptySliceInBounds (i : Nat) : Bool :=
  sliceInBounds 0 i ptyMaxModes

/-- H12a (`R12`, fix `0e033c0160da`): `CommonSession::is_pending_channel_open`
    (`enc.channels.get(&channel).is_some_and(|ch| !ch.confirmed)`). -/
def isPendingChannelOpen (inTable confirmed : Bool) : Bool :=
  inTable && (!confirmed)

/-- H12b + H09: Joint operational channel lifecycle state machine (`ConstellationCore.Protocol.TransSys`)
    modeling `russh/src/{session,client/encrypted,server/encrypted}.rs`. -/
structure ChannelLifecycleState where
  inTable : Bool
  confirmed : Bool
  callbackOnUnestablished : Bool
  confirmedNonPending : Bool
  failureToreDownEstablished : Bool
  deriving DecidableEq, Repr

/-- Clean operational transitions matching `v0.67.1` channel open, confirmation, failure,
    channel-scoped dispatch (`DATA`/`EOF`/`CLOSE`/`REQUEST`/`WINDOW_ADJUST`), and close. -/
inductive ChannelCleanStep : ChannelLifecycleState → ChannelLifecycleState → Prop where
  | localOpenPending (s : ChannelLifecycleState) (hAbsent : s.inTable = false) :
      ChannelCleanStep s { s with inTable := true, confirmed := false }
  | peerOpenEstablished (s : ChannelLifecycleState) (hAbsent : s.inTable = false) :
      ChannelCleanStep s { s with inTable := true, confirmed := true }
  | recvOpenConfirmation (s : ChannelLifecycleState) :
      ChannelCleanStep s
        (if isPendingChannelOpen s.inTable s.confirmed then
          { s with
            confirmed := true,
            confirmedNonPending := s.confirmedNonPending || !(s.inTable && !s.confirmed) }
        else
          s)
  | recvOpenFailure (s : ChannelLifecycleState) :
      ChannelCleanStep s
        (if isPendingChannelOpen s.inTable s.confirmed then
          { s with
            inTable := false,
            confirmed := false,
            failureToreDownEstablished := s.failureToreDownEstablished || (s.inTable && s.confirmed) }
        else
          s)
  | recvChannelScoped (s : ChannelLifecycleState) :
      ChannelCleanStep s
        (if isEstablishedChannel s.inTable s.confirmed then
          { s with
            callbackOnUnestablished :=
              s.callbackOnUnestablished || !(s.inTable && s.confirmed) }
        else
          s)
  | recvClose (s : ChannelLifecycleState) :
      ChannelCleanStep s
        (if isEstablishedChannel s.inTable s.confirmed then
          { s with inTable := false, confirmed := false }
        else
          s)

/-- Clean channel lifecycle `TransSys` starting from an absent channel slot. -/
def channelCleanSys : TransSys ChannelLifecycleState where
  init s :=
    s.inTable = false ∧
    s.confirmed = false ∧
    s.callbackOnUnestablished = false ∧
    s.confirmedNonPending = false ∧
    s.failureToreDownEstablished = false
  step := ChannelCleanStep

end RusshCodeCert.Spec.SlotCSessionChannelLimits

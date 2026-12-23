/-
  RusshCodeCert.Proofs.Compositional — Universally Quantified Cross-Slot Composition Proofs
  Composes Slot A (`SlotAAgentSignIsolation`), Slot B (`SlotBWireKexCipher`), and
  Slot C (`SlotCSessionChannelLimits`) plus `ConstellationCore.WireJson.escapeJsonChars_noRawCrLf`
  and `ConstellationCore.ByteSec.noCtlHeader_implies_noCrLf`.
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import RusshCodeCert.Proofs.SlotAAgentSignIsolation
import RusshCodeCert.Proofs.SlotBWireKexCipher
import RusshCodeCert.Proofs.SlotCSessionChannelLimits

namespace RusshCodeCert.Proofs.Compositional

open ConstellationCore.Protocol
open ConstellationCore.WireJson
open ConstellationCore.ByteSec
open ConstellationCore.MemLayout
open ConstellationCore.Consensus
open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotAAgentSignIsolation
open RusshCodeCert.Spec.SlotBWireKexCipher
open RusshCodeCert.Spec.SlotCSessionChannelLimits
open RusshCodeCert.Proofs.SlotAAgentSignIsolation
open RusshCodeCert.Proofs.SlotBWireKexCipher
open RusshCodeCert.Proofs.SlotCSessionChannelLimits

/-- Master Tier-1 conjunction: all 12 core security invariants across Slots A, B, and C hold
    simultaneously for the verified `Eugeny/russh v0.67.1` executable models. -/
theorem russh_all_twelve_tier1_specs_hold :
    AgentConfirmSafe agentConfirmGate ∧
    AgentCommitGateSafe agentCommitGate ∧
    AgentLockNoAppendSafe agentLockGate ∧
    AgentConstraintDedupSafe parseConstraintsLen ∧
    AgentLifetimeExpirySafe agentKeyAlive ∧
    CipherMacNegotiationSafe selectMacGate ∧
    CipherPacketProbeFloorSafe cipherPacketProbeFloor ∧
    PageantFrameCapSafe pageantFrameAllowed ∧
    PageantMmapReadSafe pageantMmapReadAllowed ∧
    X25519SharedSecretSafe x25519SharedSecretValid ∧
    ChannelCallbackEstablishedSafe isEstablishedChannel ∧
    ChannelMaxPacketPositiveSafe channelMaxPacketValid ∧
    PtyModesBoundSafe parsePtyModes ∧
    ChannelOpenReplyPendingSafe isPendingChannelOpen :=
  ⟨agentConfirmGate_safe,
   agentCommitGate_safe,
   agentLockGate_safe,
   parseConstraintsLen_safe,
   agentKeyAlive_safe,
   selectMacGate_safe,
   cipherPacketProbeFloor_safe,
   pageantFrameAllowed_safe,
   pageantMmapReadAllowed_safe,
   x25519SharedSecretValid_safe,
   isEstablishedChannel_safe,
   channelMaxPacketValid_safe,
   parsePtyModes_safe,
   isPendingChannelOpen_safe⟩

/-- End-to-end universally quantified joint reachability theorem: across any reachable agent state
    (`agentCleanSys`) and any reachable SSH channel state (`channelCleanSys`), neither lock-race
    signing, double-lock password append, unestablished channel callback dispatch, duplicate open
    confirmation, nor premature failure teardown can ever occur. -/
theorem russh_joint_reachability_safe
    (aState : AgentSignState) (hAgent : Reachable agentCleanSys aState)
    (cState : ChannelLifecycleState) (hChan : Reachable channelCleanSys cState) :
    AgentLockRaceInvariant aState.signedWhileLocked aState.doubleLocked ∧
    ChannelLifecycleInvariant
      cState.callbackOnUnestablished cState.confirmedNonPending cState.failureToreDownEstablished :=
  ⟨agentCleanSys_safe aState hAgent, channelCleanSys_safe cState hChan⟩

/-- Cross-slot wire, memory, and KEX composition: any accepted Pageant BE32 frame header,
    accepted shared-memory read, accepted X25519 shared secret, and accepted channel max-packet
    size simultaneously obey bounded wire framing (`n + 4 <= maxMsgLen`), overflow-free memory
    bounds (`pos + readLen <= mapLen`), non-zero 32-byte key agreement, and positive packet progress. -/
theorem russh_wire_mmap_kex_channel_composition
    (hdr : List Nat) (maxMsgLen frameLen : Nat)
    (pos readLen mapLen wordBound : Nat)
    (shared : List Nat) (maxPkt : Nat)
    (hHdr : pageantDecodeBoundedHeader hdr maxMsgLen = some frameLen)
    (hMmap : pageantMmapReadAllowed pos readLen mapLen wordBound = true)
    (hKex : x25519SharedSecretValid shared = true)
    (hPkt : channelMaxPacketValid maxPkt = true) :
    frameLen + 4 ≤ maxMsgLen ∧
    pos + readLen ≤ mapLen ∧
    pos + readLen ≤ wordBound ∧
    shared.length = 32 ∧
    ¬ allZeroBytes shared ∧
    0 < maxPkt := by
  have hFrame := pageantDecodeBoundedHeader_sound hdr maxMsgLen frameLen hHdr
  have hW := (sliceInBounds_sound pos readLen wordBound (ConstellationCore.CertComb.bool_and_left hMmap)).2.2
  have hL := (sliceInBounds_sound pos readLen mapLen (ConstellationCore.CertComb.bool_and_right hMmap)).2.2
  have hLen32 : shared.length = 32 :=
    of_decide_eq_true (ConstellationCore.CertComb.bool_and_left hKex)
  have hNonZero : ¬ allZeroBytes shared := fun hZ => by
    have hBad := (x25519SharedSecretValid_safe shared).1 (Or.inr hZ)
    exact Bool.noConfusion (hKex.symm.trans hBad)
  have hPos : 0 < maxPkt := of_decide_eq_true hPkt
  exact ⟨hFrame, hL, hW, hLen32, hNonZero, hPos⟩

/-- Cross-slot agent-lease + pty-req + constraint-dedup composition: any active lifetime-constrained
    agent key, accepted constrained-key tag stream, and accepted `pty-req` mode buffer simultaneously
    satisfy `nowTick < grantTick + ttl`, `storedConstraints <= 2`, and `ptyModesCount <= 130`. -/
theorem russh_agent_lease_dedup_pty_composition
    (grantTick ttl nowTick : Nat)
    (tags : List Nat) (storedLen : Nat)
    (ptyBytes : List Nat) (ptyCount : Nat)
    (hAlive : agentKeyAlive true grantTick ttl nowTick = true)
    (hTagsVal : validConstraintTags false tags)
    (hDedup : parseConstraintsLen tags = some storedLen)
    (hPty : parsePtyModes ptyBytes = some ptyCount) :
    nowTick < grantTick + ttl ∧
    storedLen ≤ 2 ∧
    ptyCount ≤ 130 := by
  have hLt := agentKeyAlive_active_lt_expiry grantTick ttl nowTick hAlive
  have hDedupSpec := (parseConstraintsLen_safe tags).2 hTagsVal
  have hEqLen : storedLen = expectedConstraintCard tags :=
    Option.some.inj (hDedup.symm.trans hDedupSpec.1)
  have hLe2 : storedLen ≤ 2 := by
    rw [hEqLen]
    exact hDedupSpec.2
  have hPtyLe : ptyCount ≤ 130 := (parsePtyModes_slice_in_bounds ptyBytes ptyCount hPty).2
  exact ⟨hLt, hLe2, hPtyLe⟩

/-- Wire-serialization & control-character hygiene theorem directly consuming
    `ConstellationCore.WireJson.escapeJsonChars_noRawCrLf` and
    `ConstellationCore.ByteSec.noCtlHeader_implies_noCrLf`. -/
theorem russh_wire_header_and_json_crlf_hygiene
    (headerBytes : List Nat) (jsonChars : List Char)
    (hCtl : noCtlHeader headerBytes = true) :
    noCrLfInject headerBytes = true ∧
    noRawCrLfChars (escapeJsonChars jsonChars) = true :=
  ⟨noCtlHeader_implies_noCrLf headerBytes hCtl, escapeJsonChars_noRawCrLf jsonChars⟩

end RusshCodeCert.Proofs.Compositional

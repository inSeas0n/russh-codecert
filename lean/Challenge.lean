/-
  Challenge — Palomar Mirror of Headline Slot Theorems, Compositional Safety & 12 CVE Disproofs
  Contains 49 `#guard_msgs (whitespace := lax) in #print axioms` axiom-ceiling pins
  confirming every headline theorem stays strictly <= {propext}
  (45 zero-axiom `[]`, 4 `[propext]`, 0 Classical.choice, 0 Quot.sound, 0 sorryAx, 0 native_decide).
-/
import RusshCodeCert

open ConstellationCore.Protocol
open ConstellationCore.WireJson
open ConstellationCore.ByteSec
open ConstellationCore.MemLayout
open ConstellationCore.CryptoPrim
open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotAAgentSignIsolation
open RusshCodeCert.Spec.SlotBWireKexCipher
open RusshCodeCert.Spec.SlotCSessionChannelLimits
open RusshCodeCert.Proofs.SlotAAgentSignIsolation
open RusshCodeCert.Proofs.SlotBWireKexCipher
open RusshCodeCert.Proofs.SlotCSessionChannelLimits
open RusshCodeCert.Proofs.Compositional
open RusshCodeCert.BugInjection

/-! ### Part 1: 12 Patched `v0.67.1` Core Headline Soundness Mirrors -/

example : AgentConfirmSafe agentConfirmGate := agentConfirmGate_safe
example : AgentCommitGateSafe agentCommitGate := agentCommitGate_safe
example : AgentLockNoAppendSafe agentLockGate := agentLockGate_safe
example : ∀ s, Reachable agentCleanSys s → AgentLockRaceInvariant s.signedWhileLocked s.doubleLocked :=
  agentCleanSys_safe
example : AgentConstraintDedupSafe parseConstraintsLen := parseConstraintsLen_safe
example : AgentLifetimeExpirySafe agentKeyAlive := agentKeyAlive_safe
example : CipherMacNegotiationSafe selectMacGate := selectMacGate_safe
example : CipherPacketProbeFloorSafe cipherPacketProbeFloor := cipherPacketProbeFloor_safe
example : PageantFrameCapSafe pageantFrameAllowed := pageantFrameAllowed_safe
example : PageantMmapReadSafe pageantMmapReadAllowed := pageantMmapReadAllowed_safe
example : X25519SharedSecretSafe x25519SharedSecretValid := x25519SharedSecretValid_safe
example : ChannelCallbackEstablishedSafe isEstablishedChannel := isEstablishedChannel_safe
example : ChannelMaxPacketPositiveSafe channelMaxPacketValid := channelMaxPacketValid_safe
example : PtyModesBoundSafe parsePtyModes := parsePtyModes_safe
example : ChannelOpenReplyPendingSafe isPendingChannelOpen := isPendingChannelOpen_safe
example : ∀ s, Reachable channelCleanSys s →
    ChannelLifecycleInvariant s.callbackOnUnestablished s.confirmedNonPending s.failureToreDownEstablished :=
  channelCleanSys_safe

/-! ### Part 2: ConstellationCore v1.5.0 Integration (7 Pillars) & Compositional Mirrors -/

example (hdr : List Nat) (maxMsgLen n : Nat) (h : pageantDecodeBoundedHeader hdr maxMsgLen = some n) :
    n + 4 ≤ maxMsgLen :=
  pageantDecodeBoundedHeader_sound hdr maxMsgLen n h
example (pos n length : UInt64) (h : pageantMmapReadU64 pos n length = true) :
    (pos + n).toNat = pos.toNat + n.toNat ∧ pos.toNat + n.toNat ≤ length.toNat :=
  pageantMmapReadU64_sound pos n length h
example (baseOff subOff subLen totalCap align : Nat)
    (h : pageantMmapSubrangeAllowed baseOff subOff subLen totalCap align = true) :
    (0 < align ∧ ∃ k, align = 2 ^ k) ∧ baseOff % align = 0 ∧ subOff % align = 0 ∧
    noOverflowWindow (baseOff + subOff) subLen totalCap :=
  pageantMmapSubrangeAllowed_sound baseOff subOff subLen totalCap align h
example (bs : List Nat) (i : Nat) (h : parsePtyModes bs = some i) :
    ptySliceInBounds i = true ∧ i ≤ 130 :=
  parsePtyModes_slice_in_bounds bs i h
example (aState : AgentSignState) (hA : Reachable agentCleanSys aState)
    (cState : ChannelLifecycleState) (hC : Reachable channelCleanSys cState) :
    AgentLockRaceInvariant aState.signedWhileLocked aState.doubleLocked ∧
    ChannelLifecycleInvariant cState.callbackOnUnestablished cState.confirmedNonPending cState.failureToreDownEstablished :=
  russh_joint_reachability_safe aState hA cState hC
example (headerBytes : List Nat) (jsonChars : List Char) (hCtl : noCtlHeader headerBytes = true) :
    noCrLfInject headerBytes = true ∧ noRawCrLfChars (escapeJsonChars jsonChars) = true :=
  russh_wire_header_and_json_crlf_hygiene headerBytes jsonChars hCtl

/-! ### Part 3: 12 Historical CVE Reversion Disproofs & Operational TransSys Counterexamples -/

example : ¬ AgentConfirmSafe Historical.H01.buggyAgentConfirmGate := Historical.H01.buggy_not_safe
example : ¬ AgentCommitGateSafe Historical.H02.buggyAgentCommitGate := Historical.H02.buggy_not_safe
example : ¬ AgentLockNoAppendSafe Historical.H02.buggyAgentLockGate := Historical.H02.buggy_lock_not_safe
example : ¬ (∀ s, Reachable Historical.H02.agentRevertedSys s →
    AgentLockRaceInvariant s.signedWhileLocked s.doubleLocked) :=
  Historical.H02.buggy_transsys_not_safe
example : ¬ (∀ s, Reachable Historical.H02.agentRevertedSys s →
    AgentLockRaceInvariant s.signedWhileLocked s.doubleLocked) :=
  Historical.H02.buggy_transsys_lock_not_safe
example : ¬ AgentConstraintDedupSafe Historical.H03.buggyParseConstraintsLen := Historical.H03.buggy_not_safe
example : ¬ AgentLifetimeExpirySafe Historical.H04.buggyAgentKeyAlive := Historical.H04.buggy_not_safe
example : ¬ CipherMacNegotiationSafe Historical.H05.buggySelectMacGate := Historical.H05.buggy_not_safe
example : ¬ CipherPacketProbeFloorSafe Historical.H05.buggyCipherPacketProbeFloor :=
  Historical.H05.buggy_probe_not_safe
example : ¬ PageantFrameCapSafe Historical.H06.buggyPageantFrameAllowed := Historical.H06.buggy_not_safe
example : ¬ PageantMmapReadSafe Historical.H07.buggyPageantMmapReadAllowed := Historical.H07.buggy_not_safe
example : ¬ X25519SharedSecretSafe Historical.H08.buggyX25519SharedSecretValid := Historical.H08.buggy_not_safe
example : ¬ ChannelCallbackEstablishedSafe Historical.H09.buggyIsEstablishedChannel := Historical.H09.buggy_not_safe
example : ¬ (∀ s, Reachable Historical.H09.channelRevertedH09Sys s →
    ChannelLifecycleInvariant s.callbackOnUnestablished s.confirmedNonPending s.failureToreDownEstablished) :=
  Historical.H09.buggy_transsys_not_safe
example : ¬ ChannelMaxPacketPositiveSafe Historical.H10.buggyChannelMaxPacketValid := Historical.H10.buggy_not_safe
example : ¬ PtyModesBoundSafe Historical.H11.buggyParsePtyModes := Historical.H11.buggy_not_safe
example : ¬ ChannelOpenReplyPendingSafe Historical.H12.buggyIsPendingChannelOpen := Historical.H12.buggy_not_safe
example : ¬ (∀ s, Reachable Historical.H12.channelRevertedH12Sys s →
    ChannelLifecycleInvariant s.callbackOnUnestablished s.confirmedNonPending s.failureToreDownEstablished) :=
  Historical.H12.buggy_transsys_confirm_not_safe
example : ¬ (∀ s, Reachable Historical.H12.channelRevertedH12Sys s →
    ChannelLifecycleInvariant s.callbackOnUnestablished s.confirmedNonPending s.failureToreDownEstablished) :=
  Historical.H12.buggy_transsys_failure_not_safe

/-! ### Part 4: Palomar `#guard_msgs` Axiom-Ceiling Pins (49 total: 45 `[]`, 4 `[propext]`) -/

/-- info: 'RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentConfirmGate_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentConfirmGate_safe

/-- info: 'RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentCommitGate_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentCommitGate_safe

/-- info: 'RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentLockGate_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentLockGate_safe

/-- info: 'RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentCleanSys_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentCleanSys_safe

/-- info: 'RusshCodeCert.Proofs.SlotAAgentSignIsolation.parseConstraintsLen_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotAAgentSignIsolation.parseConstraintsLen_safe

/-- info: 'RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentKeyAlive_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentKeyAlive_safe

/-- info: 'RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentKeyAlive_zero_ttl_expired' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentKeyAlive_zero_ttl_expired

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.selectMacGate_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.selectMacGate_safe

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.block_cipher_rejects_mac_none' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.block_cipher_rejects_mac_none

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.cipherPacketProbeFloor_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.cipherPacketProbeFloor_safe

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.pageantFrameAllowed_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.pageantFrameAllowed_safe

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.pageantDecodeBoundedHeader_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.pageantDecodeBoundedHeader_sound

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.pageantDecodeBoundedHeader_roundtrip' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.pageantDecodeBoundedHeader_roundtrip

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.pageantMmapReadAllowed_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.pageantMmapReadAllowed_safe

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.pageantMmapReadU64_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.pageantMmapReadU64_sound

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.pageantMmapSubrangeAllowed_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.pageantMmapSubrangeAllowed_sound

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.x25519SharedSecretValid_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.x25519SharedSecretValid_safe

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.isEstablishedChannel_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.isEstablishedChannel_safe

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.channelMaxPacketValid_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.channelMaxPacketValid_safe

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.parseChannelMaxPacketBE32_roundtrip' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.parseChannelMaxPacketBE32_roundtrip

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.parsePtyModes_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.parsePtyModes_safe

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.parsePtyModes_slice_in_bounds' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.parsePtyModes_slice_in_bounds

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.isPendingChannelOpen_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.isPendingChannelOpen_safe

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.channelCleanSys_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.channelCleanSys_safe

/-- info: 'RusshCodeCert.Proofs.Compositional.russh_all_twelve_tier1_specs_hold' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.Compositional.russh_all_twelve_tier1_specs_hold

/-- info: 'RusshCodeCert.Proofs.Compositional.russh_joint_reachability_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.Compositional.russh_joint_reachability_safe

/-- info: 'RusshCodeCert.Proofs.Compositional.russh_wire_mmap_kex_channel_composition' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.Compositional.russh_wire_mmap_kex_channel_composition

/-- info: 'RusshCodeCert.Proofs.Compositional.russh_agent_lease_dedup_pty_composition' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.Compositional.russh_agent_lease_dedup_pty_composition

/-- info: 'RusshCodeCert.Proofs.Compositional.russh_wire_header_and_json_crlf_hygiene' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.Compositional.russh_wire_header_and_json_crlf_hygiene

/-- info: 'RusshCodeCert.BugInjection.Historical.H01.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H01.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H02.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H02.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H02.buggy_lock_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H02.buggy_lock_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H02.buggy_transsys_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H02.buggy_transsys_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H02.buggy_transsys_lock_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H02.buggy_transsys_lock_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H03.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H03.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H04.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H04.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H05.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H05.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H05.buggy_probe_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H05.buggy_probe_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H06.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H06.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H07.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H07.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H08.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H08.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H09.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H09.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H09.buggy_transsys_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H09.buggy_transsys_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H10.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H10.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H11.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H11.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H12.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H12.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H12.buggy_transsys_confirm_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H12.buggy_transsys_confirm_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H12.buggy_transsys_failure_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H12.buggy_transsys_failure_not_safe

/-- info: 'RusshCodeCert.BugInjection.all_twelve_reversions_disproved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.all_twelve_reversions_disproved

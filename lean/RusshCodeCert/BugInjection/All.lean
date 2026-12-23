/-
  RusshCodeCert.BugInjection.All — Master Re-Export & Joint Non-Vacuity Conjunction (H01-H12)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.BugInjection.Historical.H01.Witness
import RusshCodeCert.BugInjection.Historical.H01.Disproof
import RusshCodeCert.BugInjection.Historical.H01.NonVacuity
import RusshCodeCert.BugInjection.Historical.H02.Witness
import RusshCodeCert.BugInjection.Historical.H02.Disproof
import RusshCodeCert.BugInjection.Historical.H02.NonVacuity
import RusshCodeCert.BugInjection.Historical.H03.Witness
import RusshCodeCert.BugInjection.Historical.H03.Disproof
import RusshCodeCert.BugInjection.Historical.H03.NonVacuity
import RusshCodeCert.BugInjection.Historical.H04.Witness
import RusshCodeCert.BugInjection.Historical.H04.Disproof
import RusshCodeCert.BugInjection.Historical.H04.NonVacuity
import RusshCodeCert.BugInjection.Historical.H05.Witness
import RusshCodeCert.BugInjection.Historical.H05.Disproof
import RusshCodeCert.BugInjection.Historical.H05.NonVacuity
import RusshCodeCert.BugInjection.Historical.H06.Witness
import RusshCodeCert.BugInjection.Historical.H06.Disproof
import RusshCodeCert.BugInjection.Historical.H06.NonVacuity
import RusshCodeCert.BugInjection.Historical.H07.Witness
import RusshCodeCert.BugInjection.Historical.H07.Disproof
import RusshCodeCert.BugInjection.Historical.H07.NonVacuity
import RusshCodeCert.BugInjection.Historical.H08.Witness
import RusshCodeCert.BugInjection.Historical.H08.Disproof
import RusshCodeCert.BugInjection.Historical.H08.NonVacuity
import RusshCodeCert.BugInjection.Historical.H09.Witness
import RusshCodeCert.BugInjection.Historical.H09.Disproof
import RusshCodeCert.BugInjection.Historical.H09.NonVacuity
import RusshCodeCert.BugInjection.Historical.H10.Witness
import RusshCodeCert.BugInjection.Historical.H10.Disproof
import RusshCodeCert.BugInjection.Historical.H10.NonVacuity
import RusshCodeCert.BugInjection.Historical.H11.Witness
import RusshCodeCert.BugInjection.Historical.H11.Disproof
import RusshCodeCert.BugInjection.Historical.H11.NonVacuity
import RusshCodeCert.BugInjection.Historical.H12.Witness
import RusshCodeCert.BugInjection.Historical.H12.Disproof
import RusshCodeCert.BugInjection.Historical.H12.NonVacuity

namespace RusshCodeCert.BugInjection

open RusshCodeCert.Spec

/-- Master conjunction: all 12 historical `Eugeny/russh` bug reversions (H01-H12) provably violate
    their corresponding Tier-1 security specifications. -/
theorem all_twelve_reversions_disproved :
    (¬ AgentConfirmSafe Historical.H01.buggyAgentConfirmGate) ∧
    (¬ AgentCommitGateSafe Historical.H02.buggyAgentCommitGate) ∧
    (¬ AgentLockNoAppendSafe Historical.H02.buggyAgentLockGate) ∧
    (¬ AgentConstraintDedupSafe Historical.H03.buggyParseConstraintsLen) ∧
    (¬ AgentLifetimeExpirySafe Historical.H04.buggyAgentKeyAlive) ∧
    (¬ CipherMacNegotiationSafe Historical.H05.buggySelectMacGate) ∧
    (¬ CipherPacketProbeFloorSafe Historical.H05.buggyCipherPacketProbeFloor) ∧
    (¬ PageantFrameCapSafe Historical.H06.buggyPageantFrameAllowed) ∧
    (¬ PageantMmapReadSafe Historical.H07.buggyPageantMmapReadAllowed) ∧
    (¬ X25519SharedSecretSafe Historical.H08.buggyX25519SharedSecretValid) ∧
    (¬ ChannelCallbackEstablishedSafe Historical.H09.buggyIsEstablishedChannel) ∧
    (¬ ChannelMaxPacketPositiveSafe Historical.H10.buggyChannelMaxPacketValid) ∧
    (¬ PtyModesBoundSafe Historical.H11.buggyParsePtyModes) ∧
    (¬ ChannelOpenReplyPendingSafe Historical.H12.buggyIsPendingChannelOpen) :=
  ⟨Historical.H01.buggy_not_safe,
   Historical.H02.buggy_not_safe,
   Historical.H02.buggy_lock_not_safe,
   Historical.H03.buggy_not_safe,
   Historical.H04.buggy_not_safe,
   Historical.H05.buggy_not_safe,
   Historical.H05.buggy_probe_not_safe,
   Historical.H06.buggy_not_safe,
   Historical.H07.buggy_not_safe,
   Historical.H08.buggy_not_safe,
   Historical.H09.buggy_not_safe,
   Historical.H10.buggy_not_safe,
   Historical.H11.buggy_not_safe,
   Historical.H12.buggy_not_safe⟩

end RusshCodeCert.BugInjection

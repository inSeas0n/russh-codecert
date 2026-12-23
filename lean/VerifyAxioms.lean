/-
  VerifyAxioms — Exhaustive Pure-Init Axiom Audit Across All 152 Project-Owned Public Theorems
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorryAx, 0 native_decide, 0 Classical.choice, 0 Quot.sound).
  Every theorem depends strictly on `<= {propext}` (148 zero-axiom `[]`, 4 `[propext]`).
-/
import RusshCodeCert

/-! ### RusshCodeCert.Proofs.Compositional (5 theorems: 5 `[]`, 0 `[propext]`) -/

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

/-! ### RusshCodeCert.Proofs.SlotAAgentSignIsolation (9 theorems: 9 `[]`, 0 `[propext]`) -/

/-- info: 'RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentConfirmGate_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentConfirmGate_safe

/-- info: 'RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentCommitGate_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentCommitGate_safe

/-- info: 'RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentLockGate_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentLockGate_safe

/-- info: 'RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentCleanSys_inv_preserved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentCleanSys_inv_preserved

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

/-- info: 'RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentKeyAlive_active_lt_expiry' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotAAgentSignIsolation.agentKeyAlive_active_lt_expiry

/-! ### RusshCodeCert.Proofs.SlotBWireKexCipher (13 theorems: 10 `[]`, 3 `[propext]`) -/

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

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.pageantDecodeBoundedHeader_short_none' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.pageantDecodeBoundedHeader_short_none

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.pageantMmapReadAllowed_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.pageantMmapReadAllowed_safe

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.pageantMmapReadU64_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.pageantMmapReadU64_sound

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.pageantMmapSubrangeAllowed_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.pageantMmapSubrangeAllowed_sound

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.pageantMmap_nested_subwindow_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.pageantMmap_nested_subwindow_safe

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.x25519SharedSecretValid_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.x25519SharedSecretValid_safe

/-- info: 'RusshCodeCert.Proofs.SlotBWireKexCipher.isAllZeroBytesBool_mem_zero' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotBWireKexCipher.isAllZeroBytesBool_mem_zero

/-! ### RusshCodeCert.Proofs.SlotCSessionChannelLimits (11 theorems: 10 `[]`, 1 `[propext]`) -/

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.isEstablishedChannel_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.isEstablishedChannel_safe

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.channelMaxPacketValid_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.channelMaxPacketValid_safe

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.parseChannelMaxPacketBE32_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.parseChannelMaxPacketBE32_sound

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.parseChannelMaxPacketBE32_roundtrip' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.parseChannelMaxPacketBE32_roundtrip

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.parseChannelMaxPacketBE32_zero_none' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.parseChannelMaxPacketBE32_zero_none

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.parsePtyModes_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.parsePtyModes_safe

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.parsePtyModes_slice_in_bounds' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.parsePtyModes_slice_in_bounds

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.isPendingChannelOpen_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.isPendingChannelOpen_safe

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.established_pending_disjoint' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.established_pending_disjoint

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.channelCleanSys_inv_preserved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.channelCleanSys_inv_preserved

/-- info: 'RusshCodeCert.Proofs.SlotCSessionChannelLimits.channelCleanSys_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.Proofs.SlotCSessionChannelLimits.channelCleanSys_safe

/-! ### RusshCodeCert.BugInjection (1 theorems: 1 `[]`, 0 `[propext]`) -/

/-- info: 'RusshCodeCert.BugInjection.all_twelve_reversions_disproved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.all_twelve_reversions_disproved

/-! ### RusshCodeCert.BugInjection.Historical (113 theorems: 113 `[]`, 0 `[propext]`) -/

/-- info: 'RusshCodeCert.BugInjection.Historical.H01.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H01.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H01.clean_accepts_confirmed' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H01.clean_accepts_confirmed

/-- info: 'RusshCodeCert.BugInjection.Historical.H01.clean_accepts_unconstrained' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H01.clean_accepts_unconstrained

/-- info: 'RusshCodeCert.BugInjection.Historical.H01.clean_rejects_denied' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H01.clean_rejects_denied

/-- info: 'RusshCodeCert.BugInjection.Historical.H01.clean_rejects_absent' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H01.clean_rejects_absent

/-- info: 'RusshCodeCert.BugInjection.Historical.H01.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H01.spec_satisfiable

/-- info: 'RusshCodeCert.BugInjection.Historical.H01.buggy_bypasses_confirm_denial' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H01.buggy_bypasses_confirm_denial

/-- info: 'RusshCodeCert.BugInjection.Historical.H01.clean_enforces_confirm_denial' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H01.clean_enforces_confirm_denial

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

/-- info: 'RusshCodeCert.BugInjection.Historical.H02.clean_accepts_unlocked_commit' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H02.clean_accepts_unlocked_commit

/-- info: 'RusshCodeCert.BugInjection.Historical.H02.clean_rejects_locked_commit' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H02.clean_rejects_locked_commit

/-- info: 'RusshCodeCert.BugInjection.Historical.H02.clean_accepts_fresh_lock' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H02.clean_accepts_fresh_lock

/-- info: 'RusshCodeCert.BugInjection.Historical.H02.clean_rejects_second_lock' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H02.clean_rejects_second_lock

/-- info: 'RusshCodeCert.BugInjection.Historical.H02.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H02.spec_satisfiable

/-- info: 'RusshCodeCert.BugInjection.Historical.H02.lock_spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H02.lock_spec_satisfiable

/-- info: 'RusshCodeCert.BugInjection.Historical.H02.buggy_signs_while_locked' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H02.buggy_signs_while_locked

/-- info: 'RusshCodeCert.BugInjection.Historical.H02.clean_denies_while_locked' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H02.clean_denies_while_locked

/-- info: 'RusshCodeCert.BugInjection.Historical.H02.buggy_allows_double_lock' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H02.buggy_allows_double_lock

/-- info: 'RusshCodeCert.BugInjection.Historical.H02.clean_denies_double_lock' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H02.clean_denies_double_lock

/-- info: 'RusshCodeCert.BugInjection.Historical.H03.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H03.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H03.clean_accepts_empty' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H03.clean_accepts_empty

/-- info: 'RusshCodeCert.BugInjection.Historical.H03.clean_dedups_confirm_burst' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H03.clean_dedups_confirm_burst

/-- info: 'RusshCodeCert.BugInjection.Historical.H03.clean_accepts_life_and_confirm' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H03.clean_accepts_life_and_confirm

/-- info: 'RusshCodeCert.BugInjection.Historical.H03.clean_rejects_dup_lifetime' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H03.clean_rejects_dup_lifetime

/-- info: 'RusshCodeCert.BugInjection.Historical.H03.clean_rejects_unknown_tag' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H03.clean_rejects_unknown_tag

/-- info: 'RusshCodeCert.BugInjection.Historical.H03.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H03.spec_satisfiable

/-- info: 'RusshCodeCert.BugInjection.Historical.H03.witness_tags_valid' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H03.witness_tags_valid

/-- info: 'RusshCodeCert.BugInjection.Historical.H03.buggy_stores_three' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H03.buggy_stores_three

/-- info: 'RusshCodeCert.BugInjection.Historical.H03.clean_dedups_to_one' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H03.clean_dedups_to_one

/-- info: 'RusshCodeCert.BugInjection.Historical.H04.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H04.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H04.clean_accepts_unconstrained' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H04.clean_accepts_unconstrained

/-- info: 'RusshCodeCert.BugInjection.Historical.H04.clean_accepts_within_ttl' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H04.clean_accepts_within_ttl

/-- info: 'RusshCodeCert.BugInjection.Historical.H04.clean_rejects_at_boundary' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H04.clean_rejects_at_boundary

/-- info: 'RusshCodeCert.BugInjection.Historical.H04.clean_rejects_zero_ttl' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H04.clean_rejects_zero_ttl

/-- info: 'RusshCodeCert.BugInjection.Historical.H04.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H04.spec_satisfiable

/-- info: 'RusshCodeCert.BugInjection.Historical.H04.buggy_keeps_zero_ttl_alive' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H04.buggy_keeps_zero_ttl_alive

/-- info: 'RusshCodeCert.BugInjection.Historical.H04.clean_expires_zero_ttl' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H04.clean_expires_zero_ttl

/-- info: 'RusshCodeCert.BugInjection.Historical.H05.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H05.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H05.buggy_probe_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H05.buggy_probe_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H05.clean_accepts_ctr_with_hmac' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H05.clean_accepts_ctr_with_hmac

/-- info: 'RusshCodeCert.BugInjection.Historical.H05.clean_rejects_ctr_with_none' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H05.clean_rejects_ctr_with_none

/-- info: 'RusshCodeCert.BugInjection.Historical.H05.clean_accepts_aead_with_none' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H05.clean_accepts_aead_with_none

/-- info: 'RusshCodeCert.BugInjection.Historical.H05.clean_accepts_probe_exact' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H05.clean_accepts_probe_exact

/-- info: 'RusshCodeCert.BugInjection.Historical.H05.clean_rejects_probe_short' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H05.clean_rejects_probe_short

/-- info: 'RusshCodeCert.BugInjection.Historical.H05.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H05.spec_satisfiable

/-- info: 'RusshCodeCert.BugInjection.Historical.H05.probe_spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H05.probe_spec_satisfiable

/-- info: 'RusshCodeCert.BugInjection.Historical.H05.buggy_allows_ctr_mac_none' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H05.buggy_allows_ctr_mac_none

/-- info: 'RusshCodeCert.BugInjection.Historical.H05.clean_rejects_ctr_mac_none' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H05.clean_rejects_ctr_mac_none

/-- info: 'RusshCodeCert.BugInjection.Historical.H05.buggy_allows_short_probe_packet' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H05.buggy_allows_short_probe_packet

/-- info: 'RusshCodeCert.BugInjection.Historical.H05.clean_rejects_short_probe_packet' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H05.clean_rejects_short_probe_packet

/-- info: 'RusshCodeCert.BugInjection.Historical.H06.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H06.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H06.clean_accepts_max_payload' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H06.clean_accepts_max_payload

/-- info: 'RusshCodeCert.BugInjection.Historical.H06.clean_accepts_small_payload' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H06.clean_accepts_small_payload

/-- info: 'RusshCodeCert.BugInjection.Historical.H06.clean_rejects_8189' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H06.clean_rejects_8189

/-- info: 'RusshCodeCert.BugInjection.Historical.H06.clean_rejects_u32_wrap' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H06.clean_rejects_u32_wrap

/-- info: 'RusshCodeCert.BugInjection.Historical.H06.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H06.spec_satisfiable

/-- info: 'RusshCodeCert.BugInjection.Historical.H06.witness_exceeds_cap' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H06.witness_exceeds_cap

/-- info: 'RusshCodeCert.BugInjection.Historical.H06.buggy_accepts_oversized_frame' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H06.buggy_accepts_oversized_frame

/-- info: 'RusshCodeCert.BugInjection.Historical.H06.clean_rejects_oversized_frame' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H06.clean_rejects_oversized_frame

/-- info: 'RusshCodeCert.BugInjection.Historical.H07.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H07.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H07.clean_accepts_header_read' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H07.clean_accepts_header_read

/-- info: 'RusshCodeCert.BugInjection.Historical.H07.clean_accepts_exact_end' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H07.clean_accepts_exact_end

/-- info: 'RusshCodeCert.BugInjection.Historical.H07.clean_rejects_one_past_end' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H07.clean_rejects_one_past_end

/-- info: 'RusshCodeCert.BugInjection.Historical.H07.clean_rejects_word_wrap' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H07.clean_rejects_word_wrap

/-- info: 'RusshCodeCert.BugInjection.Historical.H07.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H07.spec_satisfiable

/-- info: 'RusshCodeCert.BugInjection.Historical.H07.buggy_allows_oob_mmap_read' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H07.buggy_allows_oob_mmap_read

/-- info: 'RusshCodeCert.BugInjection.Historical.H07.clean_rejects_oob_mmap_read' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H07.clean_rejects_oob_mmap_read

/-- info: 'RusshCodeCert.BugInjection.Historical.H08.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H08.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H08.clean_accepts_nonzero32' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H08.clean_accepts_nonzero32

/-- info: 'RusshCodeCert.BugInjection.Historical.H08.clean_rejects_zero32' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H08.clean_rejects_zero32

/-- info: 'RusshCodeCert.BugInjection.Historical.H08.clean_rejects_short' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H08.clean_rejects_short

/-- info: 'RusshCodeCert.BugInjection.Historical.H08.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H08.spec_satisfiable

/-- info: 'RusshCodeCert.BugInjection.Historical.H08.witness_is_all_zero' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H08.witness_is_all_zero

/-- info: 'RusshCodeCert.BugInjection.Historical.H08.buggy_accepts_all_zero' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H08.buggy_accepts_all_zero

/-- info: 'RusshCodeCert.BugInjection.Historical.H08.clean_rejects_all_zero' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H08.clean_rejects_all_zero

/-- info: 'RusshCodeCert.BugInjection.Historical.H09.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H09.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H09.buggy_transsys_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H09.buggy_transsys_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H09.clean_accepts_established' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H09.clean_accepts_established

/-- info: 'RusshCodeCert.BugInjection.Historical.H09.clean_rejects_pending' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H09.clean_rejects_pending

/-- info: 'RusshCodeCert.BugInjection.Historical.H09.clean_rejects_unknown' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H09.clean_rejects_unknown

/-- info: 'RusshCodeCert.BugInjection.Historical.H09.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H09.spec_satisfiable

/-- info: 'RusshCodeCert.BugInjection.Historical.H09.buggy_dispatches_unconfirmed' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H09.buggy_dispatches_unconfirmed

/-- info: 'RusshCodeCert.BugInjection.Historical.H09.clean_blocks_unconfirmed' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H09.clean_blocks_unconfirmed

/-- info: 'RusshCodeCert.BugInjection.Historical.H10.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H10.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H10.clean_rejects_zero' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H10.clean_rejects_zero

/-- info: 'RusshCodeCert.BugInjection.Historical.H10.clean_accepts_one' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H10.clean_accepts_one

/-- info: 'RusshCodeCert.BugInjection.Historical.H10.clean_accepts_32768' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H10.clean_accepts_32768

/-- info: 'RusshCodeCert.BugInjection.Historical.H10.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H10.spec_satisfiable

/-- info: 'RusshCodeCert.BugInjection.Historical.H10.buggy_accepts_zero_max_packet' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H10.buggy_accepts_zero_max_packet

/-- info: 'RusshCodeCert.BugInjection.Historical.H10.clean_rejects_zero_max_packet' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H10.clean_rejects_zero_max_packet

/-- info: 'RusshCodeCert.BugInjection.Historical.H11.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H11.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H11.clean_accepts_zero_modes' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H11.clean_accepts_zero_modes

/-- info: 'RusshCodeCert.BugInjection.Historical.H11.clean_accepts_130_modes' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H11.clean_accepts_130_modes

/-- info: 'RusshCodeCert.BugInjection.Historical.H11.clean_rejects_131_modes' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H11.clean_rejects_131_modes

/-- info: 'RusshCodeCert.BugInjection.Historical.H11.clean_rejects_trailing_after_end' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H11.clean_rejects_trailing_after_end

/-- info: 'RusshCodeCert.BugInjection.Historical.H11.clean_rejects_truncated' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H11.clean_rejects_truncated

/-- info: 'RusshCodeCert.BugInjection.Historical.H11.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H11.spec_satisfiable

/-- info: 'RusshCodeCert.BugInjection.Historical.H11.buggyParsePtyModesAux_mkRecords' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H11.buggyParsePtyModesAux_mkRecords

/-- info: 'RusshCodeCert.BugInjection.Historical.H11.parsePtyModesAux_mkRecords_le' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H11.parsePtyModesAux_mkRecords_le

/-- info: 'RusshCodeCert.BugInjection.Historical.H11.parsePtyModesAux_mkRecords_gt' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H11.parsePtyModesAux_mkRecords_gt

/-- info: 'RusshCodeCert.BugInjection.Historical.H11.buggy_returns_131' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H11.buggy_returns_131

/-- info: 'RusshCodeCert.BugInjection.Historical.H11.clean_rejects_131' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H11.clean_rejects_131

/-- info: 'RusshCodeCert.BugInjection.Historical.H12.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H12.buggy_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H12.buggy_transsys_confirm_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H12.buggy_transsys_confirm_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H12.buggy_transsys_failure_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H12.buggy_transsys_failure_not_safe

/-- info: 'RusshCodeCert.BugInjection.Historical.H12.clean_accepts_pending' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H12.clean_accepts_pending

/-- info: 'RusshCodeCert.BugInjection.Historical.H12.clean_rejects_established' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H12.clean_rejects_established

/-- info: 'RusshCodeCert.BugInjection.Historical.H12.clean_rejects_unknown' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H12.clean_rejects_unknown

/-- info: 'RusshCodeCert.BugInjection.Historical.H12.spec_satisfiable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H12.spec_satisfiable

/-- info: 'RusshCodeCert.BugInjection.Historical.H12.buggy_accepts_confirmed_reply' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H12.buggy_accepts_confirmed_reply

/-- info: 'RusshCodeCert.BugInjection.Historical.H12.clean_rejects_confirmed_reply' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms RusshCodeCert.BugInjection.Historical.H12.clean_rejects_confirmed_reply

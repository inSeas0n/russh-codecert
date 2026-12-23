/-
  RusshCodeCert.BugInjection.Historical.H05.Disproof — Reverted H05 Violates Tier-1 Specs (Both Hunks)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SecuritySpec
import RusshCodeCert.BugInjection.Historical.H05.Witness

namespace RusshCodeCert.BugInjection.Historical.H05

open RusshCodeCert.Spec

theorem buggy_not_safe : ¬ CipherMacNegotiationSafe buggySelectMacGate := by
  intro hSafe
  have hReject := (hSafe true true true).1 rfl (Or.inr rfl)
  rw [buggy_allows_ctr_mac_none] at hReject
  exact Bool.noConfusion hReject

theorem buggy_probe_not_safe : ¬ CipherPacketProbeFloorSafe buggyCipherPacketProbeFloor := by
  intro hSafe
  have hReject := (hSafe 4 0 16).1 (by decide)
  rw [buggy_allows_short_probe_packet] at hReject
  exact Bool.noConfusion hReject

end RusshCodeCert.BugInjection.Historical.H05

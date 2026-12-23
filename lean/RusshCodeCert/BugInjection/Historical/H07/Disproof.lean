/-
  RusshCodeCert.BugInjection.Historical.H07.Disproof — Reverted H07 Violates Tier-1 Spec
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SecuritySpec
import RusshCodeCert.BugInjection.Historical.H07.Witness

namespace RusshCodeCert.BugInjection.Historical.H07

open RusshCodeCert.Spec

theorem buggy_not_safe : ¬ PageantMmapReadSafe buggyPageantMmapReadAllowed := by
  intro hSafe
  have hReject := (hSafe 4 8189 8192 18446744073709551615).1 (Or.inr (by decide))
  rw [buggy_allows_oob_mmap_read] at hReject
  exact Bool.noConfusion hReject

end RusshCodeCert.BugInjection.Historical.H07

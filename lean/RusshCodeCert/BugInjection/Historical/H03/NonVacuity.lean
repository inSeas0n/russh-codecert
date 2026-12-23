/-
  RusshCodeCert.BugInjection.Historical.H03.NonVacuity — Clean Model Non-Vacuity (CVE-2026-116696)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Proofs.SlotAAgentSignIsolation

namespace RusshCodeCert.BugInjection.Historical.H03

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotAAgentSignIsolation
open RusshCodeCert.Proofs.SlotAAgentSignIsolation

theorem clean_accepts_empty : parseConstraintsLen [] = some 0 := rfl
theorem clean_dedups_confirm_burst : parseConstraintsLen [2, 2, 2, 2] = some 1 := rfl
theorem clean_accepts_life_and_confirm : parseConstraintsLen [1, 2, 2] = some 2 := rfl
theorem clean_rejects_dup_lifetime : parseConstraintsLen [1, 1] = none := rfl
theorem clean_rejects_unknown_tag : parseConstraintsLen [99] = none := rfl

theorem spec_satisfiable : ∃ fn, AgentConstraintDedupSafe fn :=
  ⟨parseConstraintsLen, parseConstraintsLen_safe⟩

end RusshCodeCert.BugInjection.Historical.H03

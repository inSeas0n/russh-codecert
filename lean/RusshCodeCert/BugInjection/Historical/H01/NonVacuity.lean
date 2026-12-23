/-
  RusshCodeCert.BugInjection.Historical.H01.NonVacuity — Clean Model Non-Vacuity (CVE-2026-116794)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Proofs.SlotAAgentSignIsolation

namespace RusshCodeCert.BugInjection.Historical.H01

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotAAgentSignIsolation
open RusshCodeCert.Proofs.SlotAAgentSignIsolation

theorem clean_accepts_confirmed : agentConfirmGate true true true = true := rfl
theorem clean_accepts_unconstrained : agentConfirmGate true false false = true := rfl
theorem clean_rejects_denied : agentConfirmGate true true false = false := rfl
theorem clean_rejects_absent : agentConfirmGate false false true = false := rfl

theorem spec_satisfiable : ∃ fn, AgentConfirmSafe fn :=
  ⟨agentConfirmGate, agentConfirmGate_safe⟩

end RusshCodeCert.BugInjection.Historical.H01

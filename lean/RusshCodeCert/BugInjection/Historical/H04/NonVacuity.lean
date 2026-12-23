/-
  RusshCodeCert.BugInjection.Historical.H04.NonVacuity — Clean Model Non-Vacuity (R04, fix `753d239f57`)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Proofs.SlotAAgentSignIsolation

namespace RusshCodeCert.BugInjection.Historical.H04

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotAAgentSignIsolation
open RusshCodeCert.Proofs.SlotAAgentSignIsolation

theorem clean_accepts_unconstrained : agentKeyAlive false 100 0 999 = true := rfl
theorem clean_accepts_within_ttl : agentKeyAlive true 100 3600 150 = true := rfl
theorem clean_rejects_at_boundary : agentKeyAlive true 100 60 160 = false := rfl
theorem clean_rejects_zero_ttl : agentKeyAlive true 100 0 100 = false := rfl

theorem spec_satisfiable : ∃ fn, AgentLifetimeExpirySafe fn :=
  ⟨agentKeyAlive, agentKeyAlive_safe⟩

end RusshCodeCert.BugInjection.Historical.H04

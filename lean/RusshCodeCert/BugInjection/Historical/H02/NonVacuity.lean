/-
  RusshCodeCert.BugInjection.Historical.H02.NonVacuity — Clean Model Non-Vacuity (CVE-2026-128088)
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Proofs.SlotAAgentSignIsolation

namespace RusshCodeCert.BugInjection.Historical.H02

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotAAgentSignIsolation
open RusshCodeCert.Proofs.SlotAAgentSignIsolation

theorem clean_accepts_unlocked_commit : agentCommitGate true false true true = true := rfl
theorem clean_rejects_locked_commit : agentCommitGate true true true true = false := rfl
theorem clean_accepts_fresh_lock : agentLockGate false false = true := rfl
theorem clean_rejects_second_lock : agentLockGate true false = false := rfl

theorem spec_satisfiable : ∃ fn, AgentCommitGateSafe fn :=
  ⟨agentCommitGate, agentCommitGate_safe⟩

theorem lock_spec_satisfiable : ∃ fn, AgentLockNoAppendSafe fn :=
  ⟨agentLockGate, agentLockGate_safe⟩

end RusshCodeCert.BugInjection.Historical.H02

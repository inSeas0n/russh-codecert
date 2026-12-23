/-
  RusshCodeCert.BugInjection.Historical.H02.Disproof — Reverted H02 Violates Tier-1 Specs & TransSys
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SecuritySpec
import RusshCodeCert.BugInjection.Historical.H02.Witness

namespace RusshCodeCert.BugInjection.Historical.H02

open ConstellationCore.Protocol
open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotAAgentSignIsolation

theorem buggy_not_safe : ¬ AgentCommitGateSafe buggyAgentCommitGate := by
  intro hSafe
  have hDeny := (hSafe true true true true).1 (Or.inr (Or.inl rfl))
  rw [buggy_signs_while_locked] at hDeny
  exact Bool.noConfusion hDeny

theorem buggy_lock_not_safe : ¬ AgentLockNoAppendSafe buggyAgentLockGate := by
  intro hSafe
  have hDeny := (hSafe true false).1 (Or.inl rfl)
  rw [buggy_allows_double_lock] at hDeny
  exact Bool.noConfusion hDeny

theorem buggy_transsys_not_safe :
    ¬ (∀ s, Reachable agentRevertedSys s →
        AgentLockRaceInvariant s.signedWhileLocked s.doubleLocked) := by
  intro hAll
  have h0 : Reachable agentRevertedSys initAgentState :=
    Reachable.init ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  have h1 := Reachable.step h0 (AgentRevertedStep.startConfirm initAgentState rfl rfl)
  have h2 := Reachable.step h1 (AgentRevertedStep.concurrentLockReverted _ false)
  have h3 := Reachable.step h2 (AgentRevertedStep.finishConfirm _ true rfl)
  have h4 := Reachable.step h3 (AgentRevertedStep.commitSignReverted _ rfl)
  have hInv := hAll _ h4
  exact Bool.noConfusion hInv.1

theorem buggy_transsys_lock_not_safe :
    ¬ (∀ s, Reachable agentRevertedSys s →
        AgentLockRaceInvariant s.signedWhileLocked s.doubleLocked) := by
  intro hAll
  have h0 : Reachable agentRevertedSys initAgentState :=
    Reachable.init ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  have h1 := Reachable.step h0 (AgentRevertedStep.concurrentLockReverted initAgentState false)
  have h2 := Reachable.step h1 (AgentRevertedStep.concurrentLockReverted _ false)
  have hInv := hAll _ h2
  exact Bool.noConfusion hInv.2

end RusshCodeCert.BugInjection.Historical.H02

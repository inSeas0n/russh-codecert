/-
  RusshCodeCert.BugInjection.Historical.H02.Witness — Reverted H02 (CVE-2026-128088)
  Models `russh/src/keys/agent/server.rs` async `try_sign` lock race + `Connection::lock` double-append.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SlotAAgentSignIsolation

namespace RusshCodeCert.BugInjection.Historical.H02

open ConstellationCore.Protocol
open RusshCodeCert.Spec.SlotAAgentSignIsolation

/-- Reverted `try_sign` commit gate: omits post-await lock re-check when unconstrained `confirm_request` awaited. -/
def buggyAgentCommitGate (confirmOk _locked keyPresent keyAlive : Bool) : Bool :=
  confirmOk && keyPresent && keyAlive

/-- Reverted `Connection::lock` gate: omits `!lock.is_empty()`, appending a second lock password. -/
def buggyAgentLockGate (_alreadyLocked passwordEmpty : Bool) : Bool :=
  !passwordEmpty

/-- Operational reverted transition relation where `commitSign` omits the post-await lock check
    and `concurrentLock` allows double-locking. -/
inductive AgentRevertedStep : AgentSignState → AgentSignState → Prop where
  | startConfirm (s : AgentSignState) (hUnlocked : s.locked = false) (hPresent : s.keyPresent = true) :
      AgentRevertedStep s { s with awaitingConfirm := true, confirmGranted := false }
  | finishConfirm (s : AgentSignState) (ok : Bool) (hWait : s.awaitingConfirm = true) :
      AgentRevertedStep s { s with awaitingConfirm := false, confirmGranted := ok }
  | concurrentLockReverted (s : AgentSignState) (pwEmpty : Bool) :
      AgentRevertedStep s
        (if buggyAgentLockGate s.locked pwEmpty then
          { s with locked := true, doubleLocked := s.doubleLocked || s.locked }
        else
          s)
  | commitSignReverted (s : AgentSignState) (hNotAwait : s.awaitingConfirm = false) :
      AgentRevertedStep s
        (if buggyAgentCommitGate s.confirmGranted s.locked s.keyPresent s.keyAlive then
          { s with
            confirmGranted := false,
            signedWhileLocked := s.signedWhileLocked || s.locked }
        else
          { s with confirmGranted := false })

def agentRevertedSys : TransSys AgentSignState where
  init := agentCleanSys.init
  step := AgentRevertedStep

def initAgentState : AgentSignState :=
  { locked := false, keyPresent := true, keyAlive := true,
    awaitingConfirm := false, confirmGranted := false,
    signedWhileLocked := false, doubleLocked := false }

theorem buggy_signs_while_locked :
    buggyAgentCommitGate true true true true = true := rfl

theorem clean_denies_while_locked :
    agentCommitGate true true true true = false := rfl

theorem buggy_allows_double_lock :
    buggyAgentLockGate true false = true := rfl

theorem clean_denies_double_lock :
    agentLockGate true false = false := rfl

end RusshCodeCert.BugInjection.Historical.H02

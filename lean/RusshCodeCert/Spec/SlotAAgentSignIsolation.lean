/-
  RusshCodeCert.Spec.SlotAAgentSignIsolation — Tier-2 Executable Models (Slot A: H01-H04)
  Target file: `russh/src/keys/agent/server.rs` (`Eugeny/russh v0.67.1`)
  Consumes `ConstellationCore.Protocol`, `ConstellationCore.Consensus`, `ConstellationCore.CertComb`.
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import Vendor.ConstellationCoreSingle
import RusshCodeCert.Spec.SecuritySpec

namespace RusshCodeCert.Spec.SlotAAgentSignIsolation

open ConstellationCore.Protocol
open ConstellationCore.Consensus
open ConstellationCore.CertComb

/-- Constraint tag constants matching `russh/src/keys/agent/msg.rs`. -/
def tagConstrainLifetime : Nat := 1
def tagConstrainConfirm : Nat := 2

/-- H01 (`CVE-2026-116794`, fix `62db6e7def`): `try_sign` confirmation gate.
    When `needsConfirm` is true, invokes `Agent::confirm` and denies if `!ok`. -/
def agentConfirmGate (keyPresent needsConfirm confirmOk : Bool) : Bool :=
  if keyPresent then
    if needsConfirm then confirmOk else true
  else
    false

/-- H02a (`CVE-2026-128088`, fix `763171795c`): synchronous post-await commit gate in
    `try_sign` (`self.keys.purge_expired(); if locked || !present { return Ok((agent, false)) }`). -/
def agentCommitGate (confirmOk locked keyPresent keyAlive : Bool) : Bool :=
  confirmOk && (!locked) && keyPresent && keyAlive

/-- H02b (`CVE-2026-128088`, fix `763171795c`): `Connection::lock` double-lock & empty-password guard
    (`if !lock.is_empty() || password.is_empty() { return Err(Error::AgentFailure); }`). -/
def agentLockGate (alreadyLocked passwordEmpty : Bool) : Bool :=
  (!alreadyLocked) && (!passwordEmpty)

/-- H02c: Operational state machine modeling concurrent async `confirm_request`/`confirm` awaits
    interleaved with `LOCK`, `REMOVE_IDENTITY`, and key expiry ticks (`ConstellationCore.Protocol.TransSys`). -/
structure AgentSignState where
  locked : Bool
  keyPresent : Bool
  keyAlive : Bool
  awaitingConfirm : Bool
  confirmGranted : Bool
  signedWhileLocked : Bool
  doubleLocked : Bool
  deriving DecidableEq, Repr

/-- Clean operational step relation for `russh/src/keys/agent/server.rs` `Connection`. -/
inductive AgentCleanStep : AgentSignState → AgentSignState → Prop where
  | startConfirm (s : AgentSignState) (hUnlocked : s.locked = false) (hPresent : s.keyPresent = true) :
      AgentCleanStep s { s with awaitingConfirm := true, confirmGranted := false }
  | finishConfirm (s : AgentSignState) (ok : Bool) (hWait : s.awaitingConfirm = true) :
      AgentCleanStep s { s with awaitingConfirm := false, confirmGranted := ok }
  | concurrentLock (s : AgentSignState) (pwEmpty : Bool) :
      AgentCleanStep s
        (if agentLockGate s.locked pwEmpty then
          { s with locked := true, doubleLocked := s.doubleLocked || s.locked }
        else
          s)
  | concurrentRemove (s : AgentSignState) :
      AgentCleanStep s { s with keyPresent := false }
  | concurrentExpire (s : AgentSignState) :
      AgentCleanStep s { s with keyAlive := false }
  | commitSign (s : AgentSignState) (hNotAwait : s.awaitingConfirm = false) :
      AgentCleanStep s
        (if agentCommitGate s.confirmGranted s.locked s.keyPresent s.keyAlive then
          { s with
            confirmGranted := false,
            signedWhileLocked := s.signedWhileLocked || s.locked }
        else
          { s with confirmGranted := false })

/-- Clean agent `TransSys` anchored at initial unlocked state with an active key. -/
def agentCleanSys : TransSys AgentSignState where
  init s :=
    s.locked = false ∧
    s.keyPresent = true ∧
    s.keyAlive = true ∧
    s.awaitingConfirm = false ∧
    s.confirmGranted = false ∧
    s.signedWhileLocked = false ∧
    s.doubleLocked = false
  step := AgentCleanStep

/-- H03 (`CVE-2026-116696`, fix `23aa5d28fe`): list membership helper without `List.decidableMem`. -/
def containsNat (target : Nat) : List Nat → Bool
  | [] => false
  | x :: xs => decide (x = target) || containsNat target xs

/-- H03: explicit deduplicating constraint accumulator matching `add_key` (`server.rs:312-327`).
    - `CONSTRAIN_LIFETIME (1)`: rejects if `seenLife = true`, else appends `1`.
    - `CONSTRAIN_CONFIRM (2)`: appends `2` only if `!acc.contains(2)`.
    - Any other tag: returns `none`. -/
def parseConstraintsAux (seenLife : Bool) (acc : List Nat) : List Nat → Option (List Nat)
  | [] => some acc
  | b :: rest =>
    if decide (b = tagConstrainLifetime) then
      if seenLife then none
      else parseConstraintsAux true (tagConstrainLifetime :: acc) rest
    else if decide (b = tagConstrainConfirm) then
      if containsNat tagConstrainConfirm acc then
        parseConstraintsAux seenLife acc rest
      else
        parseConstraintsAux seenLife (tagConstrainConfirm :: acc) rest
    else
      none

/-- H03: deduplicated constraint list produced by `add_key`. -/
def parseConstraints (tags : List Nat) : Option (List Nat) :=
  parseConstraintsAux false [] tags

/-- H03: stored constraint vector length (`<= 2` on every valid stream). -/
def parseConstraintsLen (tags : List Nat) : Option Nat :=
  match parseConstraints tags with
  | none => none
  | some cs => some cs.length

/-- H04 (`R04`, fix `753d239f57`): key lifetime/expiry check directly consuming
    `ConstellationCore.Consensus.LeaseState` and `leaseActive`.
    Matches `KeyStore::purge_expired`: `expiry.is_none_or(|expiry| expiry > now)`. -/
def agentKeyLease (grantTick ttl : Nat) : LeaseState :=
  { grantTick := grantTick, ttl := ttl, revoked := false }

def agentKeyAlive (hasExpiry : Bool) (grantTick ttl nowTick : Nat) : Bool :=
  if hasExpiry then
    leaseActive (agentKeyLease grantTick ttl) nowTick
  else
    true

end RusshCodeCert.Spec.SlotAAgentSignIsolation

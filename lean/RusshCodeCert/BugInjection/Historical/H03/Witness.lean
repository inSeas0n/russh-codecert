/-
  RusshCodeCert.BugInjection.Historical.H03.Witness — Reverted H03 (CVE-2026-116696)
  Models `russh/src/keys/agent/server.rs` `add_key` pushing duplicate `Constraint::Confirm` unboundedly.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SlotAAgentSignIsolation

namespace RusshCodeCert.BugInjection.Historical.H03

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotAAgentSignIsolation

/-- Reverted `add_key` loop: omits `!c.contains(&Constraint::Confirm)` deduplication. -/
def buggyParseConstraintsAux (seenLife : Bool) (acc : List Nat) : List Nat → Option (List Nat)
  | [] => some acc
  | b :: rest =>
    if decide (b = tagConstrainLifetime) then
      if seenLife then none
      else buggyParseConstraintsAux true (tagConstrainLifetime :: acc) rest
    else if decide (b = tagConstrainConfirm) then
      buggyParseConstraintsAux seenLife (tagConstrainConfirm :: acc) rest
    else
      none

def buggyParseConstraintsLen (tags : List Nat) : Option Nat :=
  match buggyParseConstraintsAux false [] tags with
  | none => none
  | some cs => some cs.length

/-- Three consecutive `CONSTRAIN_CONFIRM (2)` tags (`valid`, expected dedup cardinality = 1). -/
def witnessDupConfirmTags : List Nat := [2, 2, 2]

theorem witness_tags_valid : validConstraintTags false witnessDupConfirmTags :=
  Or.inr ⟨rfl, Or.inr ⟨rfl, Or.inr ⟨rfl, trivial⟩⟩⟩

theorem buggy_stores_three :
    buggyParseConstraintsLen witnessDupConfirmTags = some 3 := rfl

theorem clean_dedups_to_one :
    parseConstraintsLen witnessDupConfirmTags = some 1 := rfl

end RusshCodeCert.BugInjection.Historical.H03

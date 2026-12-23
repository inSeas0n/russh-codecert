/-
  RusshCodeCert.BugInjection.Historical.H11.Witness — Reverted H11 (CVE-2026-73489)
  Models `russh/src/server/encrypted.rs` `pty-req` loop incrementing `i += 1` past `130`
  without returning `Err(Error::Inconsistent)`, causing `&modes[0..i]` slice-OOB panic.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SlotCSessionChannelLimits

namespace RusshCodeCert.BugInjection.Historical.H11

open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotCSessionChannelLimits

/-- Reverted `pty-req` mode decoder: continues incrementing `count` past `130` without returning `none`. -/
def buggyParsePtyModesAux (count : Nat) : List Nat → Option Nat
  | [] => some count
  | b0 :: rest =>
    if decide (b0 = 0) then
      match rest with
      | [] => some count
      | _ :: _ => none
    else
      match rest with
      | [] => none
      | _ :: r1 =>
        match r1 with
        | [] => none
        | _ :: r2 =>
          match r2 with
          | [] => none
          | _ :: r3 =>
            match r3 with
            | [] => none
            | _ :: tail => buggyParsePtyModesAux (count + 1) tail

def buggyParsePtyModes (bs : List Nat) : Option Nat :=
  buggyParsePtyModesAux 0 bs

/-- Construct `k` valid 5-byte `(opcode=1, arg=0)` records followed by `TTY_OP_END (0)`. -/
def mkPtyRecords : Nat → List Nat
  | 0 => [0]
  | n + 1 => 1 :: 0 :: 0 :: 0 :: 0 :: mkPtyRecords n

/-- 131 terminal-mode records (`> 130` capacity of `modes = [(TTY_OP_END, 0); 130]`). -/
def witness131PtyModes : List Nat :=
  mkPtyRecords 131

theorem buggyParsePtyModesAux_mkRecords :
    ∀ (n count : Nat), buggyParsePtyModesAux count (mkPtyRecords n) = some (count + n)
  | 0, count => rfl
  | n + 1, count => by
    change buggyParsePtyModesAux (count + 1) (mkPtyRecords n) = some (count + (n + 1))
    rw [buggyParsePtyModesAux_mkRecords n (count + 1), Nat.add_assoc, Nat.add_comm 1 n]

theorem parsePtyModesAux_mkRecords_le :
    ∀ (n count : Nat), count + n ≤ 130 → parsePtyModesAux count (mkPtyRecords n) = some (count + n)
  | 0, count, hLe => by
    have hLe0 : count ≤ 130 := hLe
    change (if decide (count ≤ 130) then some count else none) = some count
    rw [decide_eq_true hLe0]
    rfl
  | n + 1, count, hLe => by
    have hLt : count < 130 :=
      Nat.lt_of_lt_of_le (Nat.lt_of_lt_of_le (Nat.lt_succ_self count) (Nat.le_add_right (count + 1) n))
        (by rw [Nat.add_assoc, Nat.add_comm 1 n]; exact hLe)
    change (if decide (count < ptyMaxModes) then parsePtyModesAux (count + 1) (mkPtyRecords n) else none) =
      some (count + (n + 1))
    unfold ptyMaxModes
    rw [decide_eq_true hLt]
    have hLe' : (count + 1) + n ≤ 130 := by
      rw [Nat.add_assoc, Nat.add_comm 1 n]
      exact hLe
    rw [parsePtyModesAux_mkRecords_le n (count + 1) hLe', Nat.add_assoc, Nat.add_comm 1 n]
    rfl

theorem parsePtyModesAux_mkRecords_gt :
    ∀ (n count : Nat), 130 < count + n → parsePtyModesAux count (mkPtyRecords n) = none
  | 0, count, hGt => by
    have hGt0 : 130 < count := hGt
    change (if decide (count ≤ 130) then some count else none) = none
    rw [decide_eq_false (Nat.not_le_of_gt hGt0)]
    rfl
  | n + 1, count, hGt => by
    change (if decide (count < ptyMaxModes) then parsePtyModesAux (count + 1) (mkPtyRecords n) else none) = none
    unfold ptyMaxModes
    cases hLt : decide (count < 130) with
    | false => rfl
    | true =>
      have hGt' : 130 < (count + 1) + n := by
        rw [Nat.add_assoc, Nat.add_comm 1 n]
        exact hGt
      exact parsePtyModesAux_mkRecords_gt n (count + 1) hGt'

theorem buggy_returns_131 :
    buggyParsePtyModes witness131PtyModes = some 131 :=
  buggyParsePtyModesAux_mkRecords 131 0

theorem clean_rejects_131 :
    parsePtyModes witness131PtyModes = none :=
  parsePtyModesAux_mkRecords_gt 131 0 (by decide)

end RusshCodeCert.BugInjection.Historical.H11

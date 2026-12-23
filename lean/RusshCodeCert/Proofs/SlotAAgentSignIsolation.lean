/-
  RusshCodeCert.Proofs.SlotAAgentSignIsolation — Universal Soundness Proofs (Slot A: H01-H04)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import RusshCodeCert.Spec.SlotAAgentSignIsolation

namespace RusshCodeCert.Proofs.SlotAAgentSignIsolation

open ConstellationCore.Protocol
open ConstellationCore.Consensus
open ConstellationCore.CertComb
open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotAAgentSignIsolation

/-- H01 (`CVE-2026-116794`): `agentConfirmGate` satisfies Tier-1 `AgentConfirmSafe`. -/
theorem agentConfirmGate_safe : AgentConfirmSafe agentConfirmGate := by
  intro keyPresent needsConfirm confirmOk
  cases keyPresent <;> cases needsConfirm <;> cases confirmOk
  · exact ⟨fun _ => rfl, fun h _ => Bool.noConfusion h⟩
  · exact ⟨fun _ => rfl, fun h _ => Bool.noConfusion h⟩
  · exact ⟨fun _ => rfl, fun h _ => Bool.noConfusion h⟩
  · exact ⟨fun _ => rfl, fun h _ => Bool.noConfusion h⟩
  · exact ⟨fun h => by
      cases h with
      | inl h1 => exact Bool.noConfusion h1
      | inr h2 => exact Bool.noConfusion h2.1,
      fun _ _ => rfl⟩
  · exact ⟨fun h => by
      cases h with
      | inl h1 => exact Bool.noConfusion h1
      | inr h2 => exact Bool.noConfusion h2.1,
      fun _ _ => rfl⟩
  · exact ⟨fun _ => rfl, fun _ h => by
      cases h with
      | inl h1 => exact Bool.noConfusion h1
      | inr h2 => exact Bool.noConfusion h2⟩
  · exact ⟨fun h => by
      cases h with
      | inl h1 => exact Bool.noConfusion h1
      | inr h2 => exact Bool.noConfusion h2.2,
      fun _ _ => rfl⟩

/-- H02a (`CVE-2026-128088`): synchronous commit gate satisfies `AgentCommitGateSafe`. -/
theorem agentCommitGate_safe : AgentCommitGateSafe agentCommitGate := by
  intro confirmOk locked keyPresent keyAlive
  refine ⟨?_, rfl⟩
  intro hBad
  cases confirmOk <;> cases locked <;> cases keyPresent <;> cases keyAlive
  all_goals first
    | rfl
    | (cases hBad with
       | inl h => exact Bool.noConfusion h
       | inr h =>
         cases h with
         | inl h => exact Bool.noConfusion h
         | inr h =>
           cases h with
           | inl h => exact Bool.noConfusion h
           | inr h => exact Bool.noConfusion h)

/-- H02b (`CVE-2026-128088`): `Connection::lock` satisfies `AgentLockNoAppendSafe`. -/
theorem agentLockGate_safe : AgentLockNoAppendSafe agentLockGate := by
  intro alreadyLocked passwordEmpty
  refine ⟨?_, rfl⟩
  intro hBad
  cases alreadyLocked <;> cases passwordEmpty
  · cases hBad with
    | inl h => exact Bool.noConfusion h
    | inr h => exact Bool.noConfusion h
  · rfl
  · rfl
  · rfl

/-- H02c: `AgentLockRaceInvariant` is inductively preserved by `agentCleanSys`. -/
theorem agentCleanSys_inv_preserved :
    InvPreserved agentCleanSys (fun s => AgentLockRaceInvariant s.signedWhileLocked s.doubleLocked) := by
  refine ⟨fun _ hInit => ⟨hInit.2.2.2.2.2.1, hInit.2.2.2.2.2.2⟩, ?_⟩
  intro s s' hInv hStep
  cases hStep with
  | startConfirm _ _ => exact hInv
  | finishConfirm _ _ => exact hInv
  | concurrentLock pwEmpty =>
    dsimp [agentLockGate]
    cases hl : s.locked <;> cases pwEmpty
    · dsimp [AgentLockRaceInvariant] at hInv ⊢
      rw [hInv.1, hInv.2]
      exact ⟨rfl, rfl⟩
    · exact hInv
    · exact hInv
    · exact hInv
  | concurrentRemove => exact hInv
  | concurrentExpire => exact hInv
  | commitSign _ =>
    dsimp [agentCommitGate]
    cases hl : s.locked with
    | false =>
      cases hcg : s.confirmGranted <;> cases hkp : s.keyPresent <;> cases hka : s.keyAlive
      all_goals
        dsimp [AgentLockRaceInvariant] at hInv ⊢
        rw [hInv.1, hInv.2]
        exact ⟨rfl, rfl⟩
    | true =>
      cases hcg : s.confirmGranted <;> cases hkp : s.keyPresent <;> cases hka : s.keyAlive
      all_goals exact hInv

/-- H02c: Every reachable state in `agentCleanSys` satisfies `AgentLockRaceInvariant`
    (via `ConstellationCore.Protocol.inv_holds_all_reachable`). -/
theorem agentCleanSys_safe :
    ∀ s, Reachable agentCleanSys s →
      AgentLockRaceInvariant s.signedWhileLocked s.doubleLocked :=
  inv_holds_all_reachable agentCleanSys
    (fun s => AgentLockRaceInvariant s.signedWhileLocked s.doubleLocked)
    agentCleanSys_inv_preserved

private theorem containsNat_cons_other (target x : Nat) (xs : List Nat) (hne : x ≠ target) :
    containsNat target (x :: xs) = containsNat target xs := by
  change (decide (x = target) || containsNat target xs) = containsNat target xs
  rw [decide_eq_false hne]
  rfl

private theorem containsNat_cons_self (target : Nat) (xs : List Nat) :
    containsNat target (target :: xs) = true := by
  change (decide (target = target) || containsNat target xs) = true
  rw [decide_eq_true rfl]
  rfl

private def constraintCardFrom (seenLife hasConfirm : Bool) : Nat :=
  (if seenLife then 1 else 0) + (if hasConfirm then 1 else 0)

private theorem parseConstraintsAux_invalid (tags : List Nat) :
    ∀ (seenLife : Bool) (acc : List Nat),
      ¬ validConstraintTags seenLife tags → parseConstraintsAux seenLife acc tags = none := by
  induction tags with
  | nil =>
    intro seenLife acc hNotVal
    exact False.elim (hNotVal trivial)
  | cons b rest ihRec =>
    intro seenLife acc hNotVal
    cases hb1 : decide (b = tagConstrainLifetime) with
    | true =>
      have hEq1 : b = 1 := of_decide_eq_true hb1
      cases seenLife with
      | true =>
        unfold parseConstraintsAux
        rw [hb1]
        rfl
      | false =>
        unfold parseConstraintsAux
        rw [hb1]
        exact ihRec true (tagConstrainLifetime :: acc) (fun hRest => hNotVal (Or.inl ⟨hEq1, rfl, hRest⟩))
    | false =>
      cases hb2 : decide (b = tagConstrainConfirm) with
      | true =>
        have hEq2 : b = 2 := of_decide_eq_true hb2
        cases hHasC : containsNat tagConstrainConfirm acc with
        | true =>
          unfold parseConstraintsAux
          rw [hb1, hb2, hHasC]
          exact ihRec seenLife acc (fun hRest => hNotVal (Or.inr ⟨hEq2, hRest⟩))
        | false =>
          unfold parseConstraintsAux
          rw [hb1, hb2, hHasC]
          exact ihRec seenLife (tagConstrainConfirm :: acc) (fun hRest => hNotVal (Or.inr ⟨hEq2, hRest⟩))
      | false =>
        unfold parseConstraintsAux
        rw [hb1, hb2]
        rfl

private theorem parseConstraintsAux_valid (tags : List Nat) :
    ∀ (seenLife : Bool) (acc : List Nat),
      acc.length = constraintCardFrom seenLife (containsNat tagConstrainConfirm acc) →
      validConstraintTags seenLife tags →
      ∃ cs, parseConstraintsAux seenLife acc tags = some cs ∧
        cs.length = constraintCardFrom
          (seenLife || hasTagBool tagConstrainLifetime tags)
          (containsNat tagConstrainConfirm acc || hasTagBool tagConstrainConfirm tags) := by
  induction tags with
  | nil =>
    intro seenLife acc hLen _
    refine ⟨acc, rfl, ?_⟩
    rw [hLen]
    cases seenLife <;> cases containsNat tagConstrainConfirm acc <;> rfl
  | cons b rest ihRec =>
    intro seenLife acc hLen hVal
    cases hb1 : decide (b = tagConstrainLifetime) with
    | true =>
      have hEq1 : b = 1 := of_decide_eq_true hb1
      cases seenLife with
      | true =>
        cases hVal with
        | inl h1 => exact Bool.noConfusion h1.2.1
        | inr h2 => exact False.elim ((by decide : (1 : Nat) ≠ 2) (hEq1.symm.trans h2.1))
      | false =>
        have hNewLen : (tagConstrainLifetime :: acc).length =
            constraintCardFrom true (containsNat tagConstrainConfirm (tagConstrainLifetime :: acc)) := by
          rw [containsNat_cons_other tagConstrainConfirm tagConstrainLifetime acc (by decide)]
          change acc.length + 1 = 1 + (if containsNat tagConstrainConfirm acc then 1 else 0)
          rw [hLen]
          unfold constraintCardFrom
          cases containsNat tagConstrainConfirm acc <;> rfl
        have hRest : validConstraintTags true rest := by
          cases hVal with
          | inl h1 => exact h1.2.2
          | inr h2 => exact False.elim ((by decide : (1 : Nat) ≠ 2) (hEq1.symm.trans h2.1))
        cases ihRec true (tagConstrainLifetime :: acc) hNewLen hRest with
        | intro cs hcs =>
          refine ⟨cs, ?_, ?_⟩
          · unfold parseConstraintsAux
            rw [hb1]
            exact hcs.1
          · rw [hcs.2, containsNat_cons_other tagConstrainConfirm tagConstrainLifetime acc (by decide)]
            change constraintCardFrom (true || hasTagBool 1 rest)
                (containsNat 2 acc || hasTagBool 2 rest) =
              constraintCardFrom (false || (decide (b = 1) || hasTagBool 1 rest))
                (containsNat 2 acc || (decide (b = 2) || hasTagBool 2 rest))
            rw [hEq1]
            rfl
    | false =>
      have hNe1 : b ≠ 1 := of_decide_eq_false hb1
      cases hb2 : decide (b = tagConstrainConfirm) with
      | true =>
        have hEq2 : b = 2 := of_decide_eq_true hb2
        have hRest : validConstraintTags seenLife rest := by
          cases hVal with
          | inl h1 => exact False.elim (hNe1 h1.1)
          | inr h2 => exact h2.2
        cases hHasC : containsNat tagConstrainConfirm acc with
        | true =>
          have hLenT : acc.length = constraintCardFrom seenLife true := by
            rw [← hHasC]; exact hLen
          cases ihRec seenLife acc (by rw [hHasC]; exact hLenT) hRest with
          | intro cs hcs =>
            refine ⟨cs, ?_, ?_⟩
            · unfold parseConstraintsAux
              rw [hb1, hb2, hHasC]
              exact hcs.1
            · rw [hcs.2, hHasC]
              change constraintCardFrom (seenLife || hasTagBool 1 rest)
                  (true || hasTagBool 2 rest) =
                constraintCardFrom (seenLife || (decide (b = 1) || hasTagBool 1 rest))
                  (true || (decide (b = 2) || hasTagBool 2 rest))
              rw [hEq2]
              rfl
        | false =>
          have hNewHas : containsNat tagConstrainConfirm (tagConstrainConfirm :: acc) = true :=
            containsNat_cons_self tagConstrainConfirm acc
          have hNewLen : (tagConstrainConfirm :: acc).length =
              constraintCardFrom seenLife (containsNat tagConstrainConfirm (tagConstrainConfirm :: acc)) := by
            rw [hNewHas]
            change acc.length + 1 = (if seenLife then 1 else 0) + 1
            rw [hLen, hHasC]
            unfold constraintCardFrom
            cases seenLife <;> rfl
          cases ihRec seenLife (tagConstrainConfirm :: acc) hNewLen hRest with
          | intro cs hcs =>
            refine ⟨cs, ?_, ?_⟩
            · unfold parseConstraintsAux
              rw [hb1, hb2, hHasC]
              exact hcs.1
            · rw [hcs.2, hNewHas]
              change constraintCardFrom (seenLife || hasTagBool 1 rest)
                  (true || hasTagBool 2 rest) =
                constraintCardFrom (seenLife || (decide (b = 1) || hasTagBool 1 rest))
                  (false || (decide (b = 2) || hasTagBool 2 rest))
              rw [hEq2]
              rfl
      | false =>
        have hNe2 : b ≠ 2 := of_decide_eq_false hb2
        cases hVal with
        | inl h1 => exact False.elim (hNe1 h1.1)
        | inr h2 => exact False.elim (hNe2 h2.1)

/-- H03 (`CVE-2026-116696`): `parseConstraintsLen` satisfies Tier-1 `AgentConstraintDedupSafe`,
    proving exact deduplicated cardinality `<= 2` for every valid stream of arbitrary length. -/
theorem parseConstraintsLen_safe : AgentConstraintDedupSafe parseConstraintsLen := by
  intro tags
  refine ⟨fun hNotVal => ?_, fun hVal => ?_⟩
  · unfold parseConstraintsLen parseConstraints
    rw [parseConstraintsAux_invalid tags false [] hNotVal]
  · cases parseConstraintsAux_valid tags false [] rfl hVal with
    | intro cs hcs =>
      unfold parseConstraintsLen parseConstraints
      rw [hcs.1]
      have hCardEq : cs.length = expectedConstraintCard tags := by
        rw [hcs.2]
        unfold constraintCardFrom expectedConstraintCard tagConstrainLifetime tagConstrainConfirm
        cases hasTagBool 1 tags <;> cases hasTagBool 2 tags <;> rfl
      have hLe2 : expectedConstraintCard tags ≤ 2 := by
        unfold expectedConstraintCard
        cases hasTagBool 1 tags <;> cases hasTagBool 2 tags <;> decide
      exact ⟨congrArg some hCardEq, hLe2⟩

/-- H04 (`R04`, fix `753d239f57`): `agentKeyAlive` satisfies Tier-1 `AgentLifetimeExpirySafe`,
    directly consuming `ConstellationCore.Consensus.lease_expired_after_ttl`. -/
theorem agentKeyAlive_safe : AgentLifetimeExpirySafe agentKeyAlive := by
  intro hasExpiry grantTick ttl nowTick
  refine ⟨fun _ => rfl, fun _ hExp => ?_, fun _ hLt => ?_⟩
  · exact lease_expired_after_ttl (agentKeyLease grantTick ttl) nowTick hExp
  · unfold agentKeyAlive leaseActive agentKeyLease
    dsimp only
    rw [decide_eq_true hLt]
    rfl

/-- H04 corollary: zero-second lifetime (`ttl = 0`) expires immediately at `nowTick >= grantTick`. -/
theorem agentKeyAlive_zero_ttl_expired (grantTick nowTick : Nat) (hGe : grantTick ≤ nowTick) :
    agentKeyAlive true grantTick 0 nowTick = false :=
  (agentKeyAlive_safe true grantTick 0 nowTick).2.1 rfl (by rw [Nat.add_zero]; exact hGe)

/-- H04 corollary: any active lifetime-constrained key strictly satisfies `nowTick < grantTick + ttl`
    (via `ConstellationCore.Consensus.leaseActive_sound`). -/
theorem agentKeyAlive_active_lt_expiry (grantTick ttl nowTick : Nat)
    (hAct : agentKeyAlive true grantTick ttl nowTick = true) :
    nowTick < grantTick + ttl :=
  (leaseActive_sound (agentKeyLease grantTick ttl) nowTick hAct).2

end RusshCodeCert.Proofs.SlotAAgentSignIsolation

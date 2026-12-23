/-
  RusshCodeCert.Proofs.SlotCSessionChannelLimits — Universal Soundness Proofs (Slot C: H09-H12)
  Directly consumes `ConstellationCore.Protocol.inv_holds_all_reachable`,
  `ConstellationCore.WireJson.readBE32_writeBE32_roundtrip`, `ConstellationCore.ByteSec.sliceInBounds_sound`,
  and `ConstellationCore.CertComb`.
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import RusshCodeCert.Spec.SlotCSessionChannelLimits

namespace RusshCodeCert.Proofs.SlotCSessionChannelLimits

open ConstellationCore.Protocol
open ConstellationCore.WireJson
open ConstellationCore.ByteSec
open ConstellationCore.CryptoPrim
open ConstellationCore.CertComb
open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotCSessionChannelLimits

/-- H09 (`CVE-2026-102823`): `isEstablishedChannel` satisfies Tier-1 `ChannelCallbackEstablishedSafe`. -/
theorem isEstablishedChannel_safe : ChannelCallbackEstablishedSafe isEstablishedChannel := by
  intro inTable confirmed
  refine ⟨fun hBad => ?_, rfl⟩
  cases inTable <;> cases confirmed
  · rfl
  · rfl
  · rfl
  · cases hBad with
    | inl h => exact Bool.noConfusion h
    | inr h => exact Bool.noConfusion h

/-- H10 (`CVE-2026-116774`): `channelMaxPacketValid` satisfies Tier-1 `ChannelMaxPacketPositiveSafe`. -/
theorem channelMaxPacketValid_safe : ChannelMaxPacketPositiveSafe channelMaxPacketValid := by
  intro maxPacketSize
  refine ⟨fun _ => rfl, fun hPos => ?_⟩
  unfold channelMaxPacketValid
  exact decide_eq_true hPos

/-- H10 BE32 wire soundness: any decoded `maximum_packet_size` is strictly positive (`0 < m`). -/
theorem parseChannelMaxPacketBE32_sound (bs : List Nat) (m : Nat)
    (h : parseChannelMaxPacketBE32 bs = some m) :
    0 < m := by
  unfold parseChannelMaxPacketBE32 at h
  cases hRead : readBE32 bs with
  | none =>
    rw [hRead] at h
    cases h
  | some v =>
    rw [hRead] at h
    dsimp only at h
    cases hOk : channelMaxPacketValid v with
    | false =>
      rw [hOk] at h
      cases h
    | true =>
      rw [hOk] at h
      have hEq : v = m := Option.some.inj h
      rw [← hEq]
      exact of_decide_eq_true hOk

/-- H10 BE32 roundtrip: any positive 32-bit `maximum_packet_size` roundtrips cleanly through `writeBE32`
    (via `ConstellationCore.WireJson.readBE32_writeBE32_roundtrip`). -/
theorem parseChannelMaxPacketBE32_roundtrip (v : Nat) (hPos : 0 < v) (hLt : v < POW32) :
    parseChannelMaxPacketBE32 (writeBE32 v) = some v := by
  unfold parseChannelMaxPacketBE32
  rw [readBE32_writeBE32_roundtrip v hLt]
  dsimp only
  rw [(channelMaxPacketValid_safe v).2 hPos]
  rfl

/-- H10 BE32 zero rejection: `writeBE32 0` is strictly rejected (`none`). -/
theorem parseChannelMaxPacketBE32_zero_none :
    parseChannelMaxPacketBE32 (writeBE32 0) = none := rfl

private theorem parsePtyModesPhase_invalid (bs : List Nat) :
    ∀ (phase count : Nat),
      ¬ ptyModesWellFormedAux phase count bs → parsePtyModesPhase phase count bs = none := by
  induction bs with
  | nil =>
    intro phase count hNot
    cases phase with
    | zero =>
      have hNotLe : ¬ (count ≤ 130) := hNot
      unfold parsePtyModesPhase ptyMaxModes
      rw [decide_eq_false hNotLe]
      rfl
    | succ p1 =>
      cases p1 with
      | zero => rfl
      | succ p2 =>
        cases p2 with
        | zero => rfl
        | succ p3 =>
          cases p3 with
          | zero => rfl
          | succ p4 =>
            cases p4 with
            | zero => rfl
            | succ _ => rfl
  | cons b0 rest ih =>
    intro phase count hNot
    cases phase with
    | zero =>
      cases hb0 : decide (b0 = 0) with
      | true =>
        have hEq0 : b0 = 0 := of_decide_eq_true hb0
        cases rest with
        | nil =>
          have hNotLe : ¬ (count ≤ 130) := fun hLe => hNot (Or.inl ⟨hEq0, rfl, hLe⟩)
          unfold parsePtyModesPhase ptyMaxModes
          rw [hb0, decide_eq_false hNotLe]
          rfl
        | cons _ _ =>
          unfold parsePtyModesPhase
          rw [hb0]
          rfl
      | false =>
        have hNe0 : b0 ≠ 0 := of_decide_eq_false hb0
        cases hLt : decide (count < ptyMaxModes) with
        | false =>
          unfold parsePtyModesPhase
          rw [hb0, hLt]
          rfl
        | true =>
          have hCountLt : count < 130 := of_decide_eq_true hLt
          unfold parsePtyModesPhase
          rw [hb0, hLt]
          exact ih 1 count (fun hTail => hNot (Or.inr ⟨hNe0, hCountLt, hTail⟩))
    | succ p1 =>
      cases p1 with
      | zero => exact ih 2 count hNot
      | succ p2 =>
        cases p2 with
        | zero => exact ih 3 count hNot
        | succ p3 =>
          cases p3 with
          | zero => exact ih 4 count hNot
          | succ p4 =>
            cases p4 with
            | zero => exact ih 0 (count + 1) hNot
            | succ _ => rfl

private theorem parsePtyModesPhase_valid (bs : List Nat) :
    ∀ (phase count : Nat),
      ptyModesWellFormedAux phase count bs →
      ∃ i, parsePtyModesPhase phase count bs = some i ∧ i ≤ 130 := by
  induction bs with
  | nil =>
    intro phase count hWf
    cases phase with
    | zero =>
      have hLe : count ≤ 130 := hWf
      refine ⟨count, ?_, hLe⟩
      unfold parsePtyModesPhase ptyMaxModes
      rw [decide_eq_true hLe]
      rfl
    | succ p1 =>
      cases p1 with
      | zero => exact False.elim hWf
      | succ p2 =>
        cases p2 with
        | zero => exact False.elim hWf
        | succ p3 =>
          cases p3 with
          | zero => exact False.elim hWf
          | succ p4 =>
            cases p4 with
            | zero => exact False.elim hWf
            | succ _ => exact False.elim hWf
  | cons b0 rest ih =>
    intro phase count hWf
    cases phase with
    | zero =>
      cases hb0 : decide (b0 = 0) with
      | true =>
        have hEq0 : b0 = 0 := of_decide_eq_true hb0
        cases rest with
        | nil =>
          have hLe : count ≤ 130 := by
            unfold ptyModesWellFormedAux at hWf
            cases hWf with
            | inl h0 => exact h0.2.2
            | inr hne => exact False.elim (hne.1 hEq0)
          refine ⟨count, ?_, hLe⟩
          unfold parsePtyModesPhase ptyMaxModes
          rw [hb0, decide_eq_true hLe]
          rfl
        | cons _ _ =>
          unfold ptyModesWellFormedAux at hWf
          cases hWf with
          | inl h0 => cases h0.2.1
          | inr hne => exact False.elim (hne.1 hEq0)
      | false =>
        have hNe0 : b0 ≠ 0 := of_decide_eq_false hb0
        have hPair : count < 130 ∧ ptyModesWellFormedAux 1 count rest := by
          unfold ptyModesWellFormedAux at hWf
          cases hWf with
          | inl h0 => exact False.elim (hNe0 h0.1)
          | inr hne => exact hne.2
        cases ih 1 count hPair.2 with
        | intro i hi =>
          refine ⟨i, ?_, hi.2⟩
          unfold parsePtyModesPhase ptyMaxModes
          rw [hb0, decide_eq_true hPair.1]
          exact hi.1
    | succ p1 =>
      cases p1 with
      | zero => exact ih 2 count hWf
      | succ p2 =>
        cases p2 with
        | zero => exact ih 3 count hWf
        | succ p3 =>
          cases p3 with
          | zero => exact ih 4 count hWf
          | succ p4 =>
            cases p4 with
            | zero => exact ih 0 (count + 1) hWf
            | succ _ => exact False.elim hWf

/-- H11 (`CVE-2026-73489`): `parsePtyModes` satisfies Tier-1 `PtyModesBoundSafe`, guaranteeing
    every accepted `pty-req` returns `i <= 130` so `&modes[0..i]` never panics. -/
theorem parsePtyModes_safe : PtyModesBoundSafe parsePtyModes :=
  fun bs => ⟨parsePtyModesPhase_invalid bs 0 0, parsePtyModesPhase_valid bs 0 0⟩

private theorem parsePtyModesPhase_le_130 (bs : List Nat) :
    ∀ (phase count j : Nat), parsePtyModesPhase phase count bs = some j → j ≤ 130 := by
  induction bs with
  | nil =>
    intro phase count j hj
    cases phase with
    | zero =>
      unfold parsePtyModesPhase ptyMaxModes at hj
      cases hLe : decide (count ≤ 130) with
      | false =>
        rw [hLe] at hj
        cases hj
      | true =>
        rw [hLe] at hj
        rw [← Option.some.inj hj]
        exact of_decide_eq_true hLe
    | succ p1 =>
      cases p1 with
      | zero => cases hj
      | succ p2 =>
        cases p2 with
        | zero => cases hj
        | succ p3 =>
          cases p3 with
          | zero => cases hj
          | succ p4 =>
            cases p4 with
            | zero => cases hj
            | succ _ => cases hj
  | cons b0 rest ih =>
    intro phase count j hj
    cases phase with
    | zero =>
      unfold parsePtyModesPhase at hj
      cases hb0 : decide (b0 = 0) with
      | true =>
        rw [hb0] at hj
        cases rest with
        | nil =>
          dsimp only at hj
          unfold ptyMaxModes at hj
          cases hLe : decide (count ≤ 130) with
          | false =>
            rw [hLe] at hj
            cases hj
          | true =>
            rw [hLe] at hj
            rw [← Option.some.inj hj]
            exact of_decide_eq_true hLe
        | cons _ _ => cases hj
      | false =>
        rw [hb0] at hj
        cases hLt : decide (count < ptyMaxModes) with
        | false =>
          rw [hLt] at hj
          cases hj
        | true =>
          rw [hLt] at hj
          exact ih 1 count j hj
    | succ p1 =>
      cases p1 with
      | zero => exact ih 2 count j hj
      | succ p2 =>
        cases p2 with
        | zero => exact ih 3 count j hj
        | succ p3 =>
          cases p3 with
          | zero => exact ih 4 count j hj
          | succ p4 =>
            cases p4 with
            | zero => exact ih 0 (count + 1) j hj
            | succ _ => cases hj

/-- H11 slice-bounds corollary: every accepted `parsePtyModes bs = some i` satisfies
    `ConstellationCore.ByteSec.sliceInBounds 0 i 130 = true`. -/
theorem parsePtyModes_slice_in_bounds (bs : List Nat) (i : Nat)
    (h : parsePtyModes bs = some i) :
    ptySliceInBounds i = true ∧ i ≤ 130 := by
  have hLe : i ≤ 130 := parsePtyModesPhase_le_130 bs 0 0 i h
  have hSlice : ptySliceInBounds i = true := by
    unfold ptySliceInBounds sliceInBounds ptyMaxModes
    rw [decide_eq_true (by rw [Nat.zero_add]; exact hLe)]
  exact ⟨hSlice, hLe⟩

/-- H12a (`R12`, fix `0e033c0160da`): `isPendingChannelOpen` satisfies Tier-1
    `ChannelOpenReplyPendingSafe`. -/
theorem isPendingChannelOpen_safe : ChannelOpenReplyPendingSafe isPendingChannelOpen := by
  intro inTable confirmed
  refine ⟨fun hBad => ?_, rfl⟩
  cases inTable <;> cases confirmed
  · rfl
  · rfl
  · cases hBad with
    | inl h => exact Bool.noConfusion h
    | inr h => exact Bool.noConfusion h
  · rfl

/-- H09 + H12 mutual exclusion: no channel can simultaneously be established and pending open. -/
theorem established_pending_disjoint (inTable confirmed : Bool) :
    ¬ (isEstablishedChannel inTable confirmed = true ∧ isPendingChannelOpen inTable confirmed = true) := by
  intro h
  cases inTable <;> cases confirmed
  · exact Bool.noConfusion h.1
  · exact Bool.noConfusion h.1
  · exact Bool.noConfusion h.1
  · exact Bool.noConfusion h.2

/-- H12b + H09: `ChannelLifecycleInvariant` is inductively preserved by `channelCleanSys`. -/
theorem channelCleanSys_inv_preserved :
    InvPreserved channelCleanSys
      (fun s => ChannelLifecycleInvariant
        s.callbackOnUnestablished s.confirmedNonPending s.failureToreDownEstablished) := by
  refine ⟨fun _ hInit => ⟨hInit.2.2.1, hInit.2.2.2.1, hInit.2.2.2.2⟩, ?_⟩
  intro s s' hInv hStep
  cases hStep with
  | localOpenPending _ => exact hInv
  | peerOpenEstablished _ => exact hInv
  | recvOpenConfirmation =>
    dsimp [isPendingChannelOpen]
    cases ht : s.inTable <;> cases hc : s.confirmed
    · exact hInv
    · exact hInv
    · dsimp [ChannelLifecycleInvariant] at hInv ⊢
      rw [hInv.1, hInv.2.1, hInv.2.2]
      exact ⟨rfl, rfl, rfl⟩
    · exact hInv
  | recvOpenFailure =>
    dsimp [isPendingChannelOpen]
    cases ht : s.inTable <;> cases hc : s.confirmed
    · exact hInv
    · exact hInv
    · dsimp [ChannelLifecycleInvariant] at hInv ⊢
      rw [hInv.1, hInv.2.1, hInv.2.2]
      exact ⟨rfl, rfl, rfl⟩
    · exact hInv
  | recvChannelScoped =>
    dsimp [isEstablishedChannel]
    cases ht : s.inTable <;> cases hc : s.confirmed
    · exact hInv
    · exact hInv
    · exact hInv
    · dsimp [ChannelLifecycleInvariant] at hInv ⊢
      rw [hInv.1, hInv.2.1, hInv.2.2]
      exact ⟨rfl, rfl, rfl⟩
  | recvClose =>
    dsimp [isEstablishedChannel]
    cases s.inTable <;> cases s.confirmed <;> exact hInv

/-- H12b + H09: Every reachable state in `channelCleanSys` satisfies `ChannelLifecycleInvariant`
    (via `ConstellationCore.Protocol.inv_holds_all_reachable`). -/
theorem channelCleanSys_safe :
    ∀ s, Reachable channelCleanSys s →
      ChannelLifecycleInvariant
        s.callbackOnUnestablished s.confirmedNonPending s.failureToreDownEstablished :=
  inv_holds_all_reachable channelCleanSys
    (fun s => ChannelLifecycleInvariant
      s.callbackOnUnestablished s.confirmedNonPending s.failureToreDownEstablished)
    channelCleanSys_inv_preserved

end RusshCodeCert.Proofs.SlotCSessionChannelLimits

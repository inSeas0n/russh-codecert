/-
  RusshCodeCert.Proofs.SlotBWireKexCipher — Universal Soundness Proofs (Slot B: H05-H08)
  Directly consumes `ConstellationCore.WireJson.wireSliceBE32Valid_sound`,
  `ConstellationCore.WireJson.readBE32_writeBE32_roundtrip`, `ConstellationCore.ByteSec.sliceInBounds_sound`,
  `ConstellationCore.MemLayout.mmapSubrangeSafe_sound`, `ConstellationCore.CryptoPrim.addNoOverflowU64_sound`,
  and `ConstellationCore.CertComb.checkAll_sound`.
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import RusshCodeCert.Spec.SlotBWireKexCipher

namespace RusshCodeCert.Proofs.SlotBWireKexCipher

open ConstellationCore.WireJson
open ConstellationCore.ByteSec
open ConstellationCore.MemLayout
open ConstellationCore.CryptoPrim
open ConstellationCore.CertComb
open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotBWireKexCipher

/-- H05a (`CVE-2026-102822`): `selectMacGate` satisfies Tier-1 `CipherMacNegotiationSafe`. -/
theorem selectMacGate_safe : CipherMacNegotiationSafe selectMacGate := by
  intro needMac hasCommon selectedNone
  refine ⟨fun _ hBad => ?_, fun _ _ _ => rfl, fun _ => rfl⟩
  unfold selectMacGate
  cases hasCommon <;> cases selectedNone
  · rfl
  · rfl
  · cases hBad with
    | inl h => exact Bool.noConfusion h
    | inr h => exact Bool.noConfusion h
  · rfl

/-- H05a concrete cipher-suite corollary: every MAC-requiring cipher (`AES-*-CTR`, `AES-*-CBC`,
    `3DES-CBC`) rejects `mac=none` even when both peers advertise `none` in common. -/
theorem block_cipher_rejects_mac_none (c : SshCipherKind) (hNeed : cipherNeedsMac c = true) :
    selectMacGate (cipherNeedsMac c) true true = false := by
  rw [hNeed]
  exact (selectMacGate_safe true true true).1 rfl (Or.inr rfl)

/-- H05b (`CVE-2026-102822`): `cipherPacketProbeFloor` satisfies Tier-1 `CipherPacketProbeFloorSafe`,
    via `ConstellationCore.ByteSec.sliceInBounds_sound`. -/
theorem cipherPacketProbeFloor_safe : CipherPacketProbeFloorSafe cipherPacketProbeFloor := by
  intro pktLen tagLen probeLen
  refine ⟨fun hLt => ?_, fun hLe => ?_⟩
  · apply bool_eq_false_of_not_true
    intro hOk
    have hBound := (sliceInBounds_sound 0 probeLen (pktLen + 4 + tagLen) hOk).2.1
    exact Nat.not_lt_of_ge hBound hLt
  · unfold cipherPacketProbeFloor sliceInBounds
    rw [decide_eq_true (by rw [Nat.zero_add]; exact hLe)]

/-- H06 (`CVE-2026-116775`): `pageantFrameAllowed` satisfies Tier-1 `PageantFrameCapSafe`,
    directly consuming `ConstellationCore.WireJson.wireSliceBE32Valid_sound`. -/
theorem pageantFrameAllowed_safe : PageantFrameCapSafe pageantFrameAllowed := by
  intro frameLen maxMsgLen
  refine ⟨fun hGt => ?_, fun hLe => ?_⟩
  · apply bool_eq_false_of_not_true
    intro hOk
    have hBound : frameLen + 4 ≤ maxMsgLen := wireSliceBE32Valid_sound frameLen maxMsgLen hOk
    exact Nat.not_lt_of_ge hBound hGt
  · unfold pageantFrameAllowed wireSliceBE32Valid sliceInBounds
    rw [decide_eq_true hLe]

/-- H06 wire-header soundness: any header accepted by `pageantDecodeBoundedHeader` obeys
    `frameLen + 4 <= maxMsgLen` (direct consumer of `wireSliceBE32Valid_sound`). -/
theorem pageantDecodeBoundedHeader_sound (hdr : List Nat) (maxMsgLen n : Nat)
    (h : pageantDecodeBoundedHeader hdr maxMsgLen = some n) :
    n + 4 ≤ maxMsgLen := by
  unfold pageantDecodeBoundedHeader at h
  cases hRead : readBE32 hdr with
  | none =>
    rw [hRead] at h
    cases h
  | some frameLen =>
    rw [hRead] at h
    dsimp only at h
    cases hOk : pageantFrameAllowed frameLen maxMsgLen with
    | false =>
      rw [hOk] at h
      cases h
    | true =>
      rw [hOk] at h
      have hEq : frameLen = n := Option.some.inj h
      rw [← hEq]
      exact wireSliceBE32Valid_sound frameLen maxMsgLen hOk

/-- H06 wire roundtrip: encoding any bounded `v < POW32` with `v + 4 <= maxMsgLen` via `writeBE32`
    decodes cleanly to `some v` (via `ConstellationCore.WireJson.readBE32_writeBE32_roundtrip`). -/
theorem pageantDecodeBoundedHeader_roundtrip (v maxMsgLen : Nat)
    (hv : v < POW32) (hBound : v + 4 ≤ maxMsgLen) :
    pageantDecodeBoundedHeader (writeBE32 v) maxMsgLen = some v := by
  unfold pageantDecodeBoundedHeader
  rw [readBE32_writeBE32_roundtrip v hv]
  dsimp only
  rw [(pageantFrameAllowed_safe v maxMsgLen).2 hBound]
  rfl

/-- H06 short-header rejection: any byte prefix shorter than 4 bytes yields `none`
    (via `ConstellationCore.WireJson.readBE32_short_none`). -/
theorem pageantDecodeBoundedHeader_short_none (hdr : List Nat) (maxMsgLen : Nat)
    (hShort : hdr.length < 4) :
    pageantDecodeBoundedHeader hdr maxMsgLen = none := by
  unfold pageantDecodeBoundedHeader
  rw [readBE32_short_none hdr hShort]

/-- H07 (`CVE-2026-102820`): `pageantMmapReadAllowed` satisfies Tier-1 `PageantMmapReadSafe`,
    directly consuming `ConstellationCore.ByteSec.sliceInBounds_sound`. -/
theorem pageantMmapReadAllowed_safe : PageantMmapReadSafe pageantMmapReadAllowed := by
  intro pos n length wordBound
  refine ⟨fun hBad => ?_, fun hW hL => ?_⟩
  · apply bool_eq_false_of_not_true
    intro hOk
    unfold pageantMmapReadAllowed at hOk
    have hWinW := sliceInBounds_sound pos n wordBound (bool_and_left hOk)
    have hWinL := sliceInBounds_sound pos n length (bool_and_right hOk)
    cases hBad with
    | inl hGtW => exact Nat.not_lt_of_ge hWinW.2.2 hGtW
    | inr hGtL => exact Nat.not_lt_of_ge hWinL.2.2 hGtL
  · unfold pageantMmapReadAllowed sliceInBounds
    rw [decide_eq_true hW, decide_eq_true hL]
    rfl

/-- H07 64-bit host-word soundness: directly consumes `ConstellationCore.CryptoPrim.addNoOverflowU64_sound`. -/
theorem pageantMmapReadU64_sound (pos n length : UInt64)
    (h : pageantMmapReadU64 pos n length = true) :
    (pos + n).toNat = pos.toNat + n.toNat ∧ pos.toNat + n.toNat ≤ length.toNat := by
  unfold pageantMmapReadU64 at h
  exact ⟨addNoOverflowU64_sound pos n (bool_and_left h), of_decide_eq_true (bool_and_right h)⟩

/-- H07 aligned shared-memory subrange containment: directly consumes
    `ConstellationCore.MemLayout.mmapSubrangeSafe_sound`. -/
theorem pageantMmapSubrangeAllowed_sound (baseOff subOff subLen totalCap align : Nat)
    (h : pageantMmapSubrangeAllowed baseOff subOff subLen totalCap align = true) :
    (0 < align ∧ ∃ k, align = 2 ^ k) ∧
    baseOff % align = 0 ∧
    subOff % align = 0 ∧
    noOverflowWindow (baseOff + subOff) subLen totalCap :=
  mmapSubrangeSafe_sound baseOff subOff subLen totalCap align h

/-- H07 nested two-step Pageant `map.read(4)` + `map.read(size)` subwindow safety:
    directly consumes `ConstellationCore.MemLayout.mmapSubrange_subwindow_safe`. -/
theorem pageantMmap_nested_subwindow_safe (baseOff windowLen subOff subLen totalCap : Nat)
    (hWin : sliceInBounds baseOff windowLen totalCap = true)
    (hSub : sliceInBounds subOff subLen windowLen = true) :
    noOverflowWindow (baseOff + subOff) subLen totalCap :=
  mmapSubrange_subwindow_safe baseOff windowLen subOff subLen totalCap hWin hSub

private theorem isAllZeroBytesBool_sound :
    ∀ (bs : List Nat), isAllZeroBytesBool bs = true → allZeroBytes bs
  | [], _ => trivial
  | b :: rest, h => by
    unfold isAllZeroBytesBool checkAll at h
    have hb : b = 0 := of_decide_eq_true (bool_and_left h)
    have hr : allZeroBytes rest := isAllZeroBytesBool_sound rest (bool_and_right h)
    exact ⟨hb, hr⟩

private theorem isAllZeroBytesBool_complete :
    ∀ (bs : List Nat), allZeroBytes bs → isAllZeroBytesBool bs = true
  | [], _ => rfl
  | b :: rest, ⟨hb, hr⟩ => by
    unfold isAllZeroBytesBool checkAll
    rw [decide_eq_true hb]
    exact isAllZeroBytesBool_complete rest hr

/-- H08 (`CVE-2026-102824`): `x25519SharedSecretValid` satisfies Tier-1 `X25519SharedSecretSafe`,
    rejecting every non-32-byte slice and every non-contributory all-zero `[0u8; 32]` shared secret. -/
theorem x25519SharedSecretValid_safe : X25519SharedSecretSafe x25519SharedSecretValid := by
  intro shared
  refine ⟨fun hBad => ?_, fun hLen hNotZero => ?_⟩
  · apply bool_eq_false_of_not_true
    intro hOk
    unfold x25519SharedSecretValid at hOk
    have hLen : shared.length = 32 := of_decide_eq_true (bool_and_left hOk)
    have hNotAllZero : (!isAllZeroBytesBool shared) = true := bool_and_right hOk
    cases hBad with
    | inl hNe => exact hNe hLen
    | inr hZero =>
      rw [isAllZeroBytesBool_complete shared hZero] at hNotAllZero
      exact Bool.noConfusion hNotAllZero
  · unfold x25519SharedSecretValid
    rw [decide_eq_true hLen]
    cases hZ : isAllZeroBytesBool shared with
    | false => rfl
    | true => exact False.elim (hNotZero (isAllZeroBytesBool_sound shared hZ))

/-- H08 canon corollary: `checkAll_sound` confirms every byte of an accepted `isAllZeroBytesBool`
    slice is literally `0`. -/
theorem isAllZeroBytesBool_mem_zero (bs : List Nat) (h : isAllZeroBytesBool bs = true) :
    ∀ b, b ∈ bs → b = 0 := by
  intro b hb
  exact of_decide_eq_true (checkAll_sound (fun x => decide (x = 0)) bs h b hb)

end RusshCodeCert.Proofs.SlotBWireKexCipher

/-
  RusshCodeCert.Spec.SlotBWireKexCipher — Tier-2 Executable Models (Slot B: H05-H08)
  Target files:
    - `russh/src/negotiation.rs` & `russh/src/cipher/mod.rs` (H05)
    - `pageant/src/wmmessage.rs` (H06, H07)
    - `russh/src/kex/curve25519.rs` & `russh/src/kex/hybrid_mlkem.rs` (H08)
  Consumes `ConstellationCore.WireJson`, `ConstellationCore.ByteSec`, `ConstellationCore.MemLayout`,
  `ConstellationCore.CryptoPrim`, `ConstellationCore.CertComb`.
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import Vendor.ConstellationCoreSingle
import RusshCodeCert.Spec.SecuritySpec

namespace RusshCodeCert.Spec.SlotBWireKexCipher

open ConstellationCore.WireJson
open ConstellationCore.ByteSec
open ConstellationCore.MemLayout
open ConstellationCore.CryptoPrim
open ConstellationCore.CertComb

/-- Concrete SSH cipher suite variants modeled after `russh/src/cipher/mod.rs`. -/
inductive SshCipherKind where
  | aes128Ctr
  | aes256Ctr
  | aes128Cbc
  | aes256Cbc
  | tripleDesCbc
  | aes128Gcm
  | aes256Gcm
  | chacha20Poly1305
  deriving DecidableEq, Repr

/-- Exact `Cipher::needs_mac()` classification matching `russh/src/cipher/mod.rs`. -/
def cipherNeedsMac : SshCipherKind → Bool
  | .aes128Ctr => true
  | .aes256Ctr => true
  | .aes128Cbc => true
  | .aes256Cbc => true
  | .tripleDesCbc => true
  | .aes128Gcm => false
  | .aes256Gcm => false
  | .chacha20Poly1305 => false

/-- H05a (`CVE-2026-102822`, fix `2885385abf`): `Select::read_kex` `select_mac` gate
    in `russh/src/negotiation.rs`. Refuses `mac::NONE` whenever `needMac` holds,
    both as a common selection and as a fallback. -/
def selectMacGate (needMac hasCommonMac selectedIsNone : Bool) : Bool :=
  if needMac then
    hasCommonMac && (!selectedIsNone)
  else
    true

/-- H05b (`CVE-2026-102822`, fix `2885385abf`): `cipher::read` packet probe floor check
    in `russh/src/cipher/mod.rs` (`len + PACKET_LENGTH_LEN + cipher.tag_len() >= probeLen`).
    Directly consumes `ConstellationCore.ByteSec.sliceInBounds`. -/
def cipherPacketProbeFloor (pktLen tagLen probeLen : Nat) : Bool :=
  sliceInBounds 0 probeLen (pktLen + 4 + tagLen)

/-- `_AGENT_MAX_MSGLEN` constant from `pageant/src/wmmessage.rs:201`. -/
def pageantMaxMsgLen : Nat := 8192

/-- H06 (`CVE-2026-116775`, fix `69e4b55513`): `PageantStream` 4-byte BE32 frame cap
    (`if len.saturating_add(4) > _AGENT_MAX_MSGLEN { break; }`).
    Directly consumes `ConstellationCore.WireJson.wireSliceBE32Valid`. -/
def pageantFrameAllowed (frameLen maxMsgLen : Nat) : Bool :=
  wireSliceBE32Valid frameLen maxMsgLen

/-- H06 wire decoder: decodes a 4-byte BE32 length prefix via `ConstellationCore.WireJson.readBE32`
    and gates it through `pageantFrameAllowed`. -/
def pageantDecodeBoundedHeader (hdr : List Nat) (maxMsgLen : Nat) : Option Nat :=
  match readBE32 hdr with
  | none => none
  | some frameLen =>
    if pageantFrameAllowed frameLen maxMsgLen then some frameLen else none

/-- H07 (`CVE-2026-102820`, fix `5d566989eb`): `pageant::wmmessage::MemoryMap::read` bounds check
    (`self.pos.checked_add(n).is_none_or(|end| end > self.length)`).
    Directly consumes `ConstellationCore.ByteSec.sliceInBounds`. -/
def pageantMmapReadAllowed (pos n length wordBound : Nat) : Bool :=
  sliceInBounds pos n wordBound && sliceInBounds pos n length

/-- H07 64-bit host-word specialization consuming `ConstellationCore.CryptoPrim.addNoOverflowU64`. -/
def pageantMmapReadU64 (pos n length : UInt64) : Bool :=
  addNoOverflowU64 pos n && decide (pos.toNat + n.toNat ≤ length.toNat)

/-- H07 shared-memory subwindow check directly consuming `ConstellationCore.MemLayout.mmapSubrangeSafe`. -/
def pageantMmapSubrangeAllowed (baseOff subOff subLen totalCap align : Nat) : Bool :=
  mmapSubrangeSafe baseOff subOff subLen totalCap align

/-- H08 (`CVE-2026-102824`, fix `8da8967f19`): non-contributory all-zero X25519 shared-secret
    rejection shared by `Curve25519Kex` (`curve25519.rs`) and `MlKem768X25519Kex` (`hybrid_mlkem.rs`).
    Directly consumes `ConstellationCore.CertComb.checkAll`. -/
def isAllZeroBytesBool (bs : List Nat) : Bool :=
  checkAll (fun b => decide (b = 0)) bs

def x25519SharedSecretValid (shared : List Nat) : Bool :=
  decide (shared.length = 32) && !(isAllZeroBytesBool shared)

end RusshCodeCert.Spec.SlotBWireKexCipher

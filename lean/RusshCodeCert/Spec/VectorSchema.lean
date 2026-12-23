/-
  RusshCodeCert.Spec.VectorSchema — Typed Golden-Vector Schema for RusshCodeCert
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 axioms).
-/

namespace RusshCodeCert.Spec

structure H01Vector where
  id : String
  keyPresent : Bool
  needsConfirm : Bool
  confirmOk : Bool
  expected : Bool
  deriving Repr

structure H02Vector where
  id : String
  kind : String -- "sign_commit" | "lock_op"
  confirmOk : Bool
  locked : Bool
  keyPresent : Bool
  keyAlive : Bool
  passwordEmpty : Bool
  expected : Bool
  deriving Repr

structure H03Vector where
  id : String
  tags : List Nat
  expectedAccepted : Bool
  expectedStoredLen : Nat
  deriving Repr

structure H04Vector where
  id : String
  hasExpiry : Bool
  grantTick : Nat
  ttl : Nat
  nowTick : Nat
  expected : Bool
  deriving Repr

structure H05Vector where
  id : String
  kind : String -- "mac_neg" | "probe_floor"
  cipherName : String
  macName : String
  cipherNeedsMac : Bool
  hasCommonMac : Bool
  selectedIsNone : Bool
  pktLen : Nat
  tagLen : Nat
  probeLen : Nat
  expected : Bool
  deriving Repr

structure H06Vector where
  id : String
  frameLen : Nat
  maxMsgLen : Nat
  expected : Bool
  deriving Repr

structure H07Vector where
  id : String
  pos : Nat
  readLen : Nat
  mapLen : Nat
  wordBound : Nat
  expected : Bool
  deriving Repr

structure H08Vector where
  id : String
  kexAlgo : String -- "curve25519" | "mlkem768x25519"
  pointKind : String -- "zero" | "order2" | "order4" | "order8" | "valid_clamped"
  sharedBytes : List Nat
  expected : Bool
  deriving Repr

structure H09Vector where
  id : String
  msgKind : String -- "data" | "eof" | "close" | "exec" | "window_adjust"
  inTable : Bool
  confirmed : Bool
  expected : Bool
  deriving Repr

structure H10Vector where
  id : String
  msgKind : String -- "channel_open" | "channel_open_confirmation"
  maxPacketSize : Nat
  expected : Bool
  deriving Repr

structure H11Vector where
  id : String
  numRecords : Nat
  terminated : Bool
  trailingAfterEnd : Bool
  truncatedTail : Bool
  expectedAccepted : Bool
  expectedCount : Nat
  deriving Repr

structure H12Vector where
  id : String
  replyKind : String -- "open_confirmation" | "open_failure"
  inTable : Bool
  confirmed : Bool
  expected : Bool
  deriving Repr

end RusshCodeCert.Spec

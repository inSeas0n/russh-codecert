/-
  RusshCodeCert.Spec.SecuritySpec — Tier-1 Declarative Security Specification
  Target: Eugeny/russh tag `v0.67.1` (commit `44cdd087752f990b02e32ed6558c39050d3bc715`, Apache-2.0)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 imports, anti-tautology, strictly <= 5% project LOC).
-/

namespace RusshCodeCert.Spec

/-- Structural boolean membership test for a tag byte inside a constraint stream (0 imports). -/
def hasTagBool (target : Nat) : List Nat → Bool
  | [] => false
  | b :: rest => decide (b = target) || hasTagBool target rest

/-- Declarative validity of an SSH agent constrained-key tag stream (`1 = LIFETIME`, `2 = CONFIRM`):
    at most one `LIFETIME` constraint and no unknown constraint tags. -/
def validConstraintTags : Bool → List Nat → Prop
  | _, [] => True
  | seenLife, b :: rest =>
    (b = 1 ∧ seenLife = false ∧ validConstraintTags true rest) ∨
    (b = 2 ∧ validConstraintTags seenLife rest)

/-- Expected deduplicated constraint cardinality for any valid constraint tag stream (`0`, `1`, or `2`). -/
def expectedConstraintCard (tags : List Nat) : Nat :=
  (if hasTagBool 1 tags then 1 else 0) + (if hasTagBool 2 tags then 1 else 0)

/-- Declarative predicate that every byte in a list equals `0` (`[0u8; 32]` check). -/
def allZeroBytes : List Nat → Prop
  | [] => True
  | b :: rest => b = 0 ∧ allZeroBytes rest

/-- Single-step structural state machine for `pty-req` terminal-mode bytes (`0` = opcode,
    `1..4` = 4-byte BE32 argument bytes; zero `WellFounded`, zero `Quot.sound`, zero `Classical.choice`).
    Matches `russh/src/server/encrypted.rs`: `0` (`TTY_OP_END`) must be the sole remaining byte;
    any non-zero opcode consumes 5 bytes `(opcode, arg32)` while `count < 130`. -/
def ptyModesWellFormedAux : Nat → Nat → List Nat → Prop
  | 0, count, [] => count ≤ 130
  | 0, count, b0 :: rest =>
    (b0 = 0 ∧ rest = [] ∧ count ≤ 130) ∨
    (b0 ≠ 0 ∧ count < 130 ∧ ptyModesWellFormedAux 1 count rest)
  | 1, _, [] => False
  | 1, count, _ :: rest => ptyModesWellFormedAux 2 count rest
  | 2, _, [] => False
  | 2, count, _ :: rest => ptyModesWellFormedAux 3 count rest
  | 3, _, [] => False
  | 3, count, _ :: rest => ptyModesWellFormedAux 4 count rest
  | 4, _, [] => False
  | 4, count, _ :: rest => ptyModesWellFormedAux 0 (count + 1) rest
  | _ + 5, _, _ => False

def ptyModesWellFormed (count : Nat) (bs : List Nat) : Prop :=
  ptyModesWellFormedAux 0 count bs

/-- H01 (`CVE-2026-116794`, `russh/src/keys/agent/server.rs`): `try_sign` enforces
    `Agent::confirm` on every key carrying `Constraint::Confirm`. -/
def AgentConfirmSafe (fn : Bool → Bool → Bool → Bool) : Prop :=
  ∀ keyPresent needsConfirm confirmOk,
    ((keyPresent = false ∨ (needsConfirm = true ∧ confirmOk = false)) →
      fn keyPresent needsConfirm confirmOk = false) ∧
    (keyPresent = true → (needsConfirm = false ∨ confirmOk = true) →
      fn true needsConfirm confirmOk = true)

/-- H02a (`CVE-2026-128088`, `russh/src/keys/agent/server.rs`): synchronous post-await
    sign commit gate denies signing whenever confirmation failed, agent is locked,
    or key is absent/expired. -/
def AgentCommitGateSafe (fn : Bool → Bool → Bool → Bool → Bool) : Prop :=
  ∀ confirmOk locked keyPresent keyAlive,
    ((confirmOk = false ∨ locked = true ∨ keyPresent = false ∨ keyAlive = false) →
      fn confirmOk locked keyPresent keyAlive = false) ∧
    (fn true false true true = true)

/-- H02b (`CVE-2026-128088`, `russh/src/keys/agent/server.rs`): `Connection::lock`
    refuses double-lock password append and empty passwords. -/
def AgentLockNoAppendSafe (fn : Bool → Bool → Bool) : Prop :=
  ∀ alreadyLocked passwordEmpty,
    ((alreadyLocked = true ∨ passwordEmpty = true) → fn alreadyLocked passwordEmpty = false) ∧
    (fn false false = true)

/-- H02c (`CVE-2026-128088`): operational reachability safety property for the async
    agent signing and locking state machine. -/
def AgentLockRaceInvariant (signedWhileLocked doubleLocked : Bool) : Prop :=
  signedWhileLocked = false ∧ doubleLocked = false

/-- H03 (`CVE-2026-116696`, `russh/src/keys/agent/server.rs`): `add_key` rejects
    duplicate lifetimes and unknown tags, and deduplicates `Constraint::Confirm` so
    stored cardinality is bounded by `2`. -/
def AgentConstraintDedupSafe (fn : List Nat → Option Nat) : Prop :=
  ∀ tags,
    (¬ validConstraintTags false tags → fn tags = none) ∧
    (validConstraintTags false tags →
      fn tags = some (expectedConstraintCard tags) ∧ expectedConstraintCard tags ≤ 2)

/-- H04 (`R04`, `russh/src/keys/agent/server.rs`): `KeyStore::purge_expired` enforces
    strict expiry `nowTick < grantTick + ttl` for lifetime-constrained keys. -/
def AgentLifetimeExpirySafe (fn : Bool → Nat → Nat → Nat → Bool) : Prop :=
  ∀ hasExpiry grantTick ttl nowTick,
    (hasExpiry = false → fn false grantTick ttl nowTick = true) ∧
    (hasExpiry = true → grantTick + ttl ≤ nowTick → fn true grantTick ttl nowTick = false) ∧
    (hasExpiry = true → nowTick < grantTick + ttl → fn true grantTick ttl nowTick = true)

/-- H05a (`CVE-2026-102822`, `russh/src/negotiation.rs`): MAC-requiring block ciphers
    (CTR/CBC/3DES) must never negotiate `mac=none`, explicitly or via fallback. -/
def CipherMacNegotiationSafe (fn : Bool → Bool → Bool → Bool) : Prop :=
  ∀ cipherNeedsMac hasCommonMac selectedIsNone,
    (cipherNeedsMac = true → (hasCommonMac = false ∨ selectedIsNone = true) →
      fn true hasCommonMac selectedIsNone = false) ∧
    (cipherNeedsMac = true → hasCommonMac = true → selectedIsNone = false →
      fn true true false = true) ∧
    (cipherNeedsMac = false → fn false hasCommonMac selectedIsNone = true)

/-- H05b (`CVE-2026-102822`, `russh/src/cipher/mod.rs`): `cipher::read` rejects
    decoded packets whose total wire size `len + 4 + tagLen` is smaller than the
    already-read initial block probe length `probeLen`. -/
def CipherPacketProbeFloorSafe (fn : Nat → Nat → Nat → Bool) : Prop :=
  ∀ pktLen tagLen probeLen,
    (pktLen + 4 + tagLen < probeLen → fn pktLen tagLen probeLen = false) ∧
    (probeLen ≤ pktLen + 4 + tagLen → fn pktLen tagLen probeLen = true)

/-- H06 (`CVE-2026-116775`, `pageant/src/wmmessage.rs`): `PageantStream` caps
    peer-controlled 4-byte BE32 length-prefixed frames to `frameLen + 4 <= maxMsgLen`
    before buffering. -/
def PageantFrameCapSafe (fn : Nat → Nat → Bool) : Prop :=
  ∀ frameLen maxMsgLen,
    (maxMsgLen < frameLen + 4 → fn frameLen maxMsgLen = false) ∧
    (frameLen + 4 ≤ maxMsgLen → fn frameLen maxMsgLen = true)

/-- H07 (`CVE-2026-102820`, `pageant/src/wmmessage.rs`): `MemoryMap::read` checks
    overflow-free `pos + n <= wordBound` and `pos + n <= length` before copying. -/
def PageantMmapReadSafe (fn : Nat → Nat → Nat → Nat → Bool) : Prop :=
  ∀ pos n length wordBound,
    ((wordBound < pos + n ∨ length < pos + n) → fn pos n length wordBound = false) ∧
    (pos + n ≤ wordBound → pos + n ≤ length → fn pos n length wordBound = true)

/-- H08 (`CVE-2026-102824`, `russh/src/kex/{curve25519,hybrid_mlkem}.rs`): reject
    non-contributory all-zero 32-byte X25519 shared secrets (and non-32-byte slices). -/
def X25519SharedSecretSafe (fn : List Nat → Bool) : Prop :=
  ∀ shared,
    ((shared.length ≠ 32 ∨ allZeroBytes shared) → fn shared = false) ∧
    (shared.length = 32 → ¬ allZeroBytes shared → fn shared = true)

/-- H09 (`CVE-2026-102823`, `russh/src/{session,client/encrypted,server/encrypted}.rs`):
    channel-scoped callbacks execute strictly for established (present and confirmed) channels. -/
def ChannelCallbackEstablishedSafe (fn : Bool → Bool → Bool) : Prop :=
  ∀ inTable confirmed,
    ((inTable = false ∨ confirmed = false) → fn inTable confirmed = false) ∧
    (fn true true = true)

/-- H10 (`CVE-2026-116774`, `russh/src/parsing.rs`): reject peer-declared zero
    `maximum_packet_size` in `CHANNEL_OPEN` and `CHANNEL_OPEN_CONFIRMATION`. -/
def ChannelMaxPacketPositiveSafe (fn : Nat → Bool) : Prop :=
  ∀ maxPacketSize,
    (maxPacketSize = 0 → fn 0 = false) ∧
    (0 < maxPacketSize → fn maxPacketSize = true)

/-- H11 (`CVE-2026-73489`, `russh/src/server/encrypted.rs`): `pty-req` terminal-mode
    parser returns `some i` with `i <= 130` iff the mode byte stream is well-formed and
    bounded to at most 130 records, preventing post-auth slice-out-of-bounds panic. -/
def PtyModesBoundSafe (fn : List Nat → Option Nat) : Prop :=
  ∀ bs,
    (¬ ptyModesWellFormed 0 bs → fn bs = none) ∧
    (ptyModesWellFormed 0 bs → ∃ i, fn bs = some i ∧ i ≤ 130)

/-- H12a (`R12`, `russh/src/{session,client/encrypted,server/encrypted}.rs`):
    `CHANNEL_OPEN_CONFIRMATION` and `CHANNEL_OPEN_FAILURE` apply strictly to pending
    (present and unconfirmed) local channel opens. -/
def ChannelOpenReplyPendingSafe (fn : Bool → Bool → Bool) : Prop :=
  ∀ inTable confirmed,
    ((inTable = false ∨ confirmed = true) → fn inTable confirmed = false) ∧
    (fn true false = true)

/-- H12b (`R12` + `CVE-2026-102823`): operational reachability safety property for the
    joint SSH channel lifecycle state machine. -/
def ChannelLifecycleInvariant
    (callbackOnUnestablished confirmedNonPending failureToreDownEstablished : Bool) : Prop :=
  callbackOnUnestablished = false ∧
  confirmedNonPending = false ∧
  failureToreDownEstablished = false

end RusshCodeCert.Spec

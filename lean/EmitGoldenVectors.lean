/-
  EmitGoldenVectors — Deterministic Lean-to-Rust Golden Vector Generator for RusshCodeCert
  Consumes `ConstellationCore.WireJson` JSON combinators (`jObj`, `jField`, `jArr`, `jStr`,
  `jNat`, `jBool`, `jNatList`) and evaluates the verified Tier-2 executable models directly.
  Pure-Init Lean 4.37.0 (0 Mathlib, single trailing LF, honors `--stdout`).
-/
import RusshCodeCert

open ConstellationCore.WireJson
open RusshCodeCert.Spec
open RusshCodeCert.Spec.SlotAAgentSignIsolation
open RusshCodeCert.Spec.SlotBWireKexCipher
open RusshCodeCert.Spec.SlotCSessionChannelLimits
open RusshCodeCert.BugInjection.Historical.H11

private def wordBoundU64 : Nat := 18446744073709551615

private def allZero32 : List Nat :=
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
   0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]

private def nonZero32A : List Nat :=
  [7, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
   16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]

private def nonZero32B : List Nat :=
  [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
   0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]

private def buildPtyBytes (numRecs : Nat) (terminated trailingAfterEnd truncatedTail : Bool) : List Nat :=
  let rec go : Nat → List Nat
    | 0 =>
      if truncatedTail then [1, 0, 0]
      else if terminated then
        if trailingAfterEnd then [0, 1] else [0]
      else []
    | n + 1 => 1 :: 0 :: 0 :: 0 :: 0 :: go n
  go numRecs

private def h01Rows : List H01Vector :=
  [ { id := "h01_01", keyPresent := true,  needsConfirm := true,  confirmOk := true,  expected := agentConfirmGate true true true }
  , { id := "h01_02", keyPresent := true,  needsConfirm := true,  confirmOk := false, expected := agentConfirmGate true true false }
  , { id := "h01_03", keyPresent := true,  needsConfirm := false, confirmOk := true,  expected := agentConfirmGate true false true }
  , { id := "h01_04", keyPresent := true,  needsConfirm := false, confirmOk := false, expected := agentConfirmGate true false false }
  , { id := "h01_05", keyPresent := false, needsConfirm := true,  confirmOk := true,  expected := agentConfirmGate false true true }
  , { id := "h01_06", keyPresent := false, needsConfirm := true,  confirmOk := false, expected := agentConfirmGate false true false }
  , { id := "h01_07", keyPresent := false, needsConfirm := false, confirmOk := true,  expected := agentConfirmGate false false true }
  , { id := "h01_08", keyPresent := false, needsConfirm := false, confirmOk := false, expected := agentConfirmGate false false false }
  ]

private def h02Rows : List H02Vector :=
  [ { id := "h02_01", kind := "sign_commit", confirmOk := true,  locked := false, keyPresent := true,  keyAlive := true,  passwordEmpty := false, expected := agentCommitGate true false true true }
  , { id := "h02_02", kind := "sign_commit", confirmOk := true,  locked := true,  keyPresent := true,  keyAlive := true,  passwordEmpty := false, expected := agentCommitGate true true true true }
  , { id := "h02_03", kind := "sign_commit", confirmOk := true,  locked := false, keyPresent := false, keyAlive := true,  passwordEmpty := false, expected := agentCommitGate true false false true }
  , { id := "h02_04", kind := "sign_commit", confirmOk := true,  locked := false, keyPresent := true,  keyAlive := false, passwordEmpty := false, expected := agentCommitGate true false true false }
  , { id := "h02_05", kind := "sign_commit", confirmOk := false, locked := false, keyPresent := true,  keyAlive := true,  passwordEmpty := false, expected := agentCommitGate false false true true }
  , { id := "h02_06", kind := "sign_commit", confirmOk := false, locked := true,  keyPresent := false, keyAlive := false, passwordEmpty := false, expected := agentCommitGate false true false false }
  , { id := "h02_07", kind := "lock_op",     confirmOk := true,  locked := false, keyPresent := true,  keyAlive := true,  passwordEmpty := false, expected := agentLockGate false false }
  , { id := "h02_08", kind := "lock_op",     confirmOk := true,  locked := true,  keyPresent := true,  keyAlive := true,  passwordEmpty := false, expected := agentLockGate true false }
  , { id := "h02_09", kind := "lock_op",     confirmOk := true,  locked := false, keyPresent := true,  keyAlive := true,  passwordEmpty := true,  expected := agentLockGate false true }
  , { id := "h02_10", kind := "lock_op",     confirmOk := true,  locked := true,  keyPresent := true,  keyAlive := true,  passwordEmpty := true,  expected := agentLockGate true true }
  ]

private def mkH03 (id : String) (tags : List Nat) : H03Vector :=
  match parseConstraintsLen tags with
  | none => { id := id, tags := tags, expectedAccepted := false, expectedStoredLen := 0 }
  | some k => { id := id, tags := tags, expectedAccepted := true, expectedStoredLen := k }

private def h03Rows : List H03Vector :=
  [ mkH03 "h03_01" []
  , mkH03 "h03_02" [1]
  , mkH03 "h03_03" [2]
  , mkH03 "h03_04" [2, 2]
  , mkH03 "h03_05" [2, 2, 2, 2, 2]
  , mkH03 "h03_06" [1, 2, 2, 2]
  , mkH03 "h03_07" [1, 1]
  , mkH03 "h03_08" [1, 2, 1]
  , mkH03 "h03_09" [99]
  , mkH03 "h03_10" [2, 42]
  ]

private def h04Rows : List H04Vector :=
  [ { id := "h04_01", hasExpiry := false, grantTick := 100, ttl := 0,    nowTick := 999, expected := agentKeyAlive false 100 0 999 }
  , { id := "h04_02", hasExpiry := true,  grantTick := 100, ttl := 3600, nowTick := 100, expected := agentKeyAlive true 100 3600 100 }
  , { id := "h04_03", hasExpiry := true,  grantTick := 100, ttl := 3600, nowTick := 3699, expected := agentKeyAlive true 100 3600 3699 }
  , { id := "h04_04", hasExpiry := true,  grantTick := 0,   ttl := 60,   nowTick := 59,  expected := agentKeyAlive true 0 60 59 }
  , { id := "h04_05", hasExpiry := true,  grantTick := 100, ttl := 60,   nowTick := 160, expected := agentKeyAlive true 100 60 160 }
  , { id := "h04_06", hasExpiry := true,  grantTick := 100, ttl := 60,   nowTick := 161, expected := agentKeyAlive true 100 60 161 }
  , { id := "h04_07", hasExpiry := true,  grantTick := 100, ttl := 0,    nowTick := 100, expected := agentKeyAlive true 100 0 100 }
  , { id := "h04_08", hasExpiry := true,  grantTick := 100, ttl := 0,    nowTick := 105, expected := agentKeyAlive true 100 0 105 }
  ]

private def h05Rows : List H05Vector :=
  [ { id := "h05_01", kind := "mac_neg", cipherName := "aes256-ctr", macName := "none",
      cipherNeedsMac := true, hasCommonMac := true, selectedIsNone := true,
      pktLen := 0, tagLen := 0, probeLen := 0, expected := selectMacGate true true true }
  , { id := "h05_02", kind := "mac_neg", cipherName := "aes128-ctr", macName := "none",
      cipherNeedsMac := true, hasCommonMac := true, selectedIsNone := true,
      pktLen := 0, tagLen := 0, probeLen := 0, expected := selectMacGate true true true }
  , { id := "h05_03", kind := "mac_neg", cipherName := "aes256-cbc", macName := "none",
      cipherNeedsMac := true, hasCommonMac := true, selectedIsNone := true,
      pktLen := 0, tagLen := 0, probeLen := 0, expected := selectMacGate true true true }
  , { id := "h05_04", kind := "mac_neg", cipherName := "aes128-cbc", macName := "none",
      cipherNeedsMac := true, hasCommonMac := false, selectedIsNone := true,
      pktLen := 0, tagLen := 0, probeLen := 0, expected := selectMacGate true false true }
  , { id := "h05_05", kind := "mac_neg", cipherName := "aes256-ctr", macName := "hmac-sha2-256",
      cipherNeedsMac := true, hasCommonMac := true, selectedIsNone := false,
      pktLen := 0, tagLen := 0, probeLen := 0, expected := selectMacGate true true false }
  , { id := "h05_06", kind := "mac_neg", cipherName := "aes128-cbc", macName := "hmac-sha2-512",
      cipherNeedsMac := true, hasCommonMac := true, selectedIsNone := false,
      pktLen := 0, tagLen := 0, probeLen := 0, expected := selectMacGate true true false }
  , { id := "h05_07", kind := "mac_neg", cipherName := "chacha20-poly1305@openssh.com", macName := "none",
      cipherNeedsMac := false, hasCommonMac := true, selectedIsNone := true,
      pktLen := 0, tagLen := 0, probeLen := 0, expected := selectMacGate false true true }
  , { id := "h05_08", kind := "mac_neg", cipherName := "aes256-gcm@openssh.com", macName := "none",
      cipherNeedsMac := false, hasCommonMac := false, selectedIsNone := true,
      pktLen := 0, tagLen := 0, probeLen := 0, expected := selectMacGate false false true }
  , { id := "h05_09", kind := "probe_floor", cipherName := "aes256-ctr", macName := "hmac-sha2-256",
      cipherNeedsMac := true, hasCommonMac := true, selectedIsNone := false,
      pktLen := 12, tagLen := 0, probeLen := 16, expected := cipherPacketProbeFloor 12 0 16 }
  , { id := "h05_10", kind := "probe_floor", cipherName := "3des-cbc", macName := "hmac-sha2-256-etm@openssh.com",
      cipherNeedsMac := true, hasCommonMac := true, selectedIsNone := false,
      pktLen := 8, tagLen := 32, probeLen := 16, expected := cipherPacketProbeFloor 8 32 16 }
  , { id := "h05_11", kind := "probe_floor", cipherName := "aes256-ctr", macName := "none",
      cipherNeedsMac := true, hasCommonMac := true, selectedIsNone := true,
      pktLen := 4, tagLen := 0, probeLen := 16, expected := cipherPacketProbeFloor 4 0 16 }
  , { id := "h05_12", kind := "probe_floor", cipherName := "aes256-ctr", macName := "none",
      cipherNeedsMac := true, hasCommonMac := true, selectedIsNone := true,
      pktLen := 0, tagLen := 0, probeLen := 16, expected := cipherPacketProbeFloor 0 0 16 }
  ]

private def h06Rows : List H06Vector :=
  [ { id := "h06_01", frameLen := 4,          maxMsgLen := 8192, expected := pageantFrameAllowed 4 8192 }
  , { id := "h06_02", frameLen := 1,          maxMsgLen := 8192, expected := pageantFrameAllowed 1 8192 }
  , { id := "h06_03", frameLen := 100,        maxMsgLen := 8192, expected := pageantFrameAllowed 100 8192 }
  , { id := "h06_04", frameLen := 4096,       maxMsgLen := 8192, expected := pageantFrameAllowed 4096 8192 }
  , { id := "h06_05", frameLen := 8188,       maxMsgLen := 8192, expected := pageantFrameAllowed 8188 8192 }
  , { id := "h06_06", frameLen := 8189,       maxMsgLen := 8192, expected := pageantFrameAllowed 8189 8192 }
  , { id := "h06_07", frameLen := 8192,       maxMsgLen := 8192, expected := pageantFrameAllowed 8192 8192 }
  , { id := "h06_08", frameLen := 16384,      maxMsgLen := 8192, expected := pageantFrameAllowed 16384 8192 }
  , { id := "h06_09", frameLen := 65536,      maxMsgLen := 8192, expected := pageantFrameAllowed 65536 8192 }
  , { id := "h06_10", frameLen := 4294967292, maxMsgLen := 8192, expected := pageantFrameAllowed 4294967292 8192 }
  ]

private def h07Rows : List H07Vector :=
  [ { id := "h07_01", pos := 0,    readLen := 4,                    mapLen := 8192, wordBound := wordBoundU64, expected := pageantMmapReadAllowed 0 4 8192 wordBoundU64 }
  , { id := "h07_02", pos := 4,    readLen := 0,                    mapLen := 8192, wordBound := wordBoundU64, expected := pageantMmapReadAllowed 4 0 8192 wordBoundU64 }
  , { id := "h07_03", pos := 4,    readLen := 100,                  mapLen := 8192, wordBound := wordBoundU64, expected := pageantMmapReadAllowed 4 100 8192 wordBoundU64 }
  , { id := "h07_04", pos := 4,    readLen := 8188,                 mapLen := 8192, wordBound := wordBoundU64, expected := pageantMmapReadAllowed 4 8188 8192 wordBoundU64 }
  , { id := "h07_05", pos := 8192, readLen := 0,                    mapLen := 8192, wordBound := wordBoundU64, expected := pageantMmapReadAllowed 8192 0 8192 wordBoundU64 }
  , { id := "h07_06", pos := 4,    readLen := 8189,                 mapLen := 8192, wordBound := wordBoundU64, expected := pageantMmapReadAllowed 4 8189 8192 wordBoundU64 }
  , { id := "h07_07", pos := 8192, readLen := 1,                    mapLen := 8192, wordBound := wordBoundU64, expected := pageantMmapReadAllowed 8192 1 8192 wordBoundU64 }
  , { id := "h07_08", pos := 8193, readLen := 0,                    mapLen := 8192, wordBound := wordBoundU64, expected := pageantMmapReadAllowed 8193 0 8192 wordBoundU64 }
  , { id := "h07_09", pos := 0,    readLen := 8193,                 mapLen := 8192, wordBound := wordBoundU64, expected := pageantMmapReadAllowed 0 8193 8192 wordBoundU64 }
  , { id := "h07_10", pos := 4,    readLen := 18446744073709551614, mapLen := 8192, wordBound := wordBoundU64, expected := pageantMmapReadAllowed 4 18446744073709551614 8192 wordBoundU64 }
  ]

private def h08Rows : List H08Vector :=
  [ { id := "h08_01", kexAlgo := "curve25519",     pointKind := "zero",          sharedBytes := allZero32,  expected := x25519SharedSecretValid allZero32 }
  , { id := "h08_02", kexAlgo := "curve25519",     pointKind := "order2",        sharedBytes := allZero32,  expected := x25519SharedSecretValid allZero32 }
  , { id := "h08_03", kexAlgo := "curve25519",     pointKind := "order4",        sharedBytes := allZero32,  expected := x25519SharedSecretValid allZero32 }
  , { id := "h08_04", kexAlgo := "curve25519",     pointKind := "order8",        sharedBytes := allZero32,  expected := x25519SharedSecretValid allZero32 }
  , { id := "h08_05", kexAlgo := "curve25519",     pointKind := "valid_clamped", sharedBytes := nonZero32A, expected := x25519SharedSecretValid nonZero32A }
  , { id := "h08_06", kexAlgo := "curve25519",     pointKind := "valid_clamped", sharedBytes := nonZero32B, expected := x25519SharedSecretValid nonZero32B }
  , { id := "h08_07", kexAlgo := "mlkem768x25519", pointKind := "zero",          sharedBytes := allZero32,  expected := x25519SharedSecretValid allZero32 }
  , { id := "h08_08", kexAlgo := "mlkem768x25519", pointKind := "order2",        sharedBytes := allZero32,  expected := x25519SharedSecretValid allZero32 }
  , { id := "h08_09", kexAlgo := "mlkem768x25519", pointKind := "valid_clamped", sharedBytes := nonZero32A, expected := x25519SharedSecretValid nonZero32A }
  , { id := "h08_10", kexAlgo := "mlkem768x25519", pointKind := "valid_clamped", sharedBytes := nonZero32B, expected := x25519SharedSecretValid nonZero32B }
  ]

private def h09Rows : List H09Vector :=
  [ { id := "h09_01", msgKind := "data",          inTable := true,  confirmed := true,  expected := isEstablishedChannel true true }
  , { id := "h09_02", msgKind := "eof",           inTable := true,  confirmed := true,  expected := isEstablishedChannel true true }
  , { id := "h09_03", msgKind := "close",         inTable := true,  confirmed := true,  expected := isEstablishedChannel true true }
  , { id := "h09_04", msgKind := "exec",          inTable := true,  confirmed := true,  expected := isEstablishedChannel true true }
  , { id := "h09_05", msgKind := "window_adjust", inTable := true,  confirmed := true,  expected := isEstablishedChannel true true }
  , { id := "h09_06", msgKind := "data",          inTable := false, confirmed := false, expected := isEstablishedChannel false false }
  , { id := "h09_07", msgKind := "eof",           inTable := false, confirmed := false, expected := isEstablishedChannel false false }
  , { id := "h09_08", msgKind := "close",         inTable := false, confirmed := false, expected := isEstablishedChannel false false }
  , { id := "h09_09", msgKind := "exec",          inTable := true,  confirmed := false, expected := isEstablishedChannel true false }
  , { id := "h09_10", msgKind := "window_adjust", inTable := true,  confirmed := false, expected := isEstablishedChannel true false }
  ]

private def h10Rows : List H10Vector :=
  [ { id := "h10_01", msgKind := "channel_open",              maxPacketSize := 0,      expected := channelMaxPacketValid 0 }
  , { id := "h10_02", msgKind := "channel_open",              maxPacketSize := 1,      expected := channelMaxPacketValid 1 }
  , { id := "h10_03", msgKind := "channel_open",              maxPacketSize := 32768,  expected := channelMaxPacketValid 32768 }
  , { id := "h10_04", msgKind := "channel_open",              maxPacketSize := 262144, expected := channelMaxPacketValid 262144 }
  , { id := "h10_05", msgKind := "channel_open_confirmation", maxPacketSize := 0,      expected := channelMaxPacketValid 0 }
  , { id := "h10_06", msgKind := "channel_open_confirmation", maxPacketSize := 1,      expected := channelMaxPacketValid 1 }
  , { id := "h10_07", msgKind := "channel_open_confirmation", maxPacketSize := 32768,  expected := channelMaxPacketValid 32768 }
  , { id := "h10_08", msgKind := "channel_open_confirmation", maxPacketSize := 65536,  expected := channelMaxPacketValid 65536 }
  ]

private def mkH11 (id : String) (numRecs : Nat) (term trail trunc : Bool) : H11Vector :=
  let bs := buildPtyBytes numRecs term trail trunc
  match parsePtyModes bs with
  | none =>
    { id := id, numRecords := numRecs, terminated := term,
      trailingAfterEnd := trail, truncatedTail := trunc,
      expectedAccepted := false, expectedCount := 0 }
  | some k =>
    { id := id, numRecords := numRecs, terminated := term,
      trailingAfterEnd := trail, truncatedTail := trunc,
      expectedAccepted := true, expectedCount := k }

private def h11Rows : List H11Vector :=
  [ mkH11 "h11_01" 0   true  false false
  , mkH11 "h11_02" 1   true  false false
  , mkH11 "h11_03" 10  true  false false
  , mkH11 "h11_04" 130 true  false false
  , mkH11 "h11_05" 131 true  false false
  , mkH11 "h11_06" 150 true  false false
  , mkH11 "h11_07" 1   true  true  false
  , mkH11 "h11_08" 1   false false true
  ]

private def h12Rows : List H12Vector :=
  [ { id := "h12_01", replyKind := "open_confirmation", inTable := true,  confirmed := false, expected := isPendingChannelOpen true false }
  , { id := "h12_02", replyKind := "open_confirmation", inTable := true,  confirmed := true,  expected := isPendingChannelOpen true true }
  , { id := "h12_03", replyKind := "open_confirmation", inTable := false, confirmed := false, expected := isPendingChannelOpen false false }
  , { id := "h12_04", replyKind := "open_confirmation", inTable := false, confirmed := true,  expected := isPendingChannelOpen false true }
  , { id := "h12_05", replyKind := "open_failure",      inTable := true,  confirmed := false, expected := isPendingChannelOpen true false }
  , { id := "h12_06", replyKind := "open_failure",      inTable := true,  confirmed := true,  expected := isPendingChannelOpen true true }
  , { id := "h12_07", replyKind := "open_failure",      inTable := false, confirmed := false, expected := isPendingChannelOpen false false }
  , { id := "h12_08", replyKind := "open_failure",      inTable := false, confirmed := true,  expected := isPendingChannelOpen false true }
  ]

private def serH01 (v : H01Vector) : String :=
  jObj [ jField "id" (jStr v.id)
       , jField "key_present" (jBool v.keyPresent)
       , jField "needs_confirm" (jBool v.needsConfirm)
       , jField "confirm_ok" (jBool v.confirmOk)
       , jField "expected" (jBool v.expected) ]

private def serH02 (v : H02Vector) : String :=
  jObj [ jField "id" (jStr v.id)
       , jField "kind" (jStr v.kind)
       , jField "confirm_ok" (jBool v.confirmOk)
       , jField "locked" (jBool v.locked)
       , jField "key_present" (jBool v.keyPresent)
       , jField "key_alive" (jBool v.keyAlive)
       , jField "password_empty" (jBool v.passwordEmpty)
       , jField "expected" (jBool v.expected) ]

private def serH03 (v : H03Vector) : String :=
  jObj [ jField "id" (jStr v.id)
       , jField "tags" (jNatList v.tags)
       , jField "expected_accepted" (jBool v.expectedAccepted)
       , jField "expected_stored_len" (jNat v.expectedStoredLen) ]

private def serH04 (v : H04Vector) : String :=
  jObj [ jField "id" (jStr v.id)
       , jField "has_expiry" (jBool v.hasExpiry)
       , jField "grant_tick" (jNat v.grantTick)
       , jField "ttl" (jNat v.ttl)
       , jField "now_tick" (jNat v.nowTick)
       , jField "expected" (jBool v.expected) ]

private def serH05 (v : H05Vector) : String :=
  jObj [ jField "id" (jStr v.id)
       , jField "kind" (jStr v.kind)
       , jField "cipher_name" (jStr v.cipherName)
       , jField "mac_name" (jStr v.macName)
       , jField "cipher_needs_mac" (jBool v.cipherNeedsMac)
       , jField "has_common_mac" (jBool v.hasCommonMac)
       , jField "selected_is_none" (jBool v.selectedIsNone)
       , jField "pkt_len" (jNat v.pktLen)
       , jField "tag_len" (jNat v.tagLen)
       , jField "probe_len" (jNat v.probeLen)
       , jField "expected" (jBool v.expected) ]

private def serH06 (v : H06Vector) : String :=
  jObj [ jField "id" (jStr v.id)
       , jField "frame_len" (jNat v.frameLen)
       , jField "max_msg_len" (jNat v.maxMsgLen)
       , jField "expected" (jBool v.expected) ]

private def serH07 (v : H07Vector) : String :=
  jObj [ jField "id" (jStr v.id)
       , jField "pos" (jNat v.pos)
       , jField "read_len" (jNat v.readLen)
       , jField "map_len" (jNat v.mapLen)
       , jField "word_bound" (jNat v.wordBound)
       , jField "expected" (jBool v.expected) ]

private def serH08 (v : H08Vector) : String :=
  jObj [ jField "id" (jStr v.id)
       , jField "kex_algo" (jStr v.kexAlgo)
       , jField "point_kind" (jStr v.pointKind)
       , jField "shared_bytes_len" (jNat v.sharedBytes.length)
       , jField "expected" (jBool v.expected) ]

private def serH09 (v : H09Vector) : String :=
  jObj [ jField "id" (jStr v.id)
       , jField "msg_kind" (jStr v.msgKind)
       , jField "in_table" (jBool v.inTable)
       , jField "confirmed" (jBool v.confirmed)
       , jField "expected" (jBool v.expected) ]

private def serH10 (v : H10Vector) : String :=
  jObj [ jField "id" (jStr v.id)
       , jField "msg_kind" (jStr v.msgKind)
       , jField "max_packet_size" (jNat v.maxPacketSize)
       , jField "expected" (jBool v.expected) ]

private def serH11 (v : H11Vector) : String :=
  jObj [ jField "id" (jStr v.id)
       , jField "num_records" (jNat v.numRecords)
       , jField "terminated" (jBool v.terminated)
       , jField "trailing_after_end" (jBool v.trailingAfterEnd)
       , jField "truncated_tail" (jBool v.truncatedTail)
       , jField "expected_accepted" (jBool v.expectedAccepted)
       , jField "expected_count" (jNat v.expectedCount) ]

private def serH12 (v : H12Vector) : String :=
  jObj [ jField "id" (jStr v.id)
       , jField "reply_kind" (jStr v.replyKind)
       , jField "in_table" (jBool v.inTable)
       , jField "confirmed" (jBool v.confirmed)
       , jField "expected" (jBool v.expected) ]

private def totalVectors : Nat :=
  h01Rows.length + h02Rows.length + h03Rows.length + h04Rows.length +
  h05Rows.length + h06Rows.length + h07Rows.length + h08Rows.length +
  h09Rows.length + h10Rows.length + h11Rows.length + h12Rows.length

private def renderGoldenJson : String :=
  jObj
    [ jField "schema_version" (jStr "russh-golden-vectors-v1")
    , jField "upstream_repo" (jStr "https://github.com/Eugeny/russh")
    , jField "upstream_tag" (jStr "v0.67.1")
    , jField "upstream_commit" (jStr "44cdd087752f990b02e32ed6558c39050d3bc715")
    , jField "total_vectors" (jNat totalVectors)
    , jField "cases"
        (jObj
          [ jField "H01" (jArr (h01Rows.map serH01))
          , jField "H02" (jArr (h02Rows.map serH02))
          , jField "H03" (jArr (h03Rows.map serH03))
          , jField "H04" (jArr (h04Rows.map serH04))
          , jField "H05" (jArr (h05Rows.map serH05))
          , jField "H06" (jArr (h06Rows.map serH06))
          , jField "H07" (jArr (h07Rows.map serH07))
          , jField "H08" (jArr (h08Rows.map serH08))
          , jField "H09" (jArr (h09Rows.map serH09))
          , jField "H10" (jArr (h10Rows.map serH10))
          , jField "H11" (jArr (h11Rows.map serH11))
          , jField "H12" (jArr (h12Rows.map serH12))
          ])
    ] ++ "\n"

def main (args : List String) : IO Unit := do
  let out := renderGoldenJson
  match args with
  | ["--stdout"] => IO.print out
  | ["--out", path] => IO.FS.writeFile path out
  | [] => IO.print out
  | _ => IO.print out

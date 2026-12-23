/-
  RusshCodeCert.BugInjection.Historical.H04.Witness — Reverted H04 (R04, fix `753d239f57`)
  Models `russh/src/keys/agent/server.rs` without synchronous `KeyStore::purge_expired` expiry enforcement.
  Pure-Init Lean 4.37.0 (0 sorry, 0 axioms).
-/
import RusshCodeCert.Spec.SlotAAgentSignIsolation

namespace RusshCodeCert.BugInjection.Historical.H04

open RusshCodeCert.Spec.SlotAAgentSignIsolation

/-- Reverted key-liveness check: skips synchronous `expiry > now` purge, keeping expired keys live. -/
def buggyAgentKeyAlive (_hasExpiry : Bool) (_grantTick _ttl _nowTick : Nat) : Bool :=
  true

theorem buggy_keeps_zero_ttl_alive :
    buggyAgentKeyAlive true 100 0 100 = true := rfl

theorem clean_expires_zero_ttl :
    agentKeyAlive true 100 0 100 = false := rfl

end RusshCodeCert.BugInjection.Historical.H04

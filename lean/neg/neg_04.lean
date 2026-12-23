import RusshCodeCert.BugInjection.Historical.H04.Witness
-- Expected failure: reverted H04 keeps an expired zero-TTL key alive.
theorem neg_h04_false_safe :
    RusshCodeCert.BugInjection.Historical.H04.buggyAgentKeyAlive true 100 0 100 = false := by
  decide

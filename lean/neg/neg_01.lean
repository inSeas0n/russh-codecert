import RusshCodeCert.BugInjection.Historical.H01.Witness
-- Expected failure: reverted H01 fails to deny unconfirmed constrained signing.
theorem neg_h01_false_safe :
    RusshCodeCert.BugInjection.Historical.H01.buggyAgentConfirmGate true true false = false := by
  decide

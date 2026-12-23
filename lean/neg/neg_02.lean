import RusshCodeCert.BugInjection.Historical.H02.Witness
-- Expected failure: reverted H02 signs while agent is locked.
theorem neg_h02_false_safe :
    RusshCodeCert.BugInjection.Historical.H02.buggyAgentCommitGate true true true true = false := by
  decide

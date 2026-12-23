import RusshCodeCert.BugInjection.Historical.H05.Witness
-- Expected failure: reverted H05 permits MAC-requiring block cipher with mac=none.
theorem neg_h05_false_safe :
    RusshCodeCert.BugInjection.Historical.H05.buggySelectMacGate true true true = false := by
  decide

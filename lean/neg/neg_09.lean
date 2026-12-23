import RusshCodeCert.BugInjection.Historical.H09.Witness
-- Expected failure: reverted H09 dispatches callbacks on unconfirmed channel.
theorem neg_h09_false_safe :
    RusshCodeCert.BugInjection.Historical.H09.buggyIsEstablishedChannel true false = false := by
  decide

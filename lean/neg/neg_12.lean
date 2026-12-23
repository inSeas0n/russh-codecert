import RusshCodeCert.BugInjection.Historical.H12.Witness
-- Expected failure: reverted H12 treats already-confirmed channel as pending open.
theorem neg_h12_false_safe :
    RusshCodeCert.BugInjection.Historical.H12.buggyIsPendingChannelOpen true true = false := by
  decide

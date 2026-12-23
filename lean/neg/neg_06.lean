import RusshCodeCert.BugInjection.Historical.H06.Witness
-- Expected failure: reverted H06 accepts oversized 8189-byte Pageant frame (> 8192 total).
theorem neg_h06_false_safe :
    RusshCodeCert.BugInjection.Historical.H06.buggyPageantFrameAllowed 8189 8192 = false := by
  decide

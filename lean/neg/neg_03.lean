import RusshCodeCert.BugInjection.Historical.H03.Witness
-- Expected failure: reverted H03 allocates 3 entries instead of deduplicating to 1.
theorem neg_h03_false_safe :
    RusshCodeCert.BugInjection.Historical.H03.buggyParseConstraintsLen [2, 2, 2] = some 1 := by
  decide

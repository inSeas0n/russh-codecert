import RusshCodeCert.BugInjection.Historical.H11.Witness
-- Expected failure: reverted H11 accepts 131st pty-req record past capacity 130 instead of rejecting.
theorem neg_h11_false_safe :
    RusshCodeCert.BugInjection.Historical.H11.buggyParsePtyModesAux 130
      (RusshCodeCert.BugInjection.Historical.H11.mkPtyRecords 1) = none := by
  decide

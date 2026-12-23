import RusshCodeCert.BugInjection.Historical.H08.Witness
-- Expected failure: reverted H08 accepts all-zero non-contributory 32-byte X25519 secret.
theorem neg_h08_false_safe :
    RusshCodeCert.BugInjection.Historical.H08.buggyX25519SharedSecretValid
      RusshCodeCert.BugInjection.Historical.H08.witnessAllZero32 = false := by
  decide

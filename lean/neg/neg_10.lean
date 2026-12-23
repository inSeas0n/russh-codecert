import RusshCodeCert.BugInjection.Historical.H10.Witness
-- Expected failure: reverted H10 accepts zero maximum_packet_size.
theorem neg_h10_false_safe :
    RusshCodeCert.BugInjection.Historical.H10.buggyChannelMaxPacketValid 0 = false := by
  decide

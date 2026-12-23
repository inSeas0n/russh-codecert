import RusshCodeCert.BugInjection.Historical.H07.Witness
-- Expected failure: reverted H07 allows out-of-bounds Pageant MemoryMap::read.
theorem neg_h07_false_safe :
    RusshCodeCert.BugInjection.Historical.H07.buggyPageantMmapReadAllowed 4 8189 8192 18446744073709551615 = false := by
  decide

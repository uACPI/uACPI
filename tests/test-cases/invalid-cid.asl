// Name: An invalid _CID is rejected
// Expect: str => check-invalid-cid

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Method (MAIN) {
        // Skip for non-uacpi test runners
        Return ("check-invalid-cid")
    }

    Name (CID0, Package { "TEST0001", Buffer { 1, 2, 3 } })
    Name (CID1, Package { Package { "TEST0001" } })
    Name (CID2, Package { "TEST0001", 0x020CD041 })

    Device (DEV0) {
        Name (_HID, "TEST0000")
        Method (_CID) { Return (CID0) }
    }

    Device (DEV1) {
        Name (_HID, "TEST0000")
        Method (_CID) { Return (CID1) }
    }

    Device (DEV2) {
        Name (_HID, "TEST0000")
        Method (_CID) { Return (CID2) }
    }
}

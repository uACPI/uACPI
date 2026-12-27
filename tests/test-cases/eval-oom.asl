// Name: Evaluation recovers from a failed allocation
// Expect: str => check-eval-handles-oom

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Method (MAIN) {
        // Skip for non-uacpi test runners
        Return ("check-eval-handles-oom")
    }

    Name (PKG0, Package { 1, "abc", Package { 2, Buffer { 1, 2, 3 } } })

    Method (RPKG) {
        Return (PKG0)
    }

    Method (RLCL) {
        Local0 = PKG0
        Local1 = Package { "abc", Package { 1 } }
        Return (Local0)
    }

    Device (DEV0) {
        Name (_HID, "TEST0000")
        Name (_CID, Package { "TEST0001", 0x020CD041 })
    }
}

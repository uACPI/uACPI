// Name: Public API works for nodes that AML has overwritten or removed
// Expect: str => check-namespace-node-lifetime

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Method (MAIN) {
        // Skip for non-uacpi test runners
        Return ("check-namespace-node-lifetime")
    }

    Device (DEV0) {
        Name (_HID, "TEST0000")
        Method (_UID) {
            CopyObject (One, \DEV0)
            Return ("0")
        }
    }

    Method (NTFY, 0, Serialized) {
        Device (\DEV1) {
            Name (_HID, "TEST0001")

            Device (DEV2) {
                Name (_HID, "TEST0002")
            }
        }

        Notify (\DEV1.DEV2, 0x80)
    }
}

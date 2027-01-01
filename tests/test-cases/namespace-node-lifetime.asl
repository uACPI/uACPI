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

    Device (DEV3) {
        Name (_HID, "TEST0003")
    }

    Event (EVT0)

    Method (ALIA, 0, Serialized) {
        Alias (\DEV3, \ALI0)
        Notify (\DEV3, 0x81)

        // The handler looks for the alias, and then lets us go on
        Wait (EVT0, 0xFFFF)
    }

    Method (DONE) {
        Signal (EVT0)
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

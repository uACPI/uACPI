// Name: Namespace nodes carry keyed user data
// Expect: str => check-namespace-node-user-data

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Method (MAIN) {
        Return ("check-namespace-node-user-data")
    }

    Device (DEV0) {
    }

    // The node of a method-local device is temporary
    Method (LOCL) {
        Device (LDEV) {
        }

        Notify (LDEV, 0x80)
    }
}

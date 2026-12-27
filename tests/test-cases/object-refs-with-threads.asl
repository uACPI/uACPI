// Name: Objects may be released by the host while AML overwrites them
// Expect: str => check-object-refs-with-threads

DefinitionBlock ("", "DSDT", 2, "uTEST", "OBJREFS0", 0xF0F0F0F0)
{
    Name (INTG, 0)

    Method (RINT) {
        Return (RefOf (INTG))
    }

    Method (OVER) {
        CopyObject (1, INTG)
    }

    Method (MAIN) {
        // Skip for non-uacpi test runners
        Return ("check-object-refs-with-threads")
    }
}

// Name: A nested package that is freed while its contents are in use
// Expect: int => 5

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    // Arg0 shares the contents of an element of the package that Arg1 frees
    Method (TEST, 2) {
        Arg1 = 0
        Return (DerefOf (Arg0[0]))
    }

    Method (MAIN) {
        Local0 = Package () { Package () { 5 } }
        Return (TEST (DerefOf (Local0[0]), RefOf (Local0)))
    }
}

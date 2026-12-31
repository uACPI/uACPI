// Name: An invalid _Sx package is rejected
// Expect: str => check-invalid-sleep-package

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Method (MAIN) {
        // Skip for non-uacpi test runners
        Return ("check-invalid-sleep-package")
    }

    Method (BADS) {
        Return (Package () { "abc" })
    }

    Method (_S3) {
        Return (Package () { 0x0305 })
    }

    Method (_S4) {
        Return (BADS ())
    }
}

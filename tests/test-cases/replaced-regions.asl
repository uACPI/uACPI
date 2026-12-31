// Name: Regions are replaced in the middle of an access
// Expect: str => check-replaced-regions

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Method (MAIN) {
        // Skip for non-uacpi test runners
        Return ("check-replaced-regions")
    }

    OperationRegion (FFHR, FFixedHW, 0, 0x10)

    Device (DEV0) {
        Name (_HID, "TEST0000")
        OperationRegion (REGN, 0x84, 0, 2)
        Field (REGN, ByteAcc, NoLock, Preserve) {
            FILD, 16
        }

        Method (READ) {
            Local0 = FILD
        }
        Method (REPL) {
            CopyObject (FFHR, REGN)
        }
    }

    Device (DEV1) {
        Name (_HID, "TEST0001")
        OperationRegion (REGN, 0x84, 0, 1)
        Field (REGN, ByteAcc, NoLock, Preserve) {
            FILD, 4
        }

        Method (WRIT) {
            FILD = 5
        }
        Method (REPL) {
            CopyObject (FFHR, REGN)
        }
    }
}

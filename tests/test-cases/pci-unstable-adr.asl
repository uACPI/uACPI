// Name: A PCI device with an _ADR that only succeeds at times
// Expect: int => 0

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Name (CNT0, 0)

    Method (BADR) {
        Return ("not an address")
    }

    Device (PCI0) {
        Name (_HID, EisaId ("PNP0A03"))

        Device (DEV0) {
            Name (_ADR, 0)

            Device (DEV1) {
                Method (_ADR, 0, Serialized) {
                    CNT0++
                    If (CNT0 & 1) {
                        Return (BADR ())
                    }
                    Return (0x10000)
                }

                OperationRegion (REGN, PCI_Config, 0, 4)
                Field (REGN, ByteAcc, NoLock) {
                    FILD, 8
                }
            }
        }
    }

    Method (MAIN) {
        Local0 = \PCI0.DEV0.DEV1.FILD
        Return (0)
    }
}

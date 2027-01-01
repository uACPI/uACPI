// Name: There is a limit to how deep _REG methods may nest
// Expect: int => 0

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Name (CNT, 0)

    /*
     * DefinitionBlock ("", "SSDT", 2, "uTEST", "RECURSE", 1)
     * {
     *     Device (QAAA) {
     *         Method (_REG, 2) {
     *             \LDNX ()
     *         }
     *         OperationRegion (REGN, PCI_Config, 0, 4)
     *     }
     * }
     */
    Name (TBL0, Buffer () {
        0x53, 0x53, 0x44, 0x54, 0x4C, 0x00, 0x00, 0x00,
        0x02, 0x83, 0x75, 0x54, 0x45, 0x53, 0x54, 0x00,
        0x52, 0x45, 0x43, 0x55, 0x52, 0x53, 0x45, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x49, 0x4E, 0x54, 0x4C,
        0x30, 0x09, 0x26, 0x20, 0xA0, 0x0A, 0x00, 0x15,
        0x5C, 0x4C, 0x44, 0x4E, 0x58, 0x08, 0x00, 0x5B,
        0x82, 0x1B, 0x51, 0x41, 0x41, 0x41, 0x14, 0x0B,
        0x5F, 0x52, 0x45, 0x47, 0x02, 0x5C, 0x4C, 0x44,
        0x4E, 0x58, 0x5B, 0x80, 0x52, 0x45, 0x47, 0x4E,
        0x02, 0x00, 0x0A, 0x04
    })

    // Loads the above with the next name for QAAA, whose _REG ends up here
    Method (LDNX, 0, NotSerialized) {
        If (CNT >= 0xFFF) {
            Return (0)
        }
        CNT++

        Local0 = 0x41 + ((CNT >> 8) & 0xF)
        Local1 = 0x41 + ((CNT >> 4) & 0xF)
        Local2 = 0x41 + (CNT & 0xF)

        // Keep the checksum the same by adjusting it accordingly
        TBL0[OFFS] = Local0
        TBL0[OFFS + 1] = Local1
        TBL0[OFFS + 2] = Local2
        TBL0[9] = (CSUM - Local0 - Local1 - Local2) & 0xFF

        Local3 = Load (TBL0)
        Return (0)
    }

    Name (OFFS, 0)
    Name (CSUM, 0)

    Method (MAIN, 0, Serialized) {
        // Find the last 3 characters of the name
        While (DerefOf (TBL0[OFFS]) != 0x51) {
            OFFS++
        }
        OFFS++
        CSUM = DerefOf (TBL0[9]) + (3 * 0x41)

        LDNX ()
        If (CNT < 2) {
            Return (1)
        }

        // This one is not nested in anything, so it still has to work
        Local0 = CNT
        LDNX ()
        If (CNT <= Local0) {
            Return (2)
        }

        Return (0)
    }
}

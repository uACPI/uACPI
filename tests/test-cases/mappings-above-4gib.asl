// Name: Mappings above 4 GiB fail with 32-bit physical addresses
// Expect: str => check-mappings-above-4gib

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Method (MAIN) {
        Return ("check-mappings-above-4gib")
    }

    OperationRegion (MHIG, SystemMemory, 0x100010000, 4)
    Field (MHIG, DWordAcc, NoLock, Preserve) {
        MHIF, 32
    }

    OperationRegion (IHIG, SystemIO, 0x100000900, 4)
    Field (IHIG, DWordAcc, NoLock, Preserve) {
        IHIF, 32
    }

    OperationRegion (THIG, SystemMemory, 0x100020000, 0x100)

    Device (HMEM) {
        Name (_ADR, 0)

        OperationRegion (HREG, SystemMemory, 0x100030000, 8)
        Field (HREG, DWordAcc, NoLock, Preserve) {
            Offset (4),
            HRF1, 32
        }
    }

    Method (RMHI) {
        Return (MHIF)
    }

    Method (RIHI) {
        Return (IHIF)
    }

    Method (LDHI) {
        Return (Load (THIG))
    }

    Method (RHRF) {
        Return (\HMEM.HRF1)
    }
}

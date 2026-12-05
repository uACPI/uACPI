// Name: Regions of 4 GiB or more fail on 32-bit builds
// Expect: str => check-regions-of-4gib-or-more

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Method (MAIN) {
        Return ("check-regions-of-4gib-or-more")
    }

    Name (BLEN, 0x100000010)

    OperationRegion (MBIG, SystemMemory, 0x10000, BLEN)
    Field (MBIG, DWordAcc, NoLock, Preserve) {
        Offset (0x20),
        MBGF, 32
    }

    OperationRegion (IBIG, SystemIO, 0x900, BLEN)
    Field (IBIG, DWordAcc, NoLock, Preserve) {
        Offset (0x20),
        IBGF, 32
    }

    OperationRegion (PBIG, PCC, 0x0A, BLEN)
    Field (PBIG, DWordAcc, NoLock, Preserve) {
        Offset (0x20),
        PBGF, 32
    }

    Method (RMBG) {
        Return (MBGF)
    }

    Method (RIBG) {
        Return (IBGF)
    }

    Method (RPBG) {
        Return (PBGF)
    }
}

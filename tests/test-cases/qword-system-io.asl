// Name: QWordAcc fields in SystemIO are never accessed
// Expect: int => 0

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    OperationRegion (QREG, SystemIO, 0x0A10, 8)
    Field (QREG, QWordAcc, NoLock, Preserve) {
        QF64, 64
    }

    Field (QREG, QWordAcc, NoLock, Preserve) {
        QF32, 32
    }

    Field (QREG, DWordAcc, NoLock, Preserve) {
        DF32, 32,
        DF33, 32,
    }

    Method (MAIN, 0, NotSerialized)
    {
        DF32 = 0x11223344
        DF33 = 0x55667788

        If (QF64 != 0) {
            Return (1)
        }
        If (QF32 != 0) {
            Return (2)
        }

        QF64 = 0xAAAAAAAAAAAAAAAA
        QF32 = 0xBBBBBBBB
        If (DF32 != 0x11223344) {
            Return (3)
        }
        If (DF33 != 0x55667788) {
            Return (4)
        }

        Return (0)
    }
}

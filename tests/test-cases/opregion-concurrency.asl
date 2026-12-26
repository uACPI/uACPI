// Name: Opregion handlers don't deadlock with the global lock and drain on uninstall
// Expect: str => check-opregion-concurrency

DefinitionBlock ("", "DSDT", 2, "uTEST", "OPRGCONC", 0xF0F0F0F0)
{
    Method (MAIN) {
        // Skip for non-uacpi test runners
        Return ("check-opregion-concurrency")
    }

    Device (EC0) {
        Name (_HID, EisaId ("PNP0C09"))
        Name (_GLK, 1)

        OperationRegion (ECOR, EmbeddedControl, 0, 0x10)
        Field (ECOR, ByteAcc, NoLock, Preserve) {
            NFLD, 8,
        }
        Field (ECOR, ByteAcc, Lock, Preserve) {
            Offset (1),
            LFLD, 8,
        }

        Method (RNLK) {
            Return (NFLD)
        }

        Method (RLCK) {
            Return (LFLD)
        }
    }

    // Region used to test uninstall draining an in-flight READ before DETACH
    Device (DRN0) {
        Name (_HID, "TEST0010")
        OperationRegion (REG0, 0x83, 0, 1)
        Field (REG0, ByteAcc, NoLock, Preserve) {
            FLD0, 8,
        }
        Method (READ) {
            Return (FLD0)
        }
    }

    // Region used to test uninstall draining an in-flight ATTACH + undo-DETACH
    Device (DRN1) {
        Name (_HID, "TEST0011")
        OperationRegion (REG1, 0x83, 0, 1)
        Field (REG1, ByteAcc, NoLock, Preserve) {
            FLD1, 8,
        }
        Method (READ) {
            Return (FLD1)
        }
    }

    // Region overwritten by CopyObject during READ to test deferred DETACH
    Device (DRN2) {
        Name (_HID, "TEST0012")
        OperationRegion (REG2, 0x83, 0, 1)
        Field (REG2, ByteAcc, NoLock, Preserve) {
            FLD2, 8,
        }
        Method (READ) {
            Return (FLD2)
        }
        Method (KILL) {
            CopyObject (Zero, REG2)
        }
    }
}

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

    // Regions that go away once the method that has created them finishes
    Device (DRN3) {
        Name (_HID, "TEST0013")
        Event (EVT3)
        Method (READ, 0, Serialized) {
            OperationRegion (REG3, 0x83, 0, 1)
            Field (REG3, ByteAcc, NoLock, Preserve) {
                FLD3, 8,
            }
            OperationRegion (REG4, 0x83, 0, 1)

            Local0 = FLD3
            Wait (EVT3, 0xFFFF)
            Return (Local0)
        }
        Method (DONE) {
            Signal (EVT3)
        }
    }

    // Regions with a handler that uninstalls itself on DETACH
    Device (SLF0) {
        Name (_HID, "TEST0014")
        OperationRegion (REG5, 0x83, 0, 1)
        Field (REG5, ByteAcc, NoLock, Preserve) {
            FLD5, 8,
        }
        Method (READ) {
            Return (FLD5)
        }
        Method (KILL) {
            CopyObject (Zero, REG5)
        }
    }

    Device (SLF1) {
        Name (_HID, "TEST0015")
        OperationRegion (REG6, 0x83, 0, 1)
        Field (REG6, ByteAcc, NoLock, Preserve) {
            FLD6, 8,
        }
        Method (READ) {
            Return (FLD6)
        }
    }

    // A device that is overwritten when its region is detached
    Device (OVR0) {
        Name (_HID, "TEST0016")
        OperationRegion (REG7, 0x83, 0, 1)
        Field (REG7, ByteAcc, NoLock, Preserve) {
            FLD7, 8,
        }
        Method (READ) {
            Return (FLD7)
        }
        Method (OVER) {
            CopyObject (Zero, \OVR0)
        }
    }

    // A region with a _REG that doesn't return until it's told to
    Device (CRT0) {
        Name (_HID, "TEST0017")
        Name (STAT, 0)
        Event (EVT0)
        Method (_REG, 2) {
            If (Arg1 == 1) {
                STAT = 1
                Wait (EVT0, 0xFFFF)
            }
        }
        Method (DONE) {
            Signal (EVT0)
        }
        Method (READ, 0, Serialized) {
            OperationRegion (^REG8, 0x83, 0, 1)
            Field (^REG8, ByteAcc, NoLock, Preserve) {
                FLD8, 8,
            }
            Return (FLD8)
        }
    }
}

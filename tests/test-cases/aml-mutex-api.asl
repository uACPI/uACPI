// Name: Public API for AML mutexes works
// Expect: str => check-aml-mutex-api

DefinitionBlock ("", "DSDT", 2, "uTEST", "AMLMUTEX", 0xF0F0F0F0)
{
    Method (MAIN) {
        // Skip for non-uacpi test runners
        Return ("check-aml-mutex-api")
    }

    Mutex (MUT0, 0)

    Device (DEV0) {
        Name (_HID, "UTST0000")
        Name (_DLM, Package {
            Package { MUT0 }
        })
    }

    OperationRegion (OEMR, 0x82, 0, 1)
    Field (OEMR, ByteAcc, NoLock, Preserve) {
        OFLD, 8,
    }

    Method (RHLD) {
        If (Acquire (MUT0, 0xFFFF)) {
            Return (Zero)
        }
        Local0 = OFLD
        Release (MUT0)
        Return (Local0)
    }

    Method (LEAK) {
        If (Acquire (MUT0, 0xFFFF)) {
            Return (Zero)
        }
        Return (Ones)
    }

    Method (UREL) {
        Release (MUT0)
        Return (Ones)
    }

    Method (MTRY) {
        If (Acquire (MUT0, 0)) {
            Return (Zero)
        }
        Release (MUT0)
        Return (Ones)
    }
}

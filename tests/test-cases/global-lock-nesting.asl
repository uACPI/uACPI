// Name: Recursive global lock and nested AML mutex acquisitions work
// Expect: str => check-global-lock-nesting

DefinitionBlock ("", "DSDT", 2, "uTEST", "GLKNEST0", 0xF0F0F0F0)
{
    Method (MAIN) {
        // Skip for non-uacpi test runners
        Return ("check-global-lock-nesting")
    }

    Device (EC0) {
        Name (_HID, EisaId ("PNP0C09"))
        Name (_GLK, 1)

        OperationRegion (ECOR, EmbeddedControl, 0, 0x10)
        Field (ECOR, ByteAcc, Lock, Preserve) {
            LFLD, 8,
        }
        Field (ECOR, ByteAcc, NoLock, Preserve) {
            NFLD, 8,
        }

        Method (RLCK) {
            Return (LFLD)
        }

        Method (RGLK) {
            If (Acquire (\_GL, 0xFFFF)) {
                Return (0)
            }
            Local0 = NFLD
            Release (\_GL)
            Return (Local0)
        }
    }

    // Acquire and release \_GL while the caller may already hold it externally
    Method (ACRL) {
        If (Acquire (\_GL, 0xFFFF)) {
            Return (Zero)
        }
        Release (\_GL)
        Return (Ones)
    }

    // Acquire \_GL twice and rely on context teardown to unwind only our holds
    Method (LEAK) {
        If (Acquire (\_GL, 0xFFFF)) {
            Return (Zero)
        }
        If (Acquire (\_GL, 0xFFFF)) {
            Return (Zero)
        }
        Return (Ones)
    }

    // Unpaired Release(\_GL) must not affect an outer caller's hold
    Method (UREL) {
        Release (\_GL)
        Return (Ones)
    }

    // Nested uacpi_eval() acquiring & releasing a regular AML mutex
    Mutex (MUT0, 0)
    OperationRegion (OEMR, 0x82, 0, 1)
    Field (OEMR, ByteAcc, NoLock, Preserve) {
        OFLD, 8,
    }

    Method (MOUT) {
        If (Acquire (MUT0, 0xFFFF)) {
            Return (Zero)
        }
        Local0 = OFLD
        Release (MUT0)
        Return (Local0)
    }

    Method (MIN1) {
        If (Acquire (MUT0, 0xFFFF)) {
            Return (Zero)
        }
        Release (MUT0)
        Return (Ones)
    }

    Method (MIN2) {
        If (Acquire (MUT0, 0xFFFF)) {
            Return (Zero)
        }
        If (Acquire (MUT0, 0xFFFF)) {
            Return (Zero)
        }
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

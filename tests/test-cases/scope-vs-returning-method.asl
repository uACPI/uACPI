// Name: A scope that goes away while another thread is executing it
// Expect: str => check-aml-with-threads

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Method (MAIN) {
        // Skip for non-uacpi test runners
        Return ("check-aml-with-threads")
    }

    Name (STAT, 0)
    Name (VAL0, 0x1234)

    Device (THR0) {
        Name (_HID, "TEST0000")

        Method (WORK, 1) {
            // Both are gone once this returns
            Device (\TDEV) { }
            Method (\TMTD, 1) {
                Return (VAL0 + Arg0)
            }

            STAT = 1
            While (STAT != 2) {
                Sleep (1)
            }
        }
    }

    // Lets WORK return, and waits for it to do so
    Method (DONE) {
        STAT = 2

        Local0 = 0
        While (CondRefOf (\TDEV)) {
            If (Local0++ >= 10000) {
                Break
            }
            Sleep (1)
        }

        Return (1)
    }

    Method (TEST, 0, Serialized) {
        Notify (THR0, 0)
        While (STAT != 1) {
            Sleep (1)
        }

        Scope (\TDEV) {
            Local0 = DONE ()

            // This is looked for in the scope that is gone, and then in \
            If (VAL0 != 0x1234) {
                Return (Zero)
            }
        }

        If (CondRefOf (\TDEV) || CondRefOf (\TMTD)) {
            Return (Zero)
        }

        Return (Ones)
    }
}

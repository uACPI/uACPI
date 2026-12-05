// Name: Arguments missing at the end of a method are passed as zero
// Expect: int => 0

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Name (CNT, 0)
    Name (A0VL, 0xFF)
    Name (A1TY, 0xFF)
    Name (A1VL, 0xFF)

    Method (TST2, 2, Serialized)
    {
        CNT++
        A0VL = Arg0
        A1TY = ObjectType (Arg1)
        A1VL = Arg1
        Return (0)
    }

    Method (CAL1, 0, Serialized)
    {
        TST2 (0x10)
    }

    Method (CAL0, 0, Serialized)
    {
        TST2 ()
    }

    // The missing argument is a part of the predicate of the last statement
    Method (CAL2, 0, Serialized)
    {
        If (TST2 (0x20)) { }
    }

    Method (CAL3, 0, Serialized)
    {
        While (TST2 ()) { }
    }

    Method (MAIN, 0, NotSerialized)
    {
        CAL1 ()
        If (CNT != 1) {
            Return (1)
        }
        If (A0VL != 0x10) {
            Return (2)
        }
        If (A1TY != 1) {
            Return (3)
        }
        If (A1VL != 0) {
            Return (4)
        }

        A0VL = 0xFF
        A1VL = 0xFF
        CAL0 ()
        If (CNT != 2) {
            Return (5)
        }
        If (A0VL != 0) {
            Return (6)
        }
        If (A1VL != 0) {
            Return (7)
        }

        CAL2 ()
        If (CNT != 3) {
            Return (8)
        }
        If (A0VL != 0x20) {
            Return (9)
        }

        CAL3 ()
        If (CNT != 4) {
            Return (10)
        }

        Return (0)
    }
}

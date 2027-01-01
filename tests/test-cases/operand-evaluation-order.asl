// Name: Operands modified by the ones that follow them
// Expect: int => 0

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Name (INT0, 1)
    Name (STR0, "ab")
    Name (BUF0, Buffer () { 1, 2 })
    Name (BUF1, Buffer () { 1, 2 })

    Method (SINT, 0, NotSerialized)
    {
        INT0 = 5
        Return (1)
    }

    Method (SSTR, 0, NotSerialized)
    {
        STR0 = "xy"
        Return ("cd")
    }

    Method (SBUF, 0, NotSerialized)
    {
        BUF0 = Buffer () { 9, 9 }
        Return (Buffer () { 3 })
    }

    Method (WBUF, 0, NotSerialized)
    {
        BUF1[0] = 9
        Return (Buffer () { 3 })
    }

    Method (SREF, 1, NotSerialized)
    {
        Arg0 = 5
        Return (1)
    }

    Method (ADD2, 2, NotSerialized)
    {
        Return (Arg0 + Arg1)
    }

    Method (IARG, 1, NotSerialized)
    {
        Return (Arg0 + Arg0++)
    }

    Method (MAIN, 0, NotSerialized)
    {
        // Integers are read right away
        INT0 = 1
        If ((INT0 + INT0++) != 3) {
            Return (1)
        }

        INT0 = 1
        If ((INT0 + SINT ()) != 2) {
            Return (2)
        }

        INT0 = 1
        If ((SINT () + INT0) != 6) {
            Return (3)
        }

        INT0 = 1
        If (INT0 != SINT ()) {
            Return (4)
        }

        INT0 = 1
        Local0 = Concatenate (INT0, SINT ())
        If (DerefOf (Local0[0]) != 1) {
            Return (5)
        }

        INT0 = 1
        If (ADD2 (INT0, SINT ()) != 2) {
            Return (6)
        }

        Local0 = 1
        If ((Local0 + Local0++) != 3) {
            Return (7)
        }

        Local0 = 1
        If ((Local0 + SREF (RefOf (Local0))) != 2) {
            Return (8)
        }

        If (IARG (1) != 3) {
            Return (9)
        }

        // Strings and Buffers are not
        If (Concatenate (STR0, SSTR ()) != "xycd") {
            Return (10)
        }

        Local0 = Concatenate (BUF0, SBUF ())
        If (DerefOf (Local0[0]) != 9) {
            Return (11)
        }

        Local0 = Concatenate (BUF1, WBUF ())
        If (DerefOf (Local0[0]) != 9) {
            Return (12)
        }

        Return (0)
    }
}

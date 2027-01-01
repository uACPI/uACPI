// Name: Only objects that nothing else refers to are moved
// Expect: int => 0

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Name (BUF0, Buffer () { 1, 2 })
    Name (PKG0, Package () { 1, Package () { 2 } })
    Name (PKG1, Package () { Buffer () { 1, 2 } })
    Name (PKG2, Package () { 1, 2 })
    Name (STR0, "abc")
    Name (INT0, 1)

    Method (RETB, 0, NotSerialized)
    {
        Return (BUF0)
    }

    Method (RETP, 0, NotSerialized)
    {
        Return (PKG0)
    }

    Method (RETD, 0, NotSerialized)
    {
        Return (DerefOf (RefOf (BUF0)))
    }

    Method (WBUF, 0, NotSerialized)
    {
        BUF0[0] = 9
        Return (Buffer () { 3 })
    }

    Method (MAIN, 0, NotSerialized)
    {
        Local0 = Buffer () { 1 }
        Local1 = Concatenate (Local0, Local0, Local2)
        Local2[0] = 7
        If (DerefOf (Local1[0]) != 1) {
            Return (1)
        }

        Local0 = RETB ()
        Local0[0] = 9
        If (DerefOf (BUF0[0]) != 1) {
            Return (2)
        }

        Local0 = RETP ()
        Local0[0] = 9
        Local1 = DerefOf (Local0[1])
        Local1[0] = 9
        If (DerefOf (PKG0[0]) != 1) {
            Return (3)
        }
        If (DerefOf (DerefOf (PKG0[1])[0]) != 2) {
            Return (4)
        }

        Local0 = Buffer () { 1 }
        Local1 = Local0
        Local1[0] = 3
        If (DerefOf (Local0[0]) != 1) {
            Return (5)
        }

        Local0 = DerefOf (RefOf (BUF0))
        Local0[0] = 9
        If (DerefOf (BUF0[0]) != 1) {
            Return (6)
        }

        Local0 = DerefOf (RefOf (STR0))
        Local0[0] = 0x7A
        If (STR0 != "abc") {
            Return (7)
        }

        Local0 = DerefOf (PKG1[0])
        Local0[0] = 9
        If (DerefOf (DerefOf (PKG1[0])[0]) != 1) {
            Return (8)
        }

        Local0 = RETD ()
        Local0[0] = 9
        If (DerefOf (BUF0[0]) != 1) {
            Return (9)
        }

        Local0 = DerefOf (RefOf (PKG2))
        Local0[0] = 9
        If (DerefOf (PKG2[0]) != 1) {
            Return (10)
        }

        Local1 = (Local0 = INT0) + INT0++
        If (Local1 != 3) {
            Return (11)
        }

        Local1 = Concatenate (Local0 = BUF0, WBUF ())
        If (DerefOf (Local1[0]) != 1) {
            Return (12)
        }

        Return (0)
    }
}

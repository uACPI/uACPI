// Name: Only objects that nothing else refers to are moved
// Expect: int => 0

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Name (BUF0, Buffer () { 1, 2 })
    Name (PKG0, Package () { 1, Package () { 2 } })

    Method (RETB, 0, NotSerialized)
    {
        Return (BUF0)
    }

    Method (RETP, 0, NotSerialized)
    {
        Return (PKG0)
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

        Return (0)
    }
}

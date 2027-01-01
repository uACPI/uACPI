// Name: The result of a nested Store is a copy
// Expect: int => 0

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Name (INT0, 1)
    Name (INT1, 0)
    Name (BUF0, Buffer () { 1, 2 })
    Name (PKG0, Package () { 1, 2 })

    Method (ARGS, 1, NotSerialized)
    {
        Local1 = (Local0 = Arg0)
        Local1++
        Return ((Arg0 == 1) && (Local0 == 1) && (Local1 == 2))
    }

    Method (MAIN, 0, NotSerialized)
    {
        Local0 = 1
        Local2 = (Local1 = Local0)
        Local2++
        If ((Local0 != 1) || (Local1 != 1) || (Local2 != 2)) {
            Return (1)
        }

        Local0 = Buffer () { 1, 2 }
        Local2 = (Local1 = Local0)
        Local2[0] = 9
        If (DerefOf (Local0[0]) != 1) {
            Return (2)
        }
        If (DerefOf (Local1[0]) != 1) {
            Return (3)
        }
        If (DerefOf (Local2[0]) != 9) {
            Return (4)
        }

        If (!ARGS (1)) {
            Return (5)
        }

        Local2 = (Local1 = INT0)
        Local2++
        If ((INT0 != 1) || (Local1 != 1) || (Local2 != 2)) {
            Return (6)
        }

        Local0 = 1
        Local2 = (INT1 = Local0)
        Local2++
        If ((Local0 != 1) || (INT1 != 1) || (Local2 != 2)) {
            Return (7)
        }

        Local2 = (Local1 = BUF0)
        Local2[0] = 9
        If (DerefOf (BUF0[0]) != 1) {
            Return (8)
        }

        Local0 = 1
        Local2 = CopyObject (Local0, Local1)
        Local2++
        If ((Local0 != 1) || (Local1 != 1) || (Local2 != 2)) {
            Return (9)
        }

        // These are still references
        Local2 = (Local1 = PKG0[0])
        PKG0[0] = 5
        If (DerefOf (Local2) != 5) {
            Return (10)
        }

        Local3 = RefOf (INT0)
        Local5 = (Local4 = Local3)
        INT0 = 7
        If (DerefOf (Local5) != 7) {
            Return (11)
        }

        Return (0)
    }
}

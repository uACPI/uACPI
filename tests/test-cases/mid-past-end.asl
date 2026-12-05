// Name: Mid past the end of a string includes its NUL terminator
// Expect: int => 0

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Name (STRA, "abc")
    Name (STRE, "")
    Name (BUFA, Buffer () { 1, 2, 3 })

    Method (LAST, 1, Serialized)
    {
        Local0 = ToBuffer (Arg0)
        Return (DerefOf (Local0[SizeOf (Arg0) - 1]))
    }

    Method (MAIN, 0, NotSerialized)
    {
        Local0 = Mid (STRA, 1, 10)
        If (SizeOf (Local0) != 3) {
            Return (1)
        }
        If (LAST (Local0) != 0) {
            Return (2)
        }

        Local0 = Mid (STRA, 1, 2)
        If (Local0 != "bc") {
            Return (3)
        }

        Local0 = Mid (STRA, 3, 1)
        If (SizeOf (Local0) != 1) {
            Return (4)
        }
        If (LAST (Local0) != 0) {
            Return (5)
        }

        Local0 = Mid (STRA, 4, 1)
        If (SizeOf (Local0) != 0) {
            Return (6)
        }

        Local0 = Mid (STRE, 0, 1)
        If (SizeOf (Local0) != 1) {
            Return (7)
        }

        Local0 = Mid (BUFA, 1, 10)
        If (SizeOf (Local0) != 2) {
            Return (8)
        }

        Return (0)
    }
}

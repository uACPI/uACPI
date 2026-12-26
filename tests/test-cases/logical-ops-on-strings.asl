// Name: Logical operators on strings and buffers return 32-bit Ones
// Expect: int => 0

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Name (STRA, "abc")
    Name (STRB, "abd")
    Name (STR1, "1")
    Name (BUFA, Buffer () { 1, 2 })
    Name (BUFB, Buffer () { 1, 2 })
    Name (BUFC, Buffer () { 1 })
    Name (BUFD, Buffer () { 2 })
    Name (INT1, 1)

    Method (MAIN, 0, NotSerialized)
    {
        Local0 = STRA == STRA
        If (Local0 != 0xFFFFFFFF) {
            Return (1)
        }

        Local0 = STRB > STRA
        If (Local0 != 0xFFFFFFFF) {
            Return (2)
        }

        Local0 = BUFA == BUFB
        If (Local0 != 0xFFFFFFFF) {
            Return (3)
        }

        Local0 = BUFC < BUFD
        If (Local0 != 0xFFFFFFFF) {
            Return (4)
        }

        Local0 = STR1 && INT1
        If (Local0 != 0xFFFFFFFF) {
            Return (5)
        }

        Local0 = INT1 || STR1
        If (Local0 != 0xFFFFFFFF) {
            Return (6)
        }

        Local0 = STRA == STRB
        If (Local0 != 0) {
            Return (7)
        }

        Local0 = INT1 && INT1
        If (Local0 != 0xFFFFFFFFFFFFFFFF) {
            Return (8)
        }

        Local0 = STRA != STRB
        If (Local0 != 0xFFFFFFFFFFFFFFFF) {
            Return (9)
        }

        Return (0)
    }
}

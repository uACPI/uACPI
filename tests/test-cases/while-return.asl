// Name: Return leaves a While that is the last statement of a method
// Expect: int => 0

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Name (CNT, 0)

    // Looks for the element that is equal to Arg0
    Method (FIND, 1, Serialized)
    {
        Local0 = 0
        While (One) {
            CNT++
            If (Local0 == Arg0) {
                Return (Local0 + 0x10)
            }
            Local0++
        }
    }

    // A finite loop that would run to completion
    Method (FINI, 0, Serialized)
    {
        Local0 = 0
        While (Local0 < 5) {
            CNT++
            Local0++
            If (Local0 == 2) {
                Return (Local0)
            }
        }
    }

    Method (NEST, 0, Serialized)
    {
        If (One) {
            Local0 = 0
            While (Local0 < 5) {
                Local0++
                Local1 = 0
                While (Local1 < 5) {
                    CNT++
                    Local1++
                    If (Local1 == 3) {
                        Return (0x33)
                    }
                }
            }
        }
    }

    Method (MAIN, 0, NotSerialized)
    {
        If (FIND (3) != 0x13) {
            Return (1)
        }
        If (CNT != 4) {
            Return (2)
        }

        CNT = 0
        If (FINI () != 2) {
            Return (3)
        }
        If (CNT != 2) {
            Return (4)
        }

        CNT = 0
        If (NEST () != 0x33) {
            Return (5)
        }
        If (CNT != 3) {
            Return (6)
        }

        Return (0)
    }
}

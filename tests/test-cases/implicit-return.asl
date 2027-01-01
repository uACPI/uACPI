// Name: A method without a Return returns its last statement's result
// Expect: int => 0

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Method (STOR, 0, Serialized)
    {
        Local0 = 5
    }

    Method (ADDT, 0, Serialized)
    {
        Local1 = 2
        Add (Local1, 3, Local0)
    }

    Method (INCR, 0, Serialized)
    {
        Local0 = 0x41
        Local0++
    }

    Method (CALL, 0, Serialized)
    {
        STOR ()
    }

    Method (STRG, 0, Serialized)
    {
        Local0 = "str"
    }

    Method (COPY, 0, Serialized)
    {
        Local0 = 5
        CopyObject (0x13, Local1)
    }

    Method (INIF, 0, Serialized)
    {
        If (One) {
            Local0 = 7
        }
    }

    Method (INEL, 0, Serialized)
    {
        If (Zero) {
            Local0 = 0x11
        } Else {
            Local0 = 0x22
        }
    }

    Method (SKEL, 0, Serialized)
    {
        If (One) {
            Local0 = 0x11
        } Else {
            Local0 = 0x22
        }
    }

    Method (AFIF, 0, Serialized)
    {
        If (Zero) {
            Return (1)
        }

        Local0 = 0x99
    }

    Method (EXPL, 0, Serialized)
    {
        Local0 = 5
        Return (7)
    }

    Method (EMPT, 0, Serialized)
    {
    }

    Method (NOPM, 0, Serialized)
    {
        Local0 = 5
        Noop
    }

    Method (EMIF, 0, Serialized)
    {
        Local0 = 5
        If (One) {
        }
    }

    Method (NTIF, 0, Serialized)
    {
        Local0 = 5
        If (Zero) {
            Local0 = 1
        }
    }

    Method (LOOP, 0, Serialized)
    {
        Local1 = 0
        While (Local1 < 2) {
            Local1++
        }
    }

    Method (BRK, 0, Serialized)
    {
        Local0 = 5
        While (One) {
            Local1 = 0x77
            Break
        }
    }

    Method (NRET, 0, Serialized)
    {
        Local0 = 5
        EMPT ()
    }

    Method (MAIN, 0, NotSerialized)
    {
        If (STOR () != 5) {
            Return (1)
        }
        If (ADDT () != 5) {
            Return (2)
        }
        If (INCR () != 0x42) {
            Return (3)
        }
        If (CALL () != 5) {
            Return (4)
        }
        If (STRG () != "str") {
            Return (5)
        }
        If (COPY () != 0x13) {
            Return (6)
        }
        If (INIF () != 7) {
            Return (7)
        }
        If (INEL () != 0x22) {
            Return (8)
        }
        If (SKEL () != 0x11) {
            Return (9)
        }
        If (AFIF () != 0x99) {
            Return (10)
        }
        If (EXPL () != 7) {
            Return (11)
        }

        Local0 = EMPT ()
        If (ObjectType (Local0) != 0) {
            Return (12)
        }
        Local0 = NOPM ()
        If (ObjectType (Local0) != 0) {
            Return (13)
        }
        Local0 = EMIF ()
        If (ObjectType (Local0) != 0) {
            Return (14)
        }
        Local0 = NTIF ()
        If (ObjectType (Local0) != 0) {
            Return (15)
        }
        Local0 = LOOP ()
        If (ObjectType (Local0) != 0) {
            Return (16)
        }
        Local0 = BRK ()
        If (ObjectType (Local0) != 0) {
            Return (17)
        }
        Local0 = NRET ()
        If (ObjectType (Local0) != 0) {
            Return (18)
        }

        Return (0)
    }
}

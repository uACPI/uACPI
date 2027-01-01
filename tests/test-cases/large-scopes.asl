// Name: Names in a scope with many children are found
// Expect: int => 0

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Device (BIG) {
        Name (N000, 0)
        Name (N001, 1)
        Name (N002, 2)
        Name (N003, 3)
        Name (N004, 4)
        Name (N005, 5)
        Name (N006, 6)
        Name (N007, 7)
        Name (N008, 8)
        Name (N009, 9)
        Name (N010, 10)
        Name (N011, 11)
        Name (N012, 12)
        Name (N013, 13)
        Name (N014, 14)
        Name (N015, 15)
        Name (N016, 16)
        Name (N017, 17)
        Name (N018, 18)
        Name (N019, 19)
        Name (N020, 20)
        Name (N021, 21)
        Name (N022, 22)
        Name (N023, 23)
        Name (N024, 24)
        Name (N025, 25)
        Name (N026, 26)
        Name (N027, 27)
        Name (N028, 28)
        Name (N029, 29)
        Name (N030, 30)
        Name (N031, 31)
        Name (N032, 32)
        Name (N033, 33)
        Name (N034, 34)
        Name (N035, 35)
        Name (N036, 36)
        Name (N037, 37)
        Name (N038, 38)
        Name (N039, 39)
        Name (N040, 40)
        Name (N041, 41)
        Name (N042, 42)
        Name (N043, 43)
        Name (N044, 44)
        Name (N045, 45)
        Name (N046, 46)
        Name (N047, 47)
        Name (N048, 48)
        Name (N049, 49)
        Name (N050, 50)
        Name (N051, 51)
        Name (N052, 52)
        Name (N053, 53)
        Name (N054, 54)
        Name (N055, 55)
        Name (N056, 56)
        Name (N057, 57)
        Name (N058, 58)
        Name (N059, 59)
    }

    Device (\BIG.N010) {
        Name (\DUPS, 1)
    }

    Name (PTBL, Buffer () {
        0x53, 0x53, 0x44, 0x54, 0x77, 0x01, 0x00, 0x00,
        0x02, 0x40, 0x75, 0x54, 0x45, 0x53, 0x54, 0x00,
        0x4C, 0x53, 0x43, 0x4F, 0x50, 0x45, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x49, 0x4E, 0x54, 0x4C,
        0x30, 0x09, 0x26, 0x20, 0xA0, 0x0A, 0x00, 0x15,
        0x5C, 0x42, 0x49, 0x47, 0x5F, 0x06, 0x00, 0x10,
        0x47, 0x14, 0x5C, 0x42, 0x49, 0x47, 0x5F, 0x08,
        0x50, 0x30, 0x30, 0x30, 0x0B, 0xD0, 0x07, 0x08,
        0x50, 0x30, 0x30, 0x31, 0x0B, 0xD1, 0x07, 0x08,
        0x50, 0x30, 0x30, 0x32, 0x0B, 0xD2, 0x07, 0x08,
        0x50, 0x30, 0x30, 0x33, 0x0B, 0xD3, 0x07, 0x08,
        0x50, 0x30, 0x30, 0x34, 0x0B, 0xD4, 0x07, 0x08,
        0x50, 0x30, 0x30, 0x35, 0x0B, 0xD5, 0x07, 0x08,
        0x50, 0x30, 0x30, 0x36, 0x0B, 0xD6, 0x07, 0x08,
        0x50, 0x30, 0x30, 0x37, 0x0B, 0xD7, 0x07, 0x08,
        0x50, 0x30, 0x30, 0x38, 0x0B, 0xD8, 0x07, 0x08,
        0x50, 0x30, 0x30, 0x39, 0x0B, 0xD9, 0x07, 0x08,
        0x50, 0x30, 0x31, 0x30, 0x0B, 0xDA, 0x07, 0x08,
        0x50, 0x30, 0x31, 0x31, 0x0B, 0xDB, 0x07, 0x08,
        0x50, 0x30, 0x31, 0x32, 0x0B, 0xDC, 0x07, 0x08,
        0x50, 0x30, 0x31, 0x33, 0x0B, 0xDD, 0x07, 0x08,
        0x50, 0x30, 0x31, 0x34, 0x0B, 0xDE, 0x07, 0x08,
        0x50, 0x30, 0x31, 0x35, 0x0B, 0xDF, 0x07, 0x08,
        0x50, 0x30, 0x31, 0x36, 0x0B, 0xE0, 0x07, 0x08,
        0x50, 0x30, 0x31, 0x37, 0x0B, 0xE1, 0x07, 0x08,
        0x50, 0x30, 0x31, 0x38, 0x0B, 0xE2, 0x07, 0x08,
        0x50, 0x30, 0x31, 0x39, 0x0B, 0xE3, 0x07, 0x08,
        0x50, 0x30, 0x32, 0x30, 0x0B, 0xE4, 0x07, 0x08,
        0x50, 0x30, 0x32, 0x31, 0x0B, 0xE5, 0x07, 0x08,
        0x50, 0x30, 0x32, 0x32, 0x0B, 0xE6, 0x07, 0x08,
        0x50, 0x30, 0x32, 0x33, 0x0B, 0xE7, 0x07, 0x08,
        0x50, 0x30, 0x32, 0x34, 0x0B, 0xE8, 0x07, 0x08,
        0x50, 0x30, 0x32, 0x35, 0x0B, 0xE9, 0x07, 0x08,
        0x50, 0x30, 0x32, 0x36, 0x0B, 0xEA, 0x07, 0x08,
        0x50, 0x30, 0x32, 0x37, 0x0B, 0xEB, 0x07, 0x08,
        0x50, 0x30, 0x32, 0x38, 0x0B, 0xEC, 0x07, 0x08,
        0x50, 0x30, 0x32, 0x39, 0x0B, 0xED, 0x07, 0x08,
        0x50, 0x30, 0x33, 0x30, 0x0B, 0xEE, 0x07, 0x08,
        0x50, 0x30, 0x33, 0x31, 0x0B, 0xEF, 0x07, 0x08,
        0x50, 0x30, 0x33, 0x32, 0x0B, 0xF0, 0x07, 0x08,
        0x50, 0x30, 0x33, 0x33, 0x0B, 0xF1, 0x07, 0x08,
        0x50, 0x30, 0x33, 0x34, 0x0B, 0xF2, 0x07, 0x08,
        0x50, 0x30, 0x33, 0x35, 0x0B, 0xF3, 0x07, 0x08,
        0x50, 0x30, 0x33, 0x36, 0x0B, 0xF4, 0x07, 0x08,
        0x50, 0x30, 0x33, 0x37, 0x0B, 0xF5, 0x07, 0x08,
        0x50, 0x30, 0x33, 0x38, 0x0B, 0xF6, 0x07, 0x08,
        0x50, 0x30, 0x33, 0x39, 0x0B, 0xF7, 0x07
    })

    Method (CHKN, 0, NotSerialized)
    {
        If (\BIG.N000 != 0) {
            Return (0x100)
        }
        If (\BIG.N001 != 1) {
            Return (0x101)
        }
        If (\BIG.N002 != 2) {
            Return (0x102)
        }
        If (\BIG.N003 != 3) {
            Return (0x103)
        }
        If (\BIG.N004 != 4) {
            Return (0x104)
        }
        If (\BIG.N005 != 5) {
            Return (0x105)
        }
        If (\BIG.N006 != 6) {
            Return (0x106)
        }
        If (\BIG.N007 != 7) {
            Return (0x107)
        }
        If (\BIG.N008 != 8) {
            Return (0x108)
        }
        If (\BIG.N009 != 9) {
            Return (0x109)
        }
        If (\BIG.N010 != 10) {
            Return (0x10A)
        }
        If (\BIG.N011 != 11) {
            Return (0x10B)
        }
        If (\BIG.N012 != 12) {
            Return (0x10C)
        }
        If (\BIG.N013 != 13) {
            Return (0x10D)
        }
        If (\BIG.N014 != 14) {
            Return (0x10E)
        }
        If (\BIG.N015 != 15) {
            Return (0x10F)
        }
        If (\BIG.N016 != 16) {
            Return (0x110)
        }
        If (\BIG.N017 != 17) {
            Return (0x111)
        }
        If (\BIG.N018 != 18) {
            Return (0x112)
        }
        If (\BIG.N019 != 19) {
            Return (0x113)
        }
        If (\BIG.N020 != 20) {
            Return (0x114)
        }
        If (\BIG.N021 != 21) {
            Return (0x115)
        }
        If (\BIG.N022 != 22) {
            Return (0x116)
        }
        If (\BIG.N023 != 23) {
            Return (0x117)
        }
        If (\BIG.N024 != 24) {
            Return (0x118)
        }
        If (\BIG.N025 != 25) {
            Return (0x119)
        }
        If (\BIG.N026 != 26) {
            Return (0x11A)
        }
        If (\BIG.N027 != 27) {
            Return (0x11B)
        }
        If (\BIG.N028 != 28) {
            Return (0x11C)
        }
        If (\BIG.N029 != 29) {
            Return (0x11D)
        }
        If (\BIG.N030 != 30) {
            Return (0x11E)
        }
        If (\BIG.N031 != 31) {
            Return (0x11F)
        }
        If (\BIG.N032 != 32) {
            Return (0x120)
        }
        If (\BIG.N033 != 33) {
            Return (0x121)
        }
        If (\BIG.N034 != 34) {
            Return (0x122)
        }
        If (\BIG.N035 != 35) {
            Return (0x123)
        }
        If (\BIG.N036 != 36) {
            Return (0x124)
        }
        If (\BIG.N037 != 37) {
            Return (0x125)
        }
        If (\BIG.N038 != 38) {
            Return (0x126)
        }
        If (\BIG.N039 != 39) {
            Return (0x127)
        }
        If (\BIG.N040 != 40) {
            Return (0x128)
        }
        If (\BIG.N041 != 41) {
            Return (0x129)
        }
        If (\BIG.N042 != 42) {
            Return (0x12A)
        }
        If (\BIG.N043 != 43) {
            Return (0x12B)
        }
        If (\BIG.N044 != 44) {
            Return (0x12C)
        }
        If (\BIG.N045 != 45) {
            Return (0x12D)
        }
        If (\BIG.N046 != 46) {
            Return (0x12E)
        }
        If (\BIG.N047 != 47) {
            Return (0x12F)
        }
        If (\BIG.N048 != 48) {
            Return (0x130)
        }
        If (\BIG.N049 != 49) {
            Return (0x131)
        }
        If (\BIG.N050 != 50) {
            Return (0x132)
        }
        If (\BIG.N051 != 51) {
            Return (0x133)
        }
        If (\BIG.N052 != 52) {
            Return (0x134)
        }
        If (\BIG.N053 != 53) {
            Return (0x135)
        }
        If (\BIG.N054 != 54) {
            Return (0x136)
        }
        If (\BIG.N055 != 55) {
            Return (0x137)
        }
        If (\BIG.N056 != 56) {
            Return (0x138)
        }
        If (\BIG.N057 != 57) {
            Return (0x139)
        }
        If (\BIG.N058 != 58) {
            Return (0x13A)
        }
        If (\BIG.N059 != 59) {
            Return (0x13B)
        }

        Return (0)
    }

    Method (CHKT, 0, NotSerialized)
    {
        If (\BIG.T000 != 1000) {
            Return (0x200)
        }
        If (\BIG.T001 != 1001) {
            Return (0x201)
        }
        If (\BIG.T002 != 1002) {
            Return (0x202)
        }
        If (\BIG.T003 != 1003) {
            Return (0x203)
        }
        If (\BIG.T004 != 1004) {
            Return (0x204)
        }
        If (\BIG.T005 != 1005) {
            Return (0x205)
        }
        If (\BIG.T006 != 1006) {
            Return (0x206)
        }
        If (\BIG.T007 != 1007) {
            Return (0x207)
        }
        If (\BIG.T008 != 1008) {
            Return (0x208)
        }
        If (\BIG.T009 != 1009) {
            Return (0x209)
        }
        If (\BIG.T010 != 1010) {
            Return (0x20A)
        }
        If (\BIG.T011 != 1011) {
            Return (0x20B)
        }
        If (\BIG.T012 != 1012) {
            Return (0x20C)
        }
        If (\BIG.T013 != 1013) {
            Return (0x20D)
        }
        If (\BIG.T014 != 1014) {
            Return (0x20E)
        }
        If (\BIG.T015 != 1015) {
            Return (0x20F)
        }
        If (\BIG.T016 != 1016) {
            Return (0x210)
        }
        If (\BIG.T017 != 1017) {
            Return (0x211)
        }
        If (\BIG.T018 != 1018) {
            Return (0x212)
        }
        If (\BIG.T019 != 1019) {
            Return (0x213)
        }
        If (\BIG.T020 != 1020) {
            Return (0x214)
        }
        If (\BIG.T021 != 1021) {
            Return (0x215)
        }
        If (\BIG.T022 != 1022) {
            Return (0x216)
        }
        If (\BIG.T023 != 1023) {
            Return (0x217)
        }
        If (\BIG.T024 != 1024) {
            Return (0x218)
        }
        If (\BIG.T025 != 1025) {
            Return (0x219)
        }
        If (\BIG.T026 != 1026) {
            Return (0x21A)
        }
        If (\BIG.T027 != 1027) {
            Return (0x21B)
        }
        If (\BIG.T028 != 1028) {
            Return (0x21C)
        }
        If (\BIG.T029 != 1029) {
            Return (0x21D)
        }
        If (\BIG.T030 != 1030) {
            Return (0x21E)
        }
        If (\BIG.T031 != 1031) {
            Return (0x21F)
        }
        If (\BIG.T032 != 1032) {
            Return (0x220)
        }
        If (\BIG.T033 != 1033) {
            Return (0x221)
        }
        If (\BIG.T034 != 1034) {
            Return (0x222)
        }
        If (\BIG.T035 != 1035) {
            Return (0x223)
        }
        If (\BIG.T036 != 1036) {
            Return (0x224)
        }
        If (\BIG.T037 != 1037) {
            Return (0x225)
        }
        If (\BIG.T038 != 1038) {
            Return (0x226)
        }
        If (\BIG.T039 != 1039) {
            Return (0x227)
        }

        Return (0)
    }

    Method (CHKP, 0, NotSerialized)
    {
        If (\BIG.P000 != 2000) {
            Return (0x300)
        }
        If (\BIG.P001 != 2001) {
            Return (0x301)
        }
        If (\BIG.P002 != 2002) {
            Return (0x302)
        }
        If (\BIG.P003 != 2003) {
            Return (0x303)
        }
        If (\BIG.P004 != 2004) {
            Return (0x304)
        }
        If (\BIG.P005 != 2005) {
            Return (0x305)
        }
        If (\BIG.P006 != 2006) {
            Return (0x306)
        }
        If (\BIG.P007 != 2007) {
            Return (0x307)
        }
        If (\BIG.P008 != 2008) {
            Return (0x308)
        }
        If (\BIG.P009 != 2009) {
            Return (0x309)
        }
        If (\BIG.P010 != 2010) {
            Return (0x30A)
        }
        If (\BIG.P011 != 2011) {
            Return (0x30B)
        }
        If (\BIG.P012 != 2012) {
            Return (0x30C)
        }
        If (\BIG.P013 != 2013) {
            Return (0x30D)
        }
        If (\BIG.P014 != 2014) {
            Return (0x30E)
        }
        If (\BIG.P015 != 2015) {
            Return (0x30F)
        }
        If (\BIG.P016 != 2016) {
            Return (0x310)
        }
        If (\BIG.P017 != 2017) {
            Return (0x311)
        }
        If (\BIG.P018 != 2018) {
            Return (0x312)
        }
        If (\BIG.P019 != 2019) {
            Return (0x313)
        }
        If (\BIG.P020 != 2020) {
            Return (0x314)
        }
        If (\BIG.P021 != 2021) {
            Return (0x315)
        }
        If (\BIG.P022 != 2022) {
            Return (0x316)
        }
        If (\BIG.P023 != 2023) {
            Return (0x317)
        }
        If (\BIG.P024 != 2024) {
            Return (0x318)
        }
        If (\BIG.P025 != 2025) {
            Return (0x319)
        }
        If (\BIG.P026 != 2026) {
            Return (0x31A)
        }
        If (\BIG.P027 != 2027) {
            Return (0x31B)
        }
        If (\BIG.P028 != 2028) {
            Return (0x31C)
        }
        If (\BIG.P029 != 2029) {
            Return (0x31D)
        }
        If (\BIG.P030 != 2030) {
            Return (0x31E)
        }
        If (\BIG.P031 != 2031) {
            Return (0x31F)
        }
        If (\BIG.P032 != 2032) {
            Return (0x320)
        }
        If (\BIG.P033 != 2033) {
            Return (0x321)
        }
        If (\BIG.P034 != 2034) {
            Return (0x322)
        }
        If (\BIG.P035 != 2035) {
            Return (0x323)
        }
        If (\BIG.P036 != 2036) {
            Return (0x324)
        }
        If (\BIG.P037 != 2037) {
            Return (0x325)
        }
        If (\BIG.P038 != 2038) {
            Return (0x326)
        }
        If (\BIG.P039 != 2039) {
            Return (0x327)
        }

        Return (0)
    }

    Method (TMPS, 1, Serialized)
    {
        Name (\BIG.T000, 1000)
        Name (\BIG.T001, 1001)
        Name (\BIG.T002, 1002)
        Name (\BIG.T003, 1003)
        Name (\BIG.T004, 1004)
        Name (\BIG.T005, 1005)
        Name (\BIG.T006, 1006)
        Name (\BIG.T007, 1007)
        Name (\BIG.T008, 1008)
        Name (\BIG.T009, 1009)
        Name (\BIG.T010, 1010)
        Name (\BIG.T011, 1011)
        Name (\BIG.T012, 1012)
        Name (\BIG.T013, 1013)
        Name (\BIG.T014, 1014)
        Name (\BIG.T015, 1015)
        Name (\BIG.T016, 1016)
        Name (\BIG.T017, 1017)
        Name (\BIG.T018, 1018)
        Name (\BIG.T019, 1019)
        Name (\BIG.T020, 1020)
        Name (\BIG.T021, 1021)
        Name (\BIG.T022, 1022)
        Name (\BIG.T023, 1023)
        Name (\BIG.T024, 1024)
        Name (\BIG.T025, 1025)
        Name (\BIG.T026, 1026)
        Name (\BIG.T027, 1027)
        Name (\BIG.T028, 1028)
        Name (\BIG.T029, 1029)
        Name (\BIG.T030, 1030)
        Name (\BIG.T031, 1031)
        Name (\BIG.T032, 1032)
        Name (\BIG.T033, 1033)
        Name (\BIG.T034, 1034)
        Name (\BIG.T035, 1035)
        Name (\BIG.T036, 1036)
        Name (\BIG.T037, 1037)
        Name (\BIG.T038, 1038)
        Name (\BIG.T039, 1039)

        If (Arg0) {
            If (!Load (PTBL)) {
                Return (3)
            }
        }

        Local0 = CHKN ()
        If (Local0 != 0) {
            Return (Local0)
        }

        Local0 = CHKT ()
        If (Local0 != 0) {
            Return (Local0)
        }

        Local0 = CHKP ()
        If (Local0 != 0) {
            Return (Local0)
        }

        Return (0)
    }

    Method (MAIN, 0, NotSerialized)
    {
        If (CondRefOf (\DUPS)) {
            Return (1)
        }

        Local0 = CHKN ()
        If (Local0 != 0) {
            Return (Local0)
        }

        Local1 = 1
        While (Local1 < 3) {
            Local0 = TMPS (Local1 == 1)
            If (Local0 != 0) {
                Return (Local0)
            }

            If (CondRefOf (\BIG.T000)) {
                Return (2)
            }
            If (CondRefOf (\BIG.T020)) {
                Return (2)
            }
            If (CondRefOf (\BIG.T039)) {
                Return (2)
            }

            Local0 = CHKN ()
            If (Local0 != 0) {
                Return (Local0)
            }

            Local0 = CHKP ()
            If (Local0 != 0) {
                Return (Local0)
            }

            Local1++
        }

        Return (0)
    }
}

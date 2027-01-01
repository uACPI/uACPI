// Name: Evaluation recovers from a failed allocation
// Expect: str => check-eval-handles-oom

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Method (MAIN) {
        // Skip for non-uacpi test runners
        Return ("check-eval-handles-oom")
    }

    Name (PKG0, Package { 1, "abc", Package { 2, Buffer { 1, 2, 3 } } })

    Method (RPKG) {
        Return (PKG0)
    }

    Method (RLCL) {
        Local0 = PKG0
        Local1 = Package { "abc", Package { 1 } }
        Return (Local0)
    }

    // Enough names to have the children of the method hashed, twice
    Method (MANY, 0, Serialized) {
        Name (N000, 0) Name (N001, 0) Name (N002, 0) Name (N003, 0)
        Name (N004, 0) Name (N005, 0) Name (N006, 0) Name (N007, 0)
        Name (N008, 0) Name (N009, 0) Name (N00A, 0) Name (N00B, 0)
        Name (N00C, 0) Name (N00D, 0) Name (N00E, 0) Name (N00F, 0)
        Name (N010, 0) Name (N011, 0) Name (N012, 0) Name (N013, 0)
        Name (N014, 0) Name (N015, 0) Name (N016, 0) Name (N017, 0)
        Name (N018, 0) Name (N019, 0) Name (N01A, 0) Name (N01B, 0)
        Name (N01C, 0) Name (N01D, 0) Name (N01E, 0) Name (N01F, 0)
        Name (N020, 0) Name (N021, 0) Name (N022, 0) Name (N023, 0)
        Name (N024, 0) Name (N025, 0) Name (N026, 0) Name (N027, 0)
        Name (N028, 0) Name (N029, 0) Name (N02A, 0) Name (N02B, 0)
        Name (N02C, 0) Name (N02D, 0) Name (N02E, 0) Name (N02F, 0)
        Name (N030, 0) Name (N031, 0) Name (N032, 0) Name (N033, 0)
        Name (N034, 0) Name (N035, 0) Name (N036, 0) Name (N037, 0)
        Name (N038, 0) Name (N039, 0) Name (N03A, 0) Name (N03B, 0)
        Name (N03C, 0) Name (N03D, 0) Name (N03E, 0) Name (N03F, 0)
        Name (N040, 0) Name (N041, 0) Name (N042, 0) Name (N043, 0)
        Name (N044, 0) Name (N045, 0) Name (N046, 0) Name (N047, 0)
        Name (N048, 0) Name (N049, 0) Name (N04A, 0) Name (N04B, 0)
        Name (N04C, 0) Name (N04D, 0) Name (N04E, 0) Name (N04F, 0)
        Name (N050, 0) Name (N051, 0) Name (N052, 0) Name (N053, 0)
        Name (N054, 0) Name (N055, 0) Name (N056, 0) Name (N057, 0)
        Name (N058, 0) Name (N059, 0) Name (N05A, 0) Name (N05B, 0)
        Name (N05C, 0) Name (N05D, 0) Name (N05E, 0) Name (N05F, 0)
        Name (N060, 0) Name (N061, 0) Name (N062, 0) Name (N063, 0)
        Name (N064, 0) Name (N065, 0) Name (N066, 0) Name (N067, 0)
        Name (N068, 0) Name (N069, 0) Name (N06A, 0) Name (N06B, 0)
        Name (N06C, 0) Name (N06D, 0) Name (N06E, 0) Name (N06F, 0)
        Name (N070, 0) Name (N071, 0) Name (N072, 0) Name (N073, 0)
        Name (N074, 0) Name (N075, 0) Name (N076, 0) Name (N077, 0)
        Return (N077)
    }

    Device (PCI0) {
        Name (_HID, EisaId ("PNP0A03"))
        Name (_SEG, 0xCAFE)
        Name (_BBN, 0x10)

        Device (DEV1) {
            // Not a constant, so that evaluating it allocates something
            Method (_ADR) {
                Local0 = 0x001C0000
                Return (Local0)
            }

            OperationRegion (REGN, PCI_Config, 0, 4)
            Field (REGN, DWordAcc, NoLock) {
                FILD, 32
            }
        }
    }

    Method (RPCI) {
        Return (\PCI0.DEV1.FILD)
    }

    Device (DEV0) {
        Name (_HID, "TEST0000")
        Name (_CID, Package { "TEST0001", 0x020CD041 })
    }
}

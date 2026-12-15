// Name: Depth-limited _REG execution and no-reg handler install work
// Expect: str => check-reg-opregions

DefinitionBlock ("", "DSDT", 2, "uTEST", "TESTTABL", 0xF0F0F0F0)
{
    Method (MAIN) {
        Return ("check-reg-opregions")
    }

    OperationRegion (RREG, EmbeddedControl, 0, 1)
    Name (RCON, 0)
    Name (RDIS, 0)

    Method (_REG, 2) {
        If (Arg0 == 3) {
            If (Arg1 == 1) {
                RCON++
            } ElseIf (Arg1 == 0) {
                RDIS++
            }
        }
    }

    Scope (\_SB) {
        OperationRegion (SBRE, EmbeddedControl, 0, 1)
        Name (SCON, 0)
        Name (SDIS, 0)

        Method (_REG, 2) {
            If (Arg0 == 3) {
                If (Arg1 == 1) {
                    SCON++
                } ElseIf (Arg1 == 0) {
                    SDIS++
                }
            }
        }

        Device (EC0) {
            Name (_HID, EisaId ("PNP0C09"))

            OperationRegion (REG0, EmbeddedControl, 0, 1)
            Field (REG0, ByteAcc, NoLock, Preserve) {
                FLD0, 8,
            }

            Name (CONS, 0)
            Name (DISS, 0)

            Method (_REG, 2) {
                If (Arg0 == 3) {
                    If (Arg1 == 1) {
                        CONS++
                    } ElseIf (Arg1 == 0) {
                        DISS++
                    }
                }
            }

            Method (READ) {
                Return (FLD0)
            }

            Device (SUB0) {
                Name (_HID, "UTST0001")
                OperationRegion (SREG, EmbeddedControl, 0, 1)
                Name (CONS, 0)
                Name (DISS, 0)

                Method (_REG, 2) {
                    If (Arg0 == 3) {
                        If (Arg1 == 1) {
                            CONS++
                        } ElseIf (Arg1 == 0) {
                            DISS++
                        }
                    }
                }

                Device (SUB1) {
                    Name (_HID, "UTST0002")
                    OperationRegion (GREG, EmbeddedControl, 0, 1)
                    Name (CONS, 0)
                    Name (DISS, 0)

                    Method (_REG, 2) {
                        If (Arg0 == 3) {
                            If (Arg1 == 1) {
                                CONS++
                            } ElseIf (Arg1 == 0) {
                                DISS++
                            }
                        }
                    }
                }
            }
        }

        Device (ECO1) {
            Name (_HID, EisaId ("PNP0C09"))
            OperationRegion (MMIO, SystemMemory, 0x1000, 0x10)
            Name (CONS, 0)

            Method (_REG, 2) {
                If (Arg0 == 3 && Arg1 == 1) {
                    CONS++
                }
            }
        }

        Device (DEV1) {
            Name (_HID, "UTST0003")
            Name (_STA, 0x0F)

            OperationRegion (DREG, EmbeddedControl, 0, 1)
            Name (CONS, 0)
            Name (DISS, 0)

            Method (_REG, 2) {
                If (Arg0 == 3) {
                    If (Arg1 == 1) {
                        CONS++
                    } ElseIf (Arg1 == 0) {
                        DISS++
                    }
                }
            }

            PowerResource (PWR0, 0, 0) {
                OperationRegion (PREG, EmbeddedControl, 0, 1)
                Name (CONS, 0)
                Name (DISS, 0)

                Method (_REG, 2) {
                    If (Arg0 == 3) {
                        If (Arg1 == 1) {
                            CONS++
                        } ElseIf (Arg1 == 0) {
                            DISS++
                        }
                    }
                }
            }

            Device (CHLD) {
                Name (_HID, "UTST0004")
                OperationRegion (CREG, EmbeddedControl, 0, 1)
                Name (CONS, 0)
                Name (DISS, 0)

                Method (_REG, 2) {
                    If (Arg0 == 3) {
                        If (Arg1 == 1) {
                            CONS++
                        } ElseIf (Arg1 == 0) {
                            DISS++
                        }
                    }
                }
            }
        }

        Device (ORPH) {
            Name (_HID, "UTST0005")
            Name (CONS, 0)

            Method (_REG, 2) {
                If (Arg0 == 3 && Arg1 == 1) {
                    CONS++
                }
            }
        }

        Device (ALLD) {
            Name (_HID, "UTST0011")

            Device (SUB0) {
                Name (_HID, "UTST0012")

                Device (ECO2) {
                    Name (_HID, EisaId ("PNP0C09"))
                    Name (CONS, 0)

                    Method (_REG, 2) {
                        If (Arg0 == 3 && Arg1 == 1) {
                            CONS++
                        }
                    }
                }
            }
        }

        Device (ABSN) {
            Name (_HID, "UTST0006")
            Name (_STA, 0)

            OperationRegion (AREG, EmbeddedControl, 0, 1)
            Name (CONS, 0)
            Name (DISS, 0)

            Method (_REG, 2) {
                If (Arg0 == 3) {
                    If (Arg1 == 1) {
                        CONS++
                    } ElseIf (Arg1 == 0) {
                        DISS++
                    }
                }
            }

            Device (CHLD) {
                Name (_HID, "UTST0007")
                OperationRegion (BREG, EmbeddedControl, 0, 1)
                Name (CONS, 0)
                Name (DISS, 0)

                Method (_REG, 2) {
                    If (Arg0 == 3) {
                        If (Arg1 == 1) {
                            CONS++
                        } ElseIf (Arg1 == 0) {
                            DISS++
                        }
                    }
                }
            }
        }

        Device (OEMD) {
            Name (_HID, "UTST0008")
            Name (CONS, 0)

            Method (_REG, 2) {
                If (Arg0 == 0x83 && Arg1 == 1) {
                    CONS++
                }
            }
        }

        Device (OEMR) {
            Name (_HID, "UTST0009")
            OperationRegion (OREG, 0x83, 0, 1)
            Name (CONS, 0)
            Name (DISS, 0)

            Method (_REG, 2) {
                If (Arg0 == 0x83) {
                    If (Arg1 == 1) {
                        CONS++
                    } ElseIf (Arg1 == 0) {
                        DISS++
                    }
                }
            }
        }

        Device (GPO0) {
            Name (_HID, "UTST0010")
            Name (CONS, 0)

            Method (_REG, 2) {
                If (Arg0 == 8 && Arg1 == 1) {
                    CONS++
                }
            }
        }
    }
}

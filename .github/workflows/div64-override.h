#pragma once

#include <uacpi/platform/types.h>

#define UACPI_ARCH_DIV64 ci_div64

uacpi_u64 ci_div64(
    uacpi_u64 dividend, uacpi_u64 divisor, uacpi_u64 *out_remainder
);

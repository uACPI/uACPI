#pragma once

#include <uacpi/types.h>
#include <uacpi/utilities.h>
#include <uacpi/internal/log.h>
#include <uacpi/internal/stdlib.h>

static inline uacpi_bool uacpi_range_fits(
    uacpi_u64 base, uacpi_u64 length, uacpi_u64 max
)
{
    if (base > max)
        return UACPI_FALSE;
    if (length == 0)
        return UACPI_TRUE;

    return length - 1 <= max - base;
}

#define uacpi_phys_range_fits(base, length) \
    uacpi_range_fits(base, length, (uacpi_phys_addr)-1)
#define uacpi_io_range_fits(base, length) \
    uacpi_range_fits(base, length, (uacpi_io_addr)-1)

static inline uacpi_bool uacpi_fits_size(uacpi_u64 value)
{
    return (uacpi_size)value == value;
}

#define UACPI_PTR_TO_VIRT_ADDR(ptr)   ((uacpi_virt_addr)(ptr))
#define UACPI_VIRT_ADDR_TO_PTR(vaddr) ((void*)(vaddr))

#define UACPI_PTR_ADD(ptr, value) ((void*)(((uacpi_u8*)(ptr)) + value))

/*
 * Target buffer must have a length of at least 8 bytes.
 */
void uacpi_eisa_id_to_string(uacpi_u32, uacpi_char *out_string);

enum uacpi_base {
    UACPI_BASE_AUTO,
    UACPI_BASE_OCT = 8,
    UACPI_BASE_DEC = 10,
    UACPI_BASE_HEX = 16,
};
uacpi_status uacpi_string_to_integer(
    const uacpi_char *str, uacpi_size max_chars, enum uacpi_base base,
    uacpi_u64 *out_value
);

uacpi_bool uacpi_is_valid_nameseg(uacpi_u8 *nameseg);
uacpi_bool uacpi_is_printable_char(uacpi_char c);

void uacpi_free_dynamic_string(const uacpi_char *str);

#ifndef UACPI_BAREBONES_MODE

uacpi_status uacpi_match_pnp_id(
    uacpi_namespace_node *node, const uacpi_char *const *ids,
    uacpi_bool *out_matches
);

#endif // !UACPI_BAREBONES_MODE

#define UACPI_NANOSECONDS_PER_SEC (1000ull * 1000ull * 1000ull)

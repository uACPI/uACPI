#pragma once

#ifdef UACPI_OVERRIDE_ARCH_HELPERS
#include "uacpi_arch_helpers.h"
#else

#include <uacpi/platform/atomic.h>

#ifndef UACPI_ARCH_FLUSH_CPU_CACHE
#define UACPI_ARCH_FLUSH_CPU_CACHE() do {} while (0)
#endif

typedef unsigned long uacpi_cpu_flags;
typedef unsigned long uacpi_interrupt_state;

typedef void *uacpi_thread_id;

/*
 * Replace as needed depending on your platform's way to represent thread ids.
 * uACPI offers a few more helpers like uacpi_atomic_{load,store}{8,16,32,64,ptr}
 * (or you could provide your own helpers)
 */
#ifndef UACPI_ATOMIC_LOAD_THREAD_ID
#define UACPI_ATOMIC_LOAD_THREAD_ID(ptr) ((uacpi_thread_id)uacpi_atomic_load_ptr(ptr))
#endif

#ifndef UACPI_ATOMIC_STORE_THREAD_ID
#define UACPI_ATOMIC_STORE_THREAD_ID(ptr, value) uacpi_atomic_store_ptr(ptr, value)
#endif

/*
 * A sentinel value that the kernel promises to NEVER return from
 * uacpi_kernel_get_current_thread_id or this will break
 */
#ifndef UACPI_THREAD_ID_NONE
#define UACPI_THREAD_ID_NONE ((uacpi_thread_id)-1)
#endif

#endif

/*
 * Divide 'dividend' by 'divisor', store the remainder into
 * '*out_remainder' and return the quotient. 'divisor' is never 0.
 *
 * The default implementation uses native 64-bit division. Define
 * UACPI_ARCH_DIV64 to a helper with the same signature if your
 * platform can't do that, e.g. a 32-bit kernel that doesn't link
 * against libgcc.
 */
#ifndef UACPI_ARCH_DIV64
#include <uacpi/platform/types.h>

static inline uacpi_u64 uacpi_arch_div64(
    uacpi_u64 dividend, uacpi_u64 divisor, uacpi_u64 *out_remainder
)
{
    *out_remainder = dividend % divisor;
    return dividend / divisor;
}

#define UACPI_ARCH_DIV64 uacpi_arch_div64
#endif

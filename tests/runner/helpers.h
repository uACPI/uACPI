#pragma once

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <uacpi/acpi.h>
#include <uacpi/internal/helpers.h>
#include <uacpi/status.h>
#include <uacpi/uacpi.h>

#ifdef __GNUC__
#define NORETURN __attribute__((__noreturn__))
#else
#define NORETURN
#endif

NORETURN static inline void error(const char *format, ...)
{
    va_list args;

    fflush(stdout);

    fprintf(stderr, "unexpected error: ");
    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
    fputc('\n', stderr);
    uacpi_state_reset();
    exit(1);
}

static inline void *do_malloc(size_t size)
{
    void *ptr = malloc(size);

    if (!ptr)
        error("failed to allocate %zu bytes of memory", size);
    return ptr;
}

static inline void *do_calloc(size_t nmemb, size_t size)
{
    void *ptr = calloc(nmemb, size);

    if (!ptr)
        error("failed to allocate %zu bytes of memory", nmemb * size);
    return ptr;
}

static inline void *do_realloc(void *ptr, size_t size)
{
    ptr = realloc(ptr, size);

    if (!ptr)
        error("failed to allocate %zu bytes of memory", size);
    return ptr;
}

typedef struct {
    void *data;
    size_t size;
} blob_t;

typedef struct {
    blob_t *blobs;
    size_t capacity;
    size_t count;
} vector_t;

static inline void vector_init(vector_t *vector, size_t items)
{
    vector->blobs = do_calloc(items, sizeof(*vector->blobs));
    vector->capacity = items;
    vector->count = items;
}

static inline void vector_add(vector_t *vector, void *data, size_t size)
{
    if (vector->count >= vector->capacity) {
        vector->capacity = vector->capacity ? vector->capacity * 2 : 8;
        vector->blobs = do_realloc(
            vector->blobs, vector->capacity * sizeof(*vector->blobs)
        );
    }

    vector->blobs[vector->count].data = data;
    vector->blobs[vector->count].size = size;
    vector->count += 1;
}

static inline void vector_cleanup(vector_t *vector)
{
    free(vector->blobs);
    vector->capacity = 0;
    vector->count = 0;
}

static inline void *get_container(void *value, size_t offset)
{
    return value ? (void*)((char*)value - offset) : NULL;
}

#define CONTAINER(type, field, value) \
    ((type*)get_container((value), offsetof(type, field)))

typedef struct hash_node {
    struct hash_node *prev;
    struct hash_node *next;
    uint64_t key;
} hash_node_t;

typedef struct {
    hash_node_t **entries;
    size_t capacity;
    size_t count;
} hash_table_t;

static inline uint64_t make_hash(uint64_t x)
{
    x *= 0xe9770214b82cf957;
    x ^= x >> 47;
    x *= 0x2bdd9d20d060fc9b;
    x ^= x >> 44;
    x *= 0x65c487023b406173;
    return x;
}

static inline hash_node_t *hash_table_find(hash_table_t *table, uint64_t key)
{
    hash_node_t *current;

    if (!table->capacity)
        return NULL;

    current = table->entries[make_hash(key) % table->capacity];

    while (current != NULL && current->key != key)
        current = current->next;

    return current;
}

#define HASH_TABLE_FIND(table, key, type, field) \
    CONTAINER(type, field, hash_table_find((table), (key)))

static inline hash_node_t *hash_table_get_or_add(
        hash_table_t *table, uint64_t key, size_t size, size_t offset
)
{
    uint64_t hash = make_hash(key);
    void *value;
    hash_node_t *node;
    size_t bucket;

    if (table->capacity) {
        hash_node_t *current = table->entries[hash % table->capacity];

        while (current != NULL) {
            if (current->key == key)
                return current;
            current = current->next;
        }
    }

    if (table->count >= table->capacity - (table->capacity / 4)) {
        size_t new_cap = table->capacity ? table->capacity * 2 : 8;
        hash_node_t **new_entries = do_calloc(new_cap, sizeof(*table->entries));
        size_t i;

        for (i = 0; i < table->capacity; i++) {
            hash_node_t *current = table->entries[i];

            while (current != NULL) {
                hash_node_t *next = current->next;
                bucket = make_hash(current->key) % new_cap;

                current->prev = NULL;
                current->next = new_entries[bucket];
                if (current->next)
                    current->next->prev = current;
                new_entries[bucket] = current;

                current = next;
            }
        }

        free(table->entries);
        table->entries = new_entries;
        table->capacity = new_cap;
    }

    value = do_calloc(1, size);
    node = (void*)((char*)value + offset);
    node->key = key;

    bucket = hash % table->capacity;
    node->prev = NULL;
    node->next = table->entries[bucket];
    if (node->next)
        node->next->prev = node;
    table->entries[bucket] = node;

    table->count += 1;

    return node;
}

#define HASH_TABLE_GET_OR_ADD(table, key, type, field)          \
    CONTAINER(                                                  \
        type, field,                                            \
        hash_table_get_or_add(                                  \
            (table), (key), sizeof(type), offsetof(type, field) \
        )                                                       \
    )

static inline void hash_table_remove(
    hash_table_t *table, hash_node_t *node, size_t offset
)
{
    if (node->prev)
        node->prev->next = node->next;
    else
        table->entries[make_hash(node->key) % table->capacity] = node->next;

    if (node->next)
        node->next->prev = node->prev;

    table->count -= 1;
    free((void*)((char*)node - offset));
}

#define HASH_TABLE_REMOVE(table, value, type, field) \
    hash_table_remove((table), &(value)->field, offsetof(type, field))

static inline bool hash_table_empty(hash_table_t *table)
{
    return table->count == 0;
}

static inline void hash_table_cleanup(hash_table_t *table)
{
    free(table->entries);
    table->capacity = 0;
    table->count = 0;
}

extern bool g_expect_virtual_addresses;
extern uacpi_phys_addr g_rsdp;

// Don't describe any GPE blocks in the FADT, must be set prior to make_xsdt
extern bool g_no_fadt_gpe_blocks;

// Put the PM1a event block in system memory, must be set prior to make_xsdt
extern bool g_mmio_pm1_evt_blk;

/*
 * The fake hardware that we describe via the FADT. The event registers are
 * emulated closely enough to make it possible to trigger a fixed or a general
 * purpose event and have it delivered, see fake_io_raise & fake_irq_raise.
 */
#define FAKE_SCI_IRQ 9

#define FAKE_PM1A_EVT_BLK 0xDEAD
#define FAKE_PM1_EVT_LEN 4

#define FAKE_GPE0_BLK 0xD0E0
#define FAKE_GPE0_BLK_LEN 0x20

#define FAKE_GPE1_BLK 0xBEEF
#define FAKE_GPE1_BLK_LEN 0x20
#define FAKE_GPE1_BASE 128

#ifndef UACPI_BAREBONES_MODE

/*
 * Mark the IO range as write-one-to-clear, which is how the status registers
 * of every event behave. This is already done for the registers above, so it's
 * only needed for the GPE blocks that are not described by the FADT.
 */
void fake_io_set_write_one_to_clear(uacpi_io_addr base, uacpi_size len);

// Set or clear bits of an IO register directly, bypassing the emulation
void fake_io_raise(uacpi_io_addr addr, uint8_t bits);
void fake_io_lower(uacpi_io_addr addr, uint8_t bits);

/*
 * Have the next write to the fake IO register at 'addr' fail. The register is
 * left the way it was, and the write is reported to uACPI as a hardware
 * timeout.
 */
void fake_io_fail_next_write(uacpi_io_addr addr);

// Invoke the handlers that are currently installed for this IRQ
uacpi_interrupt_ret fake_irq_raise(uacpi_u32 irq);

/*
 * Same as above, but the handlers are invoked by a dedicated thread, the way
 * an interrupt that was taken by a different CPU would be. That thread is
 * stopped right before it reads the IO register at 'park_addr', at which point
 * this returns true with the handler still in flight. If the handlers never
 * read it and simply return, this returns false.
 *
 * A parked interrupt is resumed via fake_irq_unpark, or by someone waiting for
 * it to complete via uacpi_kernel_wait_for_work_completion. Only valid while
 * the work threads are running.
 */
bool fake_irq_raise_parked(uacpi_u32 irq, uacpi_io_addr park_addr);
void fake_irq_unpark(void);
bool fake_irq_is_parked(void);

typedef enum {
    FAKE_IO_OP_WRITE,
    FAKE_IO_OP_UNMAP,
} fake_io_op;

typedef void (*fake_io_hook)(void *ctx, fake_io_op op, uacpi_io_addr addr);

/*
 * Have 'hook' invoked right after every IO write, and right before every
 * unmap, with the address that was written or is about to be unmapped. This
 * makes it possible to have something happen at a very specific point in time.
 * NULL removes the hook.
 *
 * The hook is invoked by whoever is doing the access, with whatever it has
 * locked at the time, so make sure that it doesn't end up waiting for something
 * that needs one of those locks. The exception is an access that is done with
 * a spinlock held, which is the case for most writes to a GPE enable register:
 * the hook is only invoked once the spinlock is released, which makes it safe
 * to take an interrupt from, as its handler would've had to wait for the lock
 * to be released anyway.
 */
void fake_io_set_hook(fake_io_hook hook, void *ctx);

/*
 * By default, all deferred work is executed right away by the thread that
 * has scheduled it. This switches to executing it on dedicated threads
 * instead, same as a real kernel would do, until the threads are stopped.
 *
 * A test that doesn't finish in a reasonable time after starting the threads is
 * considered to have deadlocked, which terminates the runner.
 */
void work_threads_start(void);
void work_threads_stop(void);

/*
 * Don't execute any work until work_release is called, or until someone waits
 * for it to complete via uacpi_kernel_wait_for_work_completion. The latter
 * makes it possible to reliably have work in flight while uACPI is waiting for
 * it. Only valid while the work threads are running.
 */
void work_hold(void);
void work_release(void);

/*
 * To be called by the work itself: don't return until someone is waiting for
 * it to complete via uacpi_kernel_wait_for_work_completion.
 */
void work_wait_for_waiter(void);

// Make the next call to uacpi_kernel_alloc(_zeroed) fail
void fail_next_alloc(void);
void fail_nth_alloc(uacpi_u32 n);
bool cancel_alloc_failure(void);

// Make the next call to uacpi_kernel_create_work_item fail
void fail_next_work_item(void);

// Free whatever the kernel interface uses to track mappings & allocations
void interface_cleanup(void);

#endif // !UACPI_BAREBONES_MODE

UACPI_PACKED(struct full_xsdt {
    struct acpi_sdt_hdr hdr;
    struct acpi_fadt *fadt;
    struct acpi_sdt_hdr *ssdts[];
})

uacpi_u8 gen_checksum(void *table, uacpi_size size);

void set_oem(char (*oemid)[6]);
void set_oem_table_id(char (*oemid_table_id)[8]);

struct full_xsdt *make_xsdt(
    struct acpi_rsdp *rsdp, const char *dsdt_path, const vector_t *ssdt_paths
);
struct full_xsdt *make_xsdt_blob(
    struct acpi_rsdp *rsdp, const void *dsdt, size_t dsdt_size
);
void delete_xsdt(struct full_xsdt *xsdt, size_t num_tables);

blob_t read_entire_file(const char *path, size_t min_size);

static inline void ensure_ok_status(uacpi_status st)
{
    if (st == UACPI_STATUS_OK)
        return;

    error("uACPI error: %s", uacpi_status_to_string(st));
}

static inline void ensure_status(uacpi_status st, uacpi_status expected)
{
    if (st == expected)
        return;

    error(
        "unexpected status: %s (expected %s)", uacpi_status_to_string(st),
        uacpi_status_to_string(expected)
    );
}

static inline const char *uacpi_log_level_to_string(uacpi_log_level lvl)
{
    switch (lvl) {
    case UACPI_LOG_DEBUG:
        return "DEBUG";
    case UACPI_LOG_TRACE:
        return "TRACE";
    case UACPI_LOG_INFO:
        return "INFO";
    case UACPI_LOG_WARN:
        return "WARN";
    case UACPI_LOG_ERROR:
        return "ERROR";
    default:
        abort();
        return NULL;
    }
}

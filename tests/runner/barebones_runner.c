#include "argparser.h"
#include "helpers.h"
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <uacpi/acpi.h>
#include <uacpi/kernel_api.h>
#include <uacpi/tables.h>
#include <uacpi/uacpi.h>

#ifndef __WATCOMC__
_Alignas(void*)
#endif
static uint8_t g_early_table_buf[4096];

static bool g_logged_unprintable;

void uacpi_kernel_log(enum uacpi_log_level lvl, const char *text)
{
    const char *c;

    for (c = text; *c != '\0'; c++) {
        if (*c == '\n')
            continue;
        if (!isprint((unsigned char)*c))
            g_logged_unprintable = true;
    }

    printf("[%s] %s", uacpi_log_level_to_string(lvl), text);
}

#define UNMAPPABLE_ADDRESS 0xDEAD0000

void *uacpi_kernel_map(uacpi_phys_addr addr, uacpi_size len)
{
    UACPI_UNUSED(len);

    if (addr == UNMAPPABLE_ADDRESS)
        return UACPI_MAP_FAILED;

    return (void*)((uintptr_t)addr);
}

void uacpi_kernel_unmap(void *ptr, uacpi_size len)
{
    UACPI_UNUSED(ptr);
    UACPI_UNUSED(len);
}

uacpi_phys_addr g_rsdp;

uacpi_status uacpi_kernel_get_rsdp(uacpi_phys_addr *out_addr)
{
    *out_addr = g_rsdp;
    return UACPI_STATUS_OK;
}

static uint8_t test_dsdt[] = {
    0x53, 0x53, 0x44, 0x54, 0x35, 0x00, 0x00, 0x00,
    0x01, 0xa1, 0x75, 0x54, 0x45, 0x53, 0x54, 0x00,
    0x4f, 0x56, 0x45, 0x52, 0x52, 0x49, 0x44, 0x45,
    0xf0, 0xf0, 0xf0, 0xf0, 0x49, 0x4e, 0x54, 0x4c,
    0x25, 0x09, 0x20, 0x20, 0x08, 0x56, 0x41, 0x4c,
    0x5f, 0x0d, 0x54, 0x65, 0x73, 0x74, 0x52, 0x75,
    0x6e, 0x6e, 0x65, 0x72, 0x00
};

static uint8_t test_mcfg[] = {
    0x4d, 0x43, 0x46, 0x47, 0x3c, 0x00, 0x00, 0x00,
    0x01, 0x39, 0x48, 0x50, 0x51, 0x4f, 0x45, 0x4d,
    0x38, 0x35, 0x34, 0x39, 0x20, 0x20, 0x20, 0x20,
    0x01, 0x00, 0x00, 0x00, 0x48, 0x50, 0x20, 0x20,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf0,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7f,
    0x00, 0x00, 0x00, 0x00
};

/*
 * 4 Local APICs [0, 1, 2, 3]
 * 2 IOAPICs [4, 5]
 * 2 ISOs [0->2, 9->9]
 * 4 NMIs [0, 1, 2, 3]
 */
static uint8_t test_apic[] = {
    0x41, 0x50, 0x49, 0x43, 0x90, 0x00, 0x00, 0x00,
    0x03, 0x1a, 0x48, 0x50, 0x51, 0x4f, 0x45, 0x4d,
    0x53, 0x4c, 0x49, 0x43, 0x2d, 0x4d, 0x50, 0x43,
    0x01, 0x00, 0x00, 0x00, 0x48, 0x50, 0x20, 0x20,
    0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xe0, 0xfe,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x01, 0x01,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x02, 0x02,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x03, 0x03,
    0x01, 0x00, 0x00, 0x00, 0x01, 0x0c, 0x04, 0x00,
    0x00, 0x00, 0xc0, 0xfe, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x0c, 0x05, 0x00, 0x00, 0x10, 0xc0, 0xfe,
    0x18, 0x00, 0x00, 0x00, 0x02, 0x0a, 0x00, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x0a,
    0x00, 0x09, 0x09, 0x00, 0x00, 0x00, 0x0f, 0x00,
    0x04, 0x06, 0x00, 0x05, 0x00, 0x01, 0x04, 0x06,
    0x01, 0x05, 0x00, 0x01, 0x04, 0x06, 0x02, 0x05,
    0x00, 0x01, 0x04, 0x06, 0x03, 0x05, 0x00, 0x01
};

static void ensure_signature_is(const char *signature, uacpi_table tbl)
{
    if (strncmp(tbl.hdr->signature, signature, 4) == 0)
        return;

    error(
        "incorrect table signature: expected %.4s got %.4s\n", signature,
        tbl.hdr->signature
    );
}

static void find_one_table(const char *signature)
{
    uacpi_table tbl;
    uacpi_status st;

    st = uacpi_table_find_by_signature(signature, &tbl);
    ensure_ok_status(st);

    ensure_signature_is(signature, tbl);

    printf("%4.4s OK\n", signature);
    uacpi_table_unref(&tbl);
}

static void check_hw_reduced(uacpi_bool expected)
{
    uacpi_bool is_hw_reduced;
    uacpi_status ret;

    ret = uacpi_is_platform_reduced_hardware(&is_hw_reduced);
    ensure_ok_status(ret);

    if (expected != is_hw_reduced) {
        error(
            "unexpected hardware reduced value: %d, expected %d\n",
             is_hw_reduced, expected
        );
    }
}

static void test_basic_operation(void)
{
    check_hw_reduced(UACPI_FALSE);
    find_one_table(ACPI_FADT_SIGNATURE);
    find_one_table(ACPI_DSDT_SIGNATURE);
}

static void test_table_installation(void)
{
    uacpi_status st;
    uacpi_table tbl;

    st = uacpi_table_install(test_mcfg, &tbl);
    ensure_ok_status(st);
    ensure_signature_is(ACPI_MCFG_SIGNATURE, tbl);
    uacpi_table_unref(&tbl);

    find_one_table(ACPI_MCFG_SIGNATURE);

    st = uacpi_table_install_physical(
        (uacpi_phys_addr)((uintptr_t)test_mcfg), &tbl
    );
    ensure_ok_status(st);
    ensure_signature_is(ACPI_MCFG_SIGNATURE, tbl);
    uacpi_table_unref(&tbl);
}

static void ensure_table_count(uacpi_size expected_count)
{
    uacpi_size count;

    count = uacpi_table_count();
    if (count != expected_count)
        error("unexpected table count: %d (expected %d)\n",
              count, expected_count);
}

static void verify_table_info(
    const uacpi_table_info *info, const char *signature, size_t size,
    uacpi_table_origin origin, uacpi_u8 flags, uacpi_u16 reference_count
)
{
    if (memcmp(info->signature, signature, sizeof(info->signature)) != 0)
        error("unexpected table signature: %.4s (expected %.4s)\n",
              info->signature, signature);
    if (info->size != size)
        error("unexpected table size: %d (expected %d)\n",
              info->size, size);
    if (info->origin != origin)
        error("unexpected table origin: %d (expected %d)\n",
              info->origin, origin);
    if (info->flags != flags)
        error("unexpected table flags: %d (expected %d)\n",
              info->flags, flags);
    if (info->reference_count != reference_count)
        error("unexpected table reference count: %d (expected %d)\n",
              info->reference_count, reference_count);
}

static void verify_table(
    size_t idx, const char *signature, size_t size,
    uacpi_table_origin origin, uacpi_u8 flags, uacpi_u16 reference_count
)
{
    uacpi_table_info info;
    uacpi_status st;

    st = uacpi_table_info_get_by_index(idx, &info);
    ensure_ok_status(st);

    verify_table_info(&info, signature, size, origin, flags, reference_count);
}

static size_t install_one_blob(uint8_t *data, bool physical)
{
    uacpi_status st;
    uacpi_table tbl;

    if (physical)
        st = uacpi_table_install_physical(
            (uacpi_phys_addr)((uintptr_t)data), &tbl
        );
    else
        st = uacpi_table_install(data, &tbl);

    ensure_ok_status(st);
    ensure_signature_is((const char*)data, tbl);
    uacpi_table_unref(&tbl);

    st = uacpi_table_get_by_index(tbl.index, &tbl);
    ensure_ok_status(st);
    ensure_signature_is((const char*)data, tbl);
    uacpi_table_unref(&tbl);

    return tbl.index;
}

static uacpi_iteration_decision check_each_table(
    uacpi_handle ctx, uacpi_table_info *info
)
{
    size_t *ptr = ctx;
    if (info->idx == 0 && *ptr != SIZE_MAX)
        error("context doesn't get passed correctly");

    if (*ptr + 1 != info->idx)
        error("incorrect table order");
    *ptr = info->idx;

    switch (info->idx) {
    case 0:
        verify_table_info(info, ACPI_FADT_SIGNATURE, sizeof(struct acpi_fadt),
                          UACPI_TABLE_ORIGIN_FIRMWARE_PHYSICAL,
                          UACPI_TABLE_CSUM_CHECKED, 0);
        break;
    case 1:
        verify_table_info(info, ACPI_DSDT_SIGNATURE, sizeof(test_dsdt),
                          UACPI_TABLE_ORIGIN_FIRMWARE_PHYSICAL,
                          UACPI_TABLE_CSUM_CHECKED, 0);
        break;
    case 2:
        verify_table_info(info, ACPI_MCFG_SIGNATURE, sizeof(test_mcfg),
                          UACPI_TABLE_ORIGIN_HOST_VIRTUAL,
                          UACPI_TABLE_CSUM_CHECKED, 0xFFFF);
        break;
    case 3:
        verify_table_info(info, "GCFG", sizeof(test_mcfg),
                          UACPI_TABLE_ORIGIN_HOST_PHYSICAL,
                          UACPI_TABLE_CSUM_CHECKED | UACPI_TABLE_CSUM_BAD, 0);
        break;
    case 4:
    case 5:
    case 6:
    case 7: {
        uacpi_table_origin orig;
        size_t refs;

        if (info->idx == 4 || info->idx == 6) {
            orig = UACPI_TABLE_ORIGIN_HOST_PHYSICAL;
            refs = info->idx == 4 ? 3 : 2;
        } else {
            orig = UACPI_TABLE_ORIGIN_HOST_VIRTUAL;
            refs = 1;
        }

        verify_table_info(info, "APIC", sizeof(test_apic),
                          orig, UACPI_TABLE_CSUM_CHECKED, refs);
        break;
    }
    default:
        error("unexpected table index: %zu\n", info->idx);
    }

    return UACPI_ITERATION_DECISION_CONTINUE;
}

static void test_table_advanced(void)
{
    uint8_t bad_mcfg[sizeof(test_mcfg)];
    size_t idx;
    uacpi_table tbl;
    uacpi_status st;

    // Expected here is FADT & DSDT
    ensure_table_count(2);

    // DSDT should be at index 1
    verify_table(
        1, ACPI_DSDT_SIGNATURE, sizeof(test_dsdt),
        UACPI_TABLE_ORIGIN_FIRMWARE_PHYSICAL, 0, 0
    );
    st = uacpi_table_get_by_index(1, &tbl);
    ensure_ok_status(st);
    verify_table(
        1, ACPI_DSDT_SIGNATURE, sizeof(test_dsdt),
        UACPI_TABLE_ORIGIN_FIRMWARE_PHYSICAL, UACPI_TABLE_CSUM_CHECKED, 1
    );
    uacpi_table_unref_by_index(tbl.index);
    verify_table(
        1, ACPI_DSDT_SIGNATURE, sizeof(test_dsdt),
        UACPI_TABLE_ORIGIN_FIRMWARE_PHYSICAL, UACPI_TABLE_CSUM_CHECKED, 0
    );

    idx = install_one_blob(test_mcfg, false);
    ensure_table_count(idx + 1);
    verify_table(
        idx, ACPI_MCFG_SIGNATURE, sizeof(test_mcfg),
        UACPI_TABLE_ORIGIN_HOST_VIRTUAL, UACPI_TABLE_CSUM_CHECKED, 0
    );

    // Try to overflow the u16 checksum
    for (idx = 0; idx < 0x1FFFF; idx++) {
        st = uacpi_table_ref_by_index(2);
        ensure_ok_status(st);
    }

    verify_table(
        2, ACPI_MCFG_SIGNATURE, sizeof(test_mcfg),
        UACPI_TABLE_ORIGIN_HOST_VIRTUAL, UACPI_TABLE_CSUM_CHECKED, 0xFFFF
    );
    /*
     * It's expected that after checksum overflow the table will be mapped
     * permenantly
     */
    uacpi_table_unref_by_index(2);
    verify_table(
        2, ACPI_MCFG_SIGNATURE, sizeof(test_mcfg),
        UACPI_TABLE_ORIGIN_HOST_VIRTUAL, UACPI_TABLE_CSUM_CHECKED, 0xFFFF
    );

    memcpy(bad_mcfg, test_mcfg, sizeof(test_mcfg));
    bad_mcfg[0] = 'G';
    idx = install_one_blob(bad_mcfg, true);
    ensure_table_count(idx + 1);
    verify_table(
        3, "GCFG", sizeof(bad_mcfg),
        UACPI_TABLE_ORIGIN_HOST_PHYSICAL,
        UACPI_TABLE_CSUM_CHECKED | UACPI_TABLE_CSUM_BAD, 0
    );

    idx = install_one_blob(test_apic, true);
    ensure_table_count(idx + 1);
    idx = install_one_blob(test_apic, false);
    ensure_table_count(idx + 1);
    idx = install_one_blob(test_apic, true);
    ensure_table_count(idx + 1);
    idx = install_one_blob(test_apic, false);
    ensure_table_count(idx + 1);

    // FADT, DSDT, MCFG, GCFG, APIC, APIC, APIC, APIC
    ensure_table_count(8);

    st = uacpi_table_find_by_signature(ACPI_MADT_SIGNATURE, &tbl);
    ensure_ok_status(st);
    if (tbl.index != 4)
        error("unexpected MADT index %d\n", tbl.index);

#define FIND_CHECK_IDX(suffix, idx, expect_idx)                     \
    st = uacpi_table_find_##suffix(ACPI_MADT_SIGNATURE, idx, &tbl); \
    ensure_ok_status(st);                                           \
    if (tbl.index != expect_idx)                                    \
        error("unexpected MADT index %d (expected %zu)\n",          \
              tbl.index, expect_idx)

    FIND_CHECK_IDX(by_signature_at, 0, 4);
    FIND_CHECK_IDX(by_signature_at, 6, 6);
    FIND_CHECK_IDX(nth_by_signature, 0, 4);
    FIND_CHECK_IDX(nth_by_signature, 1, 5);
    FIND_CHECK_IDX(nth_by_signature, 2, 6);
    FIND_CHECK_IDX(nth_by_signature, 3, 7);

    idx = SIZE_MAX;
    uacpi_for_each_table(check_each_table, &idx);
}

static uacpi_iteration_decision check_madt(
    uacpi_handle user, struct acpi_entry_hdr *hdr
)
{
    size_t *idx = user;
    struct acpi_madt_lapic *lapic;
    struct acpi_madt_ioapic *ioapic;
    struct acpi_madt_interrupt_source_override *iso;
    struct acpi_madt_lapic_nmi *nmi;

    switch (*idx) {
    case 0:
    case 1:
    case 2:
    case 3:
        if (hdr->type != ACPI_MADT_ENTRY_TYPE_LAPIC)
            goto out_unexpected;
        lapic = (struct acpi_madt_lapic*)hdr;
        if (lapic->id != *idx)
            error("unexpected LAPIC id %d (idx %d)\n", lapic->id, *idx);
        break;
    case 4:
    case 5:
        if (hdr->type != ACPI_MADT_ENTRY_TYPE_IOAPIC)
            goto out_unexpected;
        ioapic = (struct acpi_madt_ioapic*)hdr;
        if (ioapic->id != *idx)
            error("unexpected IOAPIC id %d (idx %d)\n", ioapic->id, *idx);
        break;
    case 6:
    case 7:
        if (hdr->type != ACPI_MADT_ENTRY_TYPE_INTERRUPT_SOURCE_OVERRIDE)
            goto out_unexpected;
        iso = (struct acpi_madt_interrupt_source_override*)hdr;
        if ((*idx == 6 && iso->source != 0) ||
            (*idx == 7 && iso->source != 9))
            error("unexpected ISO source %d (idx %d)\n", iso->source, *idx);
        break;
    case 8:
    case 9:
    case 10:
    case 11:
        if (hdr->type != ACPI_MADT_ENTRY_TYPE_LAPIC_NMI)
            goto out_unexpected;
        nmi = (struct acpi_madt_lapic_nmi*)hdr;
        if (nmi->uid != (*idx - 8))
            error("unexpected LAPIC NMI uid %d (idx %d)\n", nmi->uid, *idx);
        break;
    default:
        goto out_unexpected;
    }

    (*idx)++;
    return UACPI_ITERATION_DECISION_CONTINUE;

out_unexpected:
    error("unexpected MADT entry type %d (idx = %zu)\n", hdr->type, *idx);
    return UACPI_ITERATION_DECISION_BREAK;
}

#define CHECK_SUBTEST_FAILED                                         \
    if (st != UACPI_STATUS_INVALID_TABLE_LENGTH)                     \
        error("unexpected status %s\n", uacpi_status_to_string(st));

#define CHECK_SUBTEST_SUCCEEDED                            \
    if (idx != 12)                                         \
        error("invalid number of iterations: %zu\n", idx);

#define FOREACH_SUBTEST(check_cond)                         \
    idx = 0;                                                \
    st = uacpi_for_each_subtable(                           \
        tbl.hdr, sizeof(struct acpi_madt), check_madt, &idx \
    );                                                      \
    check_cond;                                             \

static void test_foreach_subtable(void)
{
    uacpi_status st;
    uacpi_table tbl;
    size_t idx = 0;

    st = uacpi_table_install(test_apic, &tbl);
    ensure_ok_status(st);
    ensure_signature_is(ACPI_MADT_SIGNATURE, tbl);
    uacpi_table_unref(&tbl);

    FOREACH_SUBTEST(CHECK_SUBTEST_SUCCEEDED);

    // Make the size slightly larger, make sure we don't crash
    test_apic[4] += 1;
    FOREACH_SUBTEST(CHECK_SUBTEST_SUCCEEDED);

    // Change the size to 1 byte and make sure we don't crash
    test_apic[4] = 1;
    FOREACH_SUBTEST(CHECK_SUBTEST_FAILED);

    // Cutoff subtable
    test_apic[4] = sizeof(struct acpi_madt) + sizeof(struct acpi_entry_hdr) + 1;
    FOREACH_SUBTEST(CHECK_SUBTEST_FAILED);

    test_apic[4] = sizeof(test_apic);
    // Out-of-bounds subtable
    test_apic[sizeof(test_apic) - 5]++;
    FOREACH_SUBTEST(CHECK_SUBTEST_FAILED);

    // all pass
    test_apic[sizeof(test_apic) - 5]--;
    uacpi_table_unref(&tbl);
}

static void test_reduced_hardware(void)
{
    uacpi_status st;
    uacpi_table tbl;
    struct acpi_fadt *fadt;

    check_hw_reduced(UACPI_FALSE);

    st = uacpi_table_find_by_signature(ACPI_FADT_SIGNATURE, &tbl);
    ensure_ok_status(st);

    fadt = tbl.ptr;
    fadt->flags |= ACPI_HW_REDUCED_ACPI;
    uacpi_table_unref(&tbl);

    uacpi_state_reset();
    uacpi_setup_early_table_access(
        g_early_table_buf, sizeof(g_early_table_buf)
    );

    check_hw_reduced(UACPI_TRUE);
}

static void test_misaligned_early_tables_buffer(void)
{
    static const size_t misalignment_addend = 3;
    uacpi_status st;

    // Case 1: misalignment causes the buffer size to drop to 0
    uacpi_state_reset();
    st = uacpi_setup_early_table_access(
        g_early_table_buf + misalignment_addend,
        misalignment_addend
    );
    if (st != UACPI_STATUS_INVALID_ARGUMENT)
        error("Unexpected status: %s\n", uacpi_status_to_string(st));

    // Case 2: there's still a lot of space left after alignment fixup
    st = uacpi_setup_early_table_access(
        g_early_table_buf + misalignment_addend,
        sizeof(g_early_table_buf) - misalignment_addend
    );
    ensure_ok_status(st);

    test_basic_operation();
}

static void init_test_fadt(struct acpi_fadt *fadt)
{
    memset(fadt, 0, sizeof(*fadt));
    memcpy(
        fadt->hdr.signature, ACPI_FADT_SIGNATURE,
        sizeof(ACPI_FADT_SIGNATURE) - 1
    );
    fadt->hdr.length = sizeof(*fadt);
    fadt->hdr.revision = 6;
}

static void test_fadt_with_unmappable_dsdt(void)
{
    struct acpi_fadt fadt;
    uacpi_size count;
    uacpi_status st;

    init_test_fadt(&fadt);
    fadt.x_dsdt = UNMAPPABLE_ADDRESS;
    fadt.hdr.checksum = gen_checksum(&fadt, sizeof(fadt));

    count = uacpi_table_count();

    st = uacpi_table_install(&fadt, UACPI_NULL);
    if (st != UACPI_STATUS_MAPPING_FAILED)
        error("unexpected status: %s\n", uacpi_status_to_string(st));

    ensure_table_count(count);
}

static void test_fadt_with_fadt_as_dsdt(void)
{
    struct acpi_fadt fadt;
    uacpi_size count;
    uacpi_status st;

    init_test_fadt(&fadt);
    fadt.x_dsdt = (uintptr_t)&fadt;
    fadt.hdr.checksum = gen_checksum(&fadt, sizeof(fadt));

    count = uacpi_table_count();

    st = uacpi_table_install(&fadt, UACPI_NULL);
    if (st != UACPI_STATUS_INVALID_SIGNATURE)
        error("unexpected status: %s\n", uacpi_status_to_string(st));

    ensure_table_count(count);
}

static void check_gas_width(
    const char *name, const struct acpi_gas *gas, uacpi_u8 expected
)
{
    if (gas->register_bit_width != expected) {
        error(
            "FADT %s bit width %u doesn't match expected %u\n",
            name, gas->register_bit_width, expected
        );
    }
}

static void test_fadt_invalid_register_widths(void)
{
    struct acpi_fadt fadt, *installed;
    uacpi_status st;

    init_test_fadt(&fadt);
    fadt.x_pm1a_evt_blk.address_space_id = UACPI_ADDRESS_SPACE_SYSTEM_IO;
    fadt.x_pm1a_evt_blk.address = 0x900;
    fadt.x_pm1a_evt_blk.register_bit_width = 64;

    fadt.x_pm1a_cnt_blk.address_space_id = UACPI_ADDRESS_SPACE_SYSTEM_IO;
    fadt.x_pm1a_cnt_blk.address = 0x904;
    fadt.x_pm1a_cnt_blk.register_bit_width = 32;

    fadt.x_pm2_cnt_blk.address_space_id = UACPI_ADDRESS_SPACE_SYSTEM_IO;
    fadt.x_pm2_cnt_blk.address = 0x950;
    fadt.x_pm2_cnt_blk.register_bit_width = 32;

    fadt.x_pm_tmr_blk.address_space_id = UACPI_ADDRESS_SPACE_SYSTEM_IO;
    fadt.x_pm_tmr_blk.address = 0x908;
    fadt.x_pm_tmr_blk.register_bit_width = 16;

    fadt.x_gpe0_blk.address_space_id = UACPI_ADDRESS_SPACE_SYSTEM_IO;
    fadt.x_gpe0_blk.address = 0x920;
    fadt.x_gpe0_blk.register_bit_width = 128;
    fadt.hdr.checksum = gen_checksum(&fadt, sizeof(fadt));

    st = uacpi_table_install(&fadt, UACPI_NULL);
    ensure_ok_status(st);

    st = uacpi_table_fadt(&installed);
    ensure_ok_status(st);

    check_gas_width("x_pm1a_evt_blk", &installed->x_pm1a_evt_blk, 32);
    check_gas_width("x_pm1a_cnt_blk", &installed->x_pm1a_cnt_blk, 16);
    check_gas_width("x_pm1b_cnt_blk", &installed->x_pm1b_cnt_blk, 0);
    check_gas_width("x_pm2_cnt_blk", &installed->x_pm2_cnt_blk, 8);
    check_gas_width("x_pm_tmr_blk", &installed->x_pm_tmr_blk, 32);
    check_gas_width("x_gpe0_blk", &installed->x_gpe0_blk, 128);

    init_test_fadt(&fadt);
    fadt.pm1a_cnt_blk = 0x904;
    fadt.pm1_cnt_len = 4;
    fadt.pm2_cnt_blk = 0x950;
    fadt.pm2_cnt_len = 4;
    fadt.pm_tmr_blk = 0x908;
    fadt.pm_tmr_len = 2;
    fadt.gpe0_blk = 0x920;
    fadt.gpe0_blk_len = 16;
    fadt.hdr.checksum = gen_checksum(&fadt, sizeof(fadt));

    st = uacpi_table_install(&fadt, UACPI_NULL);
    ensure_ok_status(st);

    st = uacpi_table_fadt(&installed);
    ensure_ok_status(st);

    check_gas_width("pm1a_cnt_blk", &installed->x_pm1a_cnt_blk, 16);
    check_gas_width("pm2_cnt_blk", &installed->x_pm2_cnt_blk, 8);
    check_gas_width("pm_tmr_blk", &installed->x_pm_tmr_blk, 32);
    check_gas_width("gpe0_blk", &installed->x_gpe0_blk, 128);
}

static void test_unprintable_table_ids(void)
{
    uint8_t mcfg[sizeof(test_mcfg)];
    uint8_t short_table[8] = { 'S', 'H', 0x01, 'T', 8, 0, 0, 0 };
    struct acpi_sdt_hdr *hdr;
    uacpi_table tbl;
    uacpi_status st;

    memcpy(mcfg, test_mcfg, sizeof(mcfg));
    hdr = (struct acpi_sdt_hdr*)mcfg;
    hdr->oemid[1] = 0x01;
    hdr->oem_table_id[2] = (char)0xFF;
    hdr->oem_table_id[5] = 0x7F;

    // The checksum is stale now, so its warning logs the IDs as well
    st = uacpi_table_install(mcfg, &tbl);
    ensure_ok_status(st);
    uacpi_table_unref(&tbl);

    st = uacpi_table_install(short_table, UACPI_NULL);
    if (st != UACPI_STATUS_INVALID_TABLE_LENGTH)
        error("unexpected status: %s\n", uacpi_status_to_string(st));
}

static void init_test_table(
    struct acpi_sdt_hdr *hdr, const char *signature, const char *oem_table_id
)
{
    memset(hdr, 0, sizeof(*hdr));
    memcpy(hdr->signature, signature, sizeof(hdr->signature));
    memcpy(hdr->oem_table_id, oem_table_id, sizeof(hdr->oem_table_id));
    hdr->length = sizeof(*hdr);
    hdr->revision = 2;
    hdr->checksum = gen_checksum(hdr, sizeof(*hdr));
}

static void init_root_table(
    uacpi_u64 *buf, const char *signature, const uacpi_u64 *entries,
    size_t num_entries, size_t entry_size
)
{
    struct acpi_sdt_hdr *hdr = (struct acpi_sdt_hdr*)buf;
    uint8_t *entry_bytes = (uint8_t*)(hdr + 1);
    size_t i;

    memset(hdr, 0, sizeof(*hdr));
    memcpy(hdr->signature, signature, sizeof(hdr->signature));
    hdr->length = sizeof(*hdr) + num_entries * entry_size;
    hdr->revision = 1;

    for (i = 0; i < num_entries; i++)
        memcpy(entry_bytes + i * entry_size, &entries[i], entry_size);

    hdr->checksum = gen_checksum(hdr, hdr->length);
}

static uacpi_status init_tables_from_rsdp(
    uacpi_u32 rsdt_addr, uacpi_u64 xsdt_addr
)
{
    static struct acpi_rsdp rsdp;

    memset(&rsdp, 0, sizeof(rsdp));
    memcpy(
        rsdp.signature, ACPI_RSDP_SIGNATURE, sizeof(ACPI_RSDP_SIGNATURE) - 1
    );
    rsdp.revision = 2;
    rsdp.rsdt_addr = rsdt_addr;
    rsdp.length = sizeof(rsdp);
    rsdp.xsdt_addr = xsdt_addr;
    rsdp.checksum = gen_checksum(&rsdp, offsetof(struct acpi_rsdp, length));
    rsdp.extended_checksum = gen_checksum(&rsdp, sizeof(rsdp));
    g_rsdp = (uacpi_phys_addr)((uintptr_t)&rsdp);

    return uacpi_setup_early_table_access(
        g_early_table_buf, sizeof(g_early_table_buf)
    );
}

static void ensure_not_found(uacpi_status st)
{
    if (st != UACPI_STATUS_NOT_FOUND)
        error("unexpected status: %s\n", uacpi_status_to_string(st));
}

static uacpi_table_installation_disposition deny_test_tables(
    struct acpi_sdt_hdr *hdr, uacpi_u64 *out_override_address
)
{
    UACPI_UNUSED(out_override_address);

    if (strncmp(hdr->signature, "TSTD", 4) == 0)
        return UACPI_TABLE_INSTALLATION_DISPOSITION_DENY;
    if (strncmp(hdr->oem_table_id, "uDSDTDNY", 8) == 0)
        return UACPI_TABLE_INSTALLATION_DISPOSITION_DENY;

    return UACPI_TABLE_INSTALLATION_DISPOSITION_ALLOW;
}

static void test_denied_firmware_tables(void)
{
    static struct acpi_sdt_hdr denied, kept, dsdt;
    static uacpi_u64 xsdt[8];
    struct acpi_fadt fadt;
    uacpi_table_identifiers id;
    uacpi_u64 entries[2];
    uacpi_table tbl;
    uacpi_status st;

    init_test_table(&denied, "TSTD", "uTESTTBL");
    init_test_table(&kept, "TSTK", "uTESTTBL");
    init_test_table(&dsdt, ACPI_DSDT_SIGNATURE, "uDSDTDNY");

    entries[0] = (uintptr_t)&denied;
    entries[1] = (uintptr_t)&kept;
    init_root_table(xsdt, ACPI_XSDT_SIGNATURE, entries, 2, 8);

    uacpi_state_reset();

    st = uacpi_set_table_installation_handler(deny_test_tables);
    ensure_ok_status(st);

    st = uacpi_set_table_installation_handler(deny_test_tables);
    if (st != UACPI_STATUS_ALREADY_EXISTS)
        error("unexpected status: %s\n", uacpi_status_to_string(st));

    st = init_tables_from_rsdp(0, (uintptr_t)xsdt);
    ensure_ok_status(st);

    find_one_table("TSTK");
    ensure_not_found(uacpi_table_find_by_signature("TSTD", &tbl));

    init_test_fadt(&fadt);
    fadt.x_dsdt = (uintptr_t)&dsdt;
    fadt.hdr.checksum = gen_checksum(&fadt, sizeof(fadt));

    st = uacpi_table_install(&fadt, UACPI_NULL);
    ensure_ok_status(st);

    memset(&id, 0, sizeof(id));
    memcpy(id.signature.text, ACPI_DSDT_SIGNATURE, sizeof(id.signature));
    memcpy(id.oem_table_id, "uDSDTDNY", sizeof(id.oem_table_id));
    ensure_not_found(uacpi_table_find(&id, &tbl));
}

static void test_undersized_tables(void)
{
    static struct acpi_sdt_hdr bogus, kept;
    static uacpi_u64 xsdt[8];
    uacpi_u64 entries[2];
    uacpi_table tbl;
    uacpi_status st;

    init_test_table(&bogus, "TSTB", "uTESTTBL");
    bogus.length = sizeof(bogus) - 1;
    init_test_table(&kept, "TSTK", "uTESTTBL");

    entries[0] = (uintptr_t)&bogus;
    entries[1] = (uintptr_t)&kept;
    init_root_table(xsdt, ACPI_XSDT_SIGNATURE, entries, 2, 8);

    uacpi_state_reset();

    st = init_tables_from_rsdp(0, (uintptr_t)xsdt);
    ensure_ok_status(st);

    find_one_table("TSTK");
    ensure_not_found(uacpi_table_find_by_signature("TSTB", &tbl));

    st = uacpi_table_install_physical((uintptr_t)&bogus, &tbl);
    if (st != UACPI_STATUS_INVALID_TABLE_LENGTH)
        error("unexpected status: %s\n", uacpi_status_to_string(st));
}

static uacpi_u64 g_override_address;

static uacpi_table_installation_disposition override_test_table(
    struct acpi_sdt_hdr *hdr, uacpi_u64 *out_override_address
)
{
    if (strncmp(hdr->signature, "TSTO", 4) != 0)
        return UACPI_TABLE_INSTALLATION_DISPOSITION_ALLOW;

    *out_override_address = g_override_address;
    return UACPI_TABLE_INSTALLATION_DISPOSITION_PHYSICAL_OVERRIDE;
}

static uacpi_status install_overridden_table(uacpi_u64 override_address)
{
    static struct acpi_sdt_hdr original;
    static uacpi_u64 xsdt[8];
    uacpi_u64 entry;
    uacpi_status st;

    init_test_table(&original, "TSTO", "uTESTTBL");

    entry = (uintptr_t)&original;
    init_root_table(xsdt, ACPI_XSDT_SIGNATURE, &entry, 1, 8);

    uacpi_state_reset();
    g_override_address = override_address;

    st = uacpi_set_table_installation_handler(override_test_table);
    ensure_ok_status(st);

    return init_tables_from_rsdp(0, (uintptr_t)xsdt);
}

static void test_failed_table_override(void)
{
    uacpi_status st;

    st = install_overridden_table(UNMAPPABLE_ADDRESS);
    if (st != UACPI_STATUS_MAPPING_FAILED)
        error("unexpected status: %s\n", uacpi_status_to_string(st));
}

#ifdef UACPI_PHYS_ADDR_IS_32BITS
#define ABOVE_4GIB(ptr) ((1ull << 32) | (uintptr_t)(ptr))

static void test_xsdt_above_4gib(void)
{
    static struct acpi_sdt_hdr in_xsdt, in_rsdt;
    static uacpi_u64 xsdt[8], rsdt[8];
    uacpi_u64 entry;
    uacpi_table tbl;
    uacpi_status st;

    init_test_table(&in_xsdt, "TSTX", "uTESTTBL");
    init_test_table(&in_rsdt, "TSTR", "uTESTTBL");

    entry = (uintptr_t)&in_xsdt;
    init_root_table(xsdt, ACPI_XSDT_SIGNATURE, &entry, 1, 8);
    entry = (uintptr_t)&in_rsdt;
    init_root_table(rsdt, ACPI_RSDT_SIGNATURE, &entry, 1, 4);

    uacpi_state_reset();
    st = init_tables_from_rsdp((uintptr_t)rsdt, ABOVE_4GIB(xsdt));
    ensure_ok_status(st);

    find_one_table("TSTR");
    ensure_not_found(uacpi_table_find_by_signature("TSTX", &tbl));
}

static void test_xsdt_entry_above_4gib(void)
{
    static struct acpi_sdt_hdr above, below;
    static uacpi_u64 xsdt[8];
    uacpi_u64 entries[2];
    uacpi_table tbl;
    uacpi_status st;

    init_test_table(&above, "TSTA", "uTESTTBL");
    init_test_table(&below, "TSTB", "uTESTTBL");

    entries[0] = ABOVE_4GIB(&above);
    entries[1] = (uintptr_t)&below;
    init_root_table(xsdt, ACPI_XSDT_SIGNATURE, entries, 2, 8);

    uacpi_state_reset();
    st = init_tables_from_rsdp(0, (uintptr_t)xsdt);
    ensure_ok_status(st);

    find_one_table("TSTB");
    ensure_not_found(uacpi_table_find_by_signature("TSTA", &tbl));
}

static void test_fadt_addresses_above_4gib(void)
{
    static struct acpi_sdt_hdr dsdt_above, dsdt_below;
    struct acpi_fadt fadt, *installed;
    uacpi_table_identifiers id;
    uacpi_table tbl;
    uacpi_size count;
    uacpi_status st;

    init_test_table(&dsdt_above, ACPI_DSDT_SIGNATURE, "uDSDTHI ");
    init_test_table(&dsdt_below, ACPI_DSDT_SIGNATURE, "uDSDTLO ");

    init_test_fadt(&fadt);
    fadt.x_dsdt = ABOVE_4GIB(&dsdt_above);
    fadt.dsdt = (uintptr_t)&dsdt_below;
    fadt.x_firmware_ctrl = ABOVE_4GIB(&dsdt_above);
    fadt.hdr.checksum = gen_checksum(&fadt, sizeof(fadt));

    st = uacpi_table_install(&fadt, UACPI_NULL);
    ensure_ok_status(st);

    st = uacpi_table_fadt(&installed);
    ensure_ok_status(st);
    if (installed->x_firmware_ctrl != 0)
        error("a FACS above 4GiB wasn't ignored\n");

    memset(&id, 0, sizeof(id));
    memcpy(id.signature.text, ACPI_DSDT_SIGNATURE, sizeof(id.signature));
    memcpy(id.oem_table_id, "uDSDTLO ", sizeof(id.oem_table_id));
    st = uacpi_table_find(&id, &tbl);
    ensure_ok_status(st);
    uacpi_table_unref(&tbl);

    memcpy(id.oem_table_id, "uDSDTHI ", sizeof(id.oem_table_id));
    ensure_not_found(uacpi_table_find(&id, &tbl));

    init_test_fadt(&fadt);
    fadt.x_dsdt = ABOVE_4GIB(&dsdt_above);
    fadt.hdr.checksum = gen_checksum(&fadt, sizeof(fadt));

    count = uacpi_table_count();

    st = uacpi_table_install(&fadt, UACPI_NULL);
    if (st != UACPI_STATUS_MAPPING_FAILED)
        error("unexpected status: %s\n", uacpi_status_to_string(st));

    ensure_table_count(count);
}

static void test_table_override_above_4gib(void)
{
    static struct acpi_sdt_hdr replacement;
    uacpi_status st;

    init_test_table(&replacement, "TSTP", "uTESTTBL");

    st = install_overridden_table(ABOVE_4GIB(&replacement));
    if (st != UACPI_STATUS_MAPPING_FAILED)
        error("unexpected status: %s\n", uacpi_status_to_string(st));
}
#endif

static struct {
    const char *name;
    void (*func)(void);
} test_cases[] = {
    { "basic-operation", test_basic_operation },
    { "table-installation", test_table_installation },
    { "table-advanced", test_table_advanced },
    { "foreach-subtable", test_foreach_subtable },
    { "reduced-hardware", test_reduced_hardware },
    { "misaligned-early-tables-buffer", test_misaligned_early_tables_buffer },
    { "fadt-with-unmappable-dsdt", test_fadt_with_unmappable_dsdt },
    { "fadt-with-fadt-as-dsdt", test_fadt_with_fadt_as_dsdt },
    { "fadt-invalid-register-widths", test_fadt_invalid_register_widths },
    { "unprintable-table-ids", test_unprintable_table_ids },
    { "denied-firmware-tables", test_denied_firmware_tables },
    { "failed-table-override", test_failed_table_override },
    { "undersized-tables", test_undersized_tables },
#ifdef UACPI_PHYS_ADDR_IS_32BITS
    { "xsdt-above-4gib", test_xsdt_above_4gib },
    { "xsdt-entry-above-4gib", test_xsdt_entry_above_4gib },
    { "fadt-addresses-above-4gib", test_fadt_addresses_above_4gib },
    { "table-override-above-4gib", test_table_override_above_4gib },
#endif
};

static arg_spec_t BUILTIN_ARG = ARG_PARAM(
    "builtin", 'a', "name of the test case to run"
);
static arg_spec_t LIST_BUILTIN_ARG = ARG_FLAG(
    "list-builtin", 'b', "list the test cases, one per line, and exit"
);
static arg_spec_t HELP_ARG = ARG_HELP(
    "help", 'h', "Display this menu and exit"
);

static arg_spec_t *const OPTION_ARGS[] = {
    &BUILTIN_ARG,
    &LIST_BUILTIN_ARG,
    &HELP_ARG,
};

static const arg_parser_t PARSER = {
    .option_args = OPTION_ARGS,
    .num_option_args = UACPI_ARRAY_SIZE(OPTION_ARGS),
};

int main(int argc, char *argv[])
{
    struct acpi_rsdp rsdp = { 0 };
    struct full_xsdt *xsdt;
    uacpi_status st;
    const char *test_case;
    size_t i;

    parse_args(&PARSER, argc, argv);

    if (is_set(&LIST_BUILTIN_ARG)) {
        for (i = 0; i < UACPI_ARRAY_SIZE(test_cases); i++)
            puts(test_cases[i].name);
        return 0;
    }

    xsdt = make_xsdt_blob(&rsdp, test_dsdt, sizeof(test_dsdt));

    g_rsdp = (uacpi_phys_addr)((uintptr_t)&rsdp);

    if (uacpi_table_subsystem_available())
        error("table subsystem should not be available at this point!\n");

    st = uacpi_setup_early_table_access(
        g_early_table_buf, sizeof(g_early_table_buf)
    );
    ensure_ok_status(st);

    if (!uacpi_table_subsystem_available())
        error("table subsystem must be available at this point!\n");

    test_case = get(&BUILTIN_ARG);

    for (i = 0; i < UACPI_ARRAY_SIZE(test_cases); i++) {
        if (strcmp(test_case, test_cases[i].name) == 0) {
            test_cases[i].func();
            if (g_logged_unprintable)
                error("logged a message with non-printable characters");

            uacpi_state_reset();
            delete_xsdt(xsdt, 0);
            return 0;
        }
    }

    error("unknown test case '%s'", test_case);
    return 1;
}

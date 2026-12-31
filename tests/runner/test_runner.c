#include "argparser.h"
#include "helpers.h"
#include "tests.h"
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uacpi/acpi.h>
#include <uacpi/context.h>
#include <uacpi/event.h>
#include <uacpi/log.h>
#include <uacpi/namespace.h>
#include <uacpi/notify.h>
#include <uacpi/opregion.h>
#include <uacpi/osi.h>
#include <uacpi/platform/types.h>
#include <uacpi/resources.h>
#include <uacpi/status.h>
#include <uacpi/tables.h>
#include <uacpi/types.h>
#include <uacpi/uacpi.h>
#include <uacpi/utilities.h>
#include <uacpi/sleep.h>

// The test wants a FADT that doesn't describe any GPE blocks
#define API_TEST_NO_FADT_GPE_BLOCKS (1 << 0)

// The test wants uACPI initialized with UACPI_FLAG_BAD_CSUM_FATAL
#define API_TEST_BAD_CSUM_FATAL (1 << 1)

// The test doesn't want the runner's default root EC handler installed
#define API_TEST_NO_EC_HANDLER (1 << 2)

// The test wants a FADT whose PM1a event block is in system memory
#define API_TEST_MMIO_PM1_EVT_BLK (1 << 3)

/*
 * Tests that exercise the API directly instead of evaluating \MAIN, selected
 * by the value that the test case is expected to return.
 */
static const struct api_test {
    const char *name;
    void (*run)(void);
    unsigned flags;
} api_tests[] = {
    { "check-object-api-works", test_object_api, 0 },
    { "check-invalid-cid", test_invalid_cid, 0 },
    { "check-eval-handles-oom", test_eval_oom, 0 },
    { "check-namespace-node-lifetime", test_namespace_node_lifetime, 0 },
    { "check-invalid-sleep-package", test_invalid_sleep_package, 0 },
    {
        "check-object-refs-with-threads",
        test_object_refs_with_threads, 0
    },
    { "check-address-spaces-work", test_address_spaces, 0 },
    { "check-global-lock-nesting", test_global_lock_nesting, 0 },
    { "check-aml-mutex-api", test_aml_mutex_api, 0 },
    { "check-opregion-concurrency", test_opregion_concurrency, 0 },
    { "check-reg-opregions", test_reg_opregions, API_TEST_NO_EC_HANDLER },
    { "check-load-fadt", test_load_fadt, 0 },
    { "check-replaced-regions", test_replaced_regions, 0 },
#ifdef UACPI_PHYS_ADDR_IS_32BITS
    { "check-mappings-above-4gib", test_mappings_above_4gib, 0 },
#endif
#if UACPI_POINTER_SIZE == 4
    { "check-regions-of-4gib-or-more", test_regions_of_4gib_or_more, 0 },
#endif
#ifdef UACPI_NAMESPACE_NODE_USER_DATA
    {
        "check-namespace-node-user-data",
        test_namespace_node_user_data, 0
    },
#endif
    { "check-notify-install-handles-oom", test_notify_install_oom, 0 },
    { "check-notify-handlers-dont-deadlock", test_notify_handlers_vs_work, 0 },
    { "check-event-api-doesnt-deadlock", test_event_api_vs_work, 0 },
    { "check-gpe-handlers-work", test_gpe_handlers, 0 },
    { "check-wake-gpes-work", test_wake_gpes, 0 },
    { "check-gpe-blocks-work", test_gpe_blocks, 0 },
    {
        "check-gpe-block-works-without-fadt-gpes",
        test_gpe_block_without_fadt_gpes, API_TEST_NO_FADT_GPE_BLOCKS
    },
    {
        "check-state-reset-waits-for-gpe-work",
        test_state_reset_vs_gpe_work, 0
    },
    {
        "check-state-reset-waits-for-notifications",
        test_state_reset_vs_notifications, API_TEST_NO_FADT_GPE_BLOCKS
    },
    { "check-aml-with-threads", test_aml_with_threads, 0 },
};

/*
 * Tests that don't need any AML to work with. These are selected by name, and
 * are run against an empty DSDT.
 */
static const struct api_test builtin_tests[] = {
    { "resource-tests", run_resource_tests, 0 },
    { "i2c-large-vendor-data", test_i2c_large_vendor_data, 0 },
    { "large-vendor-resource", test_large_vendor_resource, 0 },
    { "empty-vendor-resource", test_empty_vendor_resource, 0 },
    { "fixed-events", test_fixed_events, 0 },
    {
        "mmio-pm1-event-block", test_mmio_pm1_evt_blk,
        API_TEST_MMIO_PM1_EVT_BLK
    },
    { "init-oom", test_init_oom, 0 },
    {
        "state-reset-waits-for-sci", test_state_reset_vs_sci,
        API_TEST_NO_FADT_GPE_BLOCKS
    },
    { "global-lock", test_global_lock, 0 },
    { "gas-mappings", test_gas_mappings, 0 },
    {
        "bad-checksum-tables", test_bad_checksum_tables,
        API_TEST_BAD_CSUM_FATAL
    },
};

static const struct api_test *find_api_test(
    const struct api_test *tests, size_t num_tests, const char *name
)
{
    size_t i;

    for (i = 0; i < num_tests; ++i) {
        if (strcmp(name, tests[i].name) == 0)
            return &tests[i];
    }

    return NULL;
}

static uacpi_object_type string_to_object_type(const char *str)
{
    if (strcmp(str, "int") == 0)
        return UACPI_OBJECT_INTEGER;
    if (strcmp(str, "str") == 0)
        return UACPI_OBJECT_STRING;

    error("Unsupported type for validation: %s", str);
    return UACPI_OBJECT_UNINITIALIZED;
}

static void validate_ret_against_expected(
    uacpi_object *obj, uacpi_object_type expected_type, const char *expected_val
)
{
    uacpi_object_type type = uacpi_object_get_type(obj);

    if (type != expected_type)
        error(
            "returned type '%s' doesn't match expected '%s",
            uacpi_object_type_to_string(expected_type),
            uacpi_object_type_to_string(type)
        );

    switch (type) {
    case UACPI_OBJECT_INTEGER: {
        uacpi_u64 expected_int = strtoull(expected_val, NULL, 0);
        uacpi_u64 actual_int;

        uacpi_object_get_integer(obj, &actual_int);

        if (expected_int != actual_int)
            error(
                "returned value '%" PRIu64 "' doesn't match expected '%" PRIu64
                "'", actual_int, expected_int
            );

        break;
    }
    case UACPI_OBJECT_STRING: {
        uacpi_data_view view;
        const char *actual_str;

        uacpi_object_get_string_or_buffer(obj, &view);
        actual_str = view.text;

        if (strcmp(expected_val, actual_str) != 0)
            error(
                "returned value '%s' doesn't match expected '%s'",
                actual_str, expected_val
            );

        break;
    }
    default:
        abort();
    }
}

static void nested_printf(uacpi_u32 depth, const char *fmt, ...)
{
    va_list va;
    size_t padding = depth * 4;

    while (padding-- > 0)
        printf(" ");

    va_start(va, fmt);
    vprintf(fmt, va);
    va_end(va);
}

static void dump_resources(
    uacpi_u32 depth, uacpi_namespace_node *node,
    uacpi_status (*cb)(uacpi_namespace_node *, uacpi_resources **),
    const char *name
)
{
    uacpi_resources *res;
    uacpi_status ret = cb(node, &res);

    if (ret == UACPI_STATUS_OK) {
        // TODO: dump resources here
        nested_printf(depth, "  %s: <%u bytes>\n", name, res->length);
        uacpi_free_resources(res);
    } else if (ret != UACPI_STATUS_NOT_FOUND)
        nested_printf(
            depth, "  %s: unable to evaluate (%s)\n", name,
            uacpi_status_to_string(ret)
        );
}

static void run_osc(uacpi_u32 depth, uacpi_namespace_node *node)
{
    // Platform-wide _OSC UUID 0811B06E-4A27-44F9-8D60-3CBBC22E7B48
    static const uint8_t platform_uuid[16] = {
        0x6E, 0xB0, 0x11, 0x08, 0x27, 0x4A, 0xF9, 0x44,
        0x8D, 0x60, 0x3C, 0xBB, 0xC2, 0x2E, 0x7B, 0x48,
    };
    // PCI host bridge _OSC UUID 33DB4D5B-1FF7-401C-9657-7441C03DD766
    static const uint8_t pci_uuid[16] = {
        0x5B, 0x4D, 0xDB, 0x33, 0xF7, 0x1F, 0x1C, 0x40,
        0x96, 0x57, 0x74, 0x41, 0xC0, 0x3D, 0xD7, 0x66,
    };
    uint32_t capabilities[3] = { 0, 0xFFFFFFFF, 0xFFFFFFFF };
    uacpi_object *args[4];
    uacpi_object_array arr;
    uacpi_object *ret_obj = NULL;
    uacpi_data_view view;
    uacpi_status ret;
    size_t i;

    arr.objects = args;
    arr.count = UACPI_ARRAY_SIZE(args);

    if (node == uacpi_namespace_get_predefined(UACPI_PREDEFINED_NAMESPACE_SB))
        view.const_bytes = platform_uuid;
    else
        view.const_bytes = pci_uuid;
    view.length = 16;
    args[0] = uacpi_object_create_buffer(view);
    args[1] = uacpi_object_create_integer(1);
    args[2] = uacpi_object_create_integer(UACPI_ARRAY_SIZE(capabilities));

    view.const_bytes = (const uint8_t*)capabilities;
    view.length = sizeof(capabilities);
    args[3] = uacpi_object_create_buffer(view);

    ret = uacpi_eval(node, "_OSC", &arr, &ret_obj);
    for (i = 0; i < UACPI_ARRAY_SIZE(args); ++i)
        uacpi_object_unref(args[i]);

    if (ret == UACPI_STATUS_OK) {
        nested_printf(depth, "  _OSC: ok\n");
        uacpi_object_unref(ret_obj);
    } else if (ret != UACPI_STATUS_NOT_FOUND) {
        nested_printf(
            depth, "  _OSC: unable to evaluate (%s)\n",
            uacpi_status_to_string(ret)
        );
    }
}

static uacpi_iteration_decision dump_one_node(
    void *ptr, uacpi_namespace_node *node, uacpi_u32 depth
)
{
    struct uacpi_namespace_node_info *info;
    uacpi_status ret = uacpi_get_namespace_node_info(node, &info);
    uacpi_namespace_node *osc;
    const char *path;
    bool has_osc;

    UACPI_UNUSED(ptr);

    if (uacpi_unlikely_error(ret)) {
        uacpi_object_name name = uacpi_namespace_node_name(node);

        fprintf(
            stderr, "unable to get node %.4s info: %s\n", name.text,
            uacpi_status_to_string(ret)
        );
        exit(1);
    }

    path = uacpi_namespace_node_generate_absolute_path(node);
    nested_printf(
        depth, "%s [%s]", path, uacpi_object_type_to_string(info->type)
    );
    uacpi_free_absolute_path(path);

    if (info->type == UACPI_OBJECT_METHOD)
        printf(" (%d args)", info->num_params);

    has_osc = info->type == UACPI_OBJECT_DEVICE &&
              uacpi_namespace_node_find(node, "_OSC", &osc) == UACPI_STATUS_OK;

    if (info->flags || has_osc)
        printf(" {\n");

    if (info->flags)
        nested_printf(depth, "    _ADR: %016" PRIX64 "\n", info->adr);

    if (info->flags & UACPI_NS_NODE_INFO_HAS_HID)
        nested_printf(depth, "    _HID: %s\n", info->hid.value);

    if (info->flags & UACPI_NS_NODE_INFO_HAS_CID) {
        size_t i;

        nested_printf(depth, "    _CID: ");
        for (i = 0; i < info->cid.num_ids; ++i)
            printf("%s ", info->cid.ids[i].value);

        printf("\n");
    }

    if (info->flags & UACPI_NS_NODE_INFO_HAS_UID)
        nested_printf(depth, "    _UID: %s\n", info->uid.value);

    if (info->flags & UACPI_NS_NODE_INFO_HAS_CLS)
        nested_printf(depth, "    _CLS: %s\n", info->cls.value);

    if (info->flags & UACPI_NS_NODE_INFO_HAS_SXD)
        nested_printf(
            depth, "  _SxD: S1->D%d S2->D%d S3->D%d S4->D%d\n", info->sxd[0],
            info->sxd[1], info->sxd[2], info->sxd[3]
        );

    if (info->flags & UACPI_NS_NODE_INFO_HAS_SXW)
        nested_printf(
            depth, "  _SxW: S0->D%d S1->D%d S2->D%d S3->D%d S4->D%d\n",
            info->sxw[0], info->sxw[1], info->sxw[2], info->sxw[3], info->sxw[4]
        );

    if (info->flags) {
        if (info->type == UACPI_OBJECT_DEVICE) {
            dump_resources(depth, node, uacpi_get_current_resources, "_CRS");
            dump_resources(depth, node, uacpi_get_possible_resources, "_PRS");
        }
    }

    if (has_osc)
        run_osc(depth, node);

    if (info->flags || has_osc)
        nested_printf(depth, "}\n");
    else
        printf("\n");

    uacpi_free_namespace_node_info(info);
    return UACPI_ITERATION_DECISION_CONTINUE;
}

static void enumerate_namespace(void)
{
    uacpi_namespace_node *root = uacpi_namespace_root();

    dump_one_node(NULL, root, 0);
    uacpi_namespace_for_each_child_simple(root, dump_one_node, NULL);
}

/*
 * DefinitionBlock ("x.aml", "SSDT", 1, "uTEST", "OVERRIDE", 0xF0F0F0F0)
 * {
 *     Name (VAL, "TestRunner")
 * }
 */
static uint8_t table_override[] = {
    0x53, 0x53, 0x44, 0x54, 0x35, 0x00, 0x00, 0x00,
    0x01, 0xa1, 0x75, 0x54, 0x45, 0x53, 0x54, 0x00,
    0x4f, 0x56, 0x45, 0x52, 0x52, 0x49, 0x44, 0x45,
    0xf0, 0xf0, 0xf0, 0xf0, 0x49, 0x4e, 0x54, 0x4c,
    0x25, 0x09, 0x20, 0x20, 0x08, 0x56, 0x41, 0x4c,
    0x5f, 0x0d, 0x54, 0x65, 0x73, 0x74, 0x52, 0x75,
    0x6e, 0x6e, 0x65, 0x72, 0x00
};

/*
 * DefinitionBlock ("x.aml", "SSDT", 1, "uTEST", "RUNRIDTB", 0xF0F0F0F0)
 * {
 *     Name (\_SI.TID, "uACPI")
 *     Printf("TestRunner ID SSDT loaded!")
 * }
 */
static uint8_t runner_id_table[] = {
    0x53, 0x53, 0x44, 0x54, 0x55, 0x00, 0x00, 0x00,
    0x01, 0x45, 0x75, 0x54, 0x45, 0x53, 0x54, 0x00,
    0x52, 0x55, 0x4e, 0x52, 0x49, 0x44, 0x54, 0x42,
    0xf0, 0xf0, 0xf0, 0xf0, 0x49, 0x4e, 0x54, 0x4c,
    0x25, 0x09, 0x20, 0x20, 0x08, 0x5c, 0x2e, 0x5f,
    0x53, 0x49, 0x5f, 0x54, 0x49, 0x44, 0x5f, 0x0d,
    0x75, 0x41, 0x43, 0x50, 0x49, 0x00, 0x70, 0x0d,
    0x54, 0x65, 0x73, 0x74, 0x52, 0x75, 0x6e, 0x6e,
    0x65, 0x72, 0x20, 0x49, 0x44, 0x20, 0x53, 0x53,
    0x44, 0x54, 0x20, 0x6c, 0x6f, 0x61, 0x64, 0x65,
    0x64, 0x21, 0x00, 0x5b, 0x31
};

static uacpi_table_installation_disposition handle_table_install(
    struct acpi_sdt_hdr *hdr, uacpi_u64 *out_override
)
{
    if (!strncmp(hdr->oem_table_id, "DENYTABL", sizeof(hdr->oem_table_id)))
        return UACPI_TABLE_INSTALLATION_DISPOSITION_DENY;

    if (strncmp(hdr->oem_table_id, "OVERTABL", sizeof(hdr->oem_table_id)))
        return UACPI_TABLE_INSTALLATION_DISPOSITION_ALLOW;

    *out_override = (uacpi_virt_addr)table_override;
    return UACPI_TABLE_INSTALLATION_DISPOSITION_VIRTUAL_OVERRIDE;
}

static uacpi_status handle_notify(
    uacpi_handle handle, uacpi_namespace_node *node, uacpi_u64 value
)
{
    const char *path = uacpi_namespace_node_generate_absolute_path(node);

    UACPI_UNUSED(handle);

    printf("Received a notification from %s %" PRIx64 "\n", path, value);

    uacpi_free_absolute_path(path);
    return UACPI_STATUS_OK;
}

static uacpi_status handle_ec(uacpi_region_op op, uacpi_handle op_data)
{
    switch (op) {
    case UACPI_REGION_OP_READ: {
        uacpi_region_rw_data *rw_data = (uacpi_region_rw_data*)op_data;

        rw_data->value = 0;
        UACPI_FALLTHROUGH;
    }
    case UACPI_REGION_OP_ATTACH:
    case UACPI_REGION_OP_DETACH:
    case UACPI_REGION_OP_WRITE:
        return UACPI_STATUS_OK;
    default:
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
}

static uacpi_interrupt_ret handle_gpe(
    uacpi_handle handle, uacpi_namespace_node *node, uint16_t idx
)
{
    UACPI_UNUSED(handle);
    UACPI_UNUSED(node);
    UACPI_UNUSED(idx);

    return UACPI_INTERRUPT_HANDLED | UACPI_GPE_REENABLE;
}

// A null 'dsdt_path' stands for an empty DSDT
static void run_test(
    const char *dsdt_path, const vector_t *ssdt_paths,
    const struct api_test *api_test, uacpi_object_type expected_type,
    const char *expected_value, bool dump_namespace, bool run_pts3
)
{
    static uint8_t early_table_buf[4096];
    struct acpi_rsdp rsdp = { 0 };
    struct full_xsdt *xsdt;
    uacpi_status st;
    uacpi_table tbl;
    uacpi_u64 init_flags;
    bool is_test_mode;
    uacpi_object *ret = NULL;

    g_no_fadt_gpe_blocks = api_test != NULL &&
                           (api_test->flags & API_TEST_NO_FADT_GPE_BLOCKS);
    g_mmio_pm1_evt_blk = api_test != NULL &&
                         (api_test->flags & API_TEST_MMIO_PM1_EVT_BLK);

    xsdt = make_xsdt(&rsdp, dsdt_path, ssdt_paths);
    g_rsdp = (uacpi_phys_addr)((uintptr_t)&rsdp);

    st = uacpi_setup_early_table_access(
        early_table_buf, sizeof(early_table_buf)
    );
    ensure_ok_status(st);

    st = uacpi_table_find_by_signature(ACPI_DSDT_SIGNATURE, &tbl);
    ensure_ok_status(st);

    if (strncmp(tbl.hdr->signature, ACPI_DSDT_SIGNATURE, 4) != 0)
        error("broken early table access!");

    st = uacpi_table_unref(&tbl);
    ensure_ok_status(st);

    init_flags = UACPI_FLAG_NO_ACPI_MODE;
    if (api_test != NULL && (api_test->flags & API_TEST_BAD_CSUM_FATAL))
        init_flags |= UACPI_FLAG_BAD_CSUM_FATAL;

    st = uacpi_initialize(init_flags);
    ensure_ok_status(st);

    /*
     * Go through all AML tables and manually bump their reference counts here
     * so that they're mapped before the call to uacpi_namespace_load(). The
     * reason we need this is to disambiguate calls to uacpi_kernel_map() with
     * a synthetic physical address (that is actually a virtual address for
     * tables that we constructed earlier) or a real physical address that comes
     * from some operation region or any other AML code or action.
     */
    uacpi_table_find_by_signature(ACPI_DSDT_SIGNATURE, &tbl);

    st = uacpi_table_find_by_signature(ACPI_SSDT_SIGNATURE, &tbl);
    while (st == UACPI_STATUS_OK) {
        uacpi_table_ref(&tbl);
        st = uacpi_table_find_next_with_same_signature(&tbl);
    }

    g_expect_virtual_addresses = false;

    st = uacpi_install_notify_handler(
        uacpi_namespace_root(), handle_notify, NULL
    );
    ensure_ok_status(st);

    st = uacpi_set_table_installation_handler(handle_table_install);
    ensure_ok_status(st);

    st = uacpi_install_interface("TestRunner", UACPI_INTERFACE_KIND_FEATURE);
    ensure_ok_status(st);

    st = uacpi_uninstall_interface("Windows 2006");
    ensure_ok_status(st);

    st = uacpi_uninstall_interface("Windows 2006");
    if (st != UACPI_STATUS_NOT_FOUND)
        error("couldn't uninstall interface");

    st = uacpi_enable_host_interface(UACPI_HOST_INTERFACE_3_0_THERMAL_MODEL);
    ensure_ok_status(st);

    st = uacpi_enable_host_interface(UACPI_HOST_INTERFACE_MODULE_DEVICE);
    ensure_ok_status(st);

    is_test_mode = api_test != NULL ||
                   expected_type != UACPI_OBJECT_UNINITIALIZED;
    if (is_test_mode) {
        st = uacpi_table_install(runner_id_table, NULL);
        ensure_ok_status(st);
    }

    st = uacpi_namespace_load();
    ensure_ok_status(st);

    if (is_test_mode) {
        uacpi_object *runner_id = UACPI_NULL;
        uacpi_data_view view;

        st = uacpi_eval_typed(
            UACPI_NULL, "\\_SI.TID", UACPI_NULL, UACPI_OBJECT_STRING_BIT,
            &runner_id
        );
        ensure_ok_status(st);

        st = uacpi_object_get_string_or_buffer(runner_id, &view);
        ensure_ok_status(st);

        if (strcmp(view.text, "uACPI") != 0)
            error("invalid test runner id");
        uacpi_object_unref(runner_id);
    }

    if (api_test == NULL || !(api_test->flags & API_TEST_NO_EC_HANDLER)) {
        st = uacpi_install_address_space_handler(
            uacpi_namespace_root(), UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER,
            handle_ec, NULL
        );
        ensure_ok_status(st);
    }

    if (!g_no_fadt_gpe_blocks) {
        st = uacpi_install_gpe_handler(
            UACPI_NULL, 123, UACPI_GPE_TRIGGERING_EDGE, handle_gpe, NULL
        );
        ensure_ok_status(st);

        st = uacpi_enable_gpe(UACPI_NULL, 123);
        ensure_ok_status(st);

        st = uacpi_disable_gpe(UACPI_NULL, 123);
        ensure_ok_status(st);

        st = uacpi_uninstall_gpe_handler(UACPI_NULL, 123, handle_gpe);
        ensure_ok_status(st);
    }

    st = uacpi_namespace_initialize();
    ensure_ok_status(st);

    if (dump_namespace)
        enumerate_namespace();

    if (run_pts3)
        uacpi_prepare_for_sleep_state(UACPI_SLEEP_STATE_S3);

    if (!is_test_mode)
        goto done;

    if (api_test != NULL) {
        api_test->run();
        goto done;
    }

    st = uacpi_eval(UACPI_NULL, "\\MAIN", UACPI_NULL, &ret);

    ensure_ok_status(st);
    if (ret == NULL)
        error("\\MAIN didn't return a value");
    validate_ret_against_expected(ret, expected_type, expected_value);

    uacpi_object_unref(ret);
done:
    uacpi_state_reset();
    delete_xsdt(xsdt, ssdt_paths->count);
    interface_cleanup();
}

static uacpi_log_level log_level_from_string(const char *arg)
{
    static struct {
        const char *str;
        uacpi_log_level level;
    } log_levels[] = {
        { "debug", UACPI_LOG_DEBUG },
        { "trace", UACPI_LOG_TRACE },
        { "info", UACPI_LOG_INFO },
        { "warning", UACPI_LOG_WARN },
        { "error", UACPI_LOG_ERROR },
    };
    size_t i;

    for (i = 0; i < UACPI_ARRAY_SIZE(log_levels); i++)
        if (strcmp(log_levels[i].str, arg) == 0)
            return log_levels[i].level;

    error("invalid log level %s", arg);
    return UACPI_LOG_INFO;
}

static arg_spec_t DSDT_PATH_ARG = ARG_POS(
    "dsdt-path", "path to the DSDT to run"
);

static arg_spec_t EXPECT_ARG = ARG_LIST(
    "expect", 'r',
    "test mode, evaluate \\MAIN and expect <expected-type> <expected-value>"
);
static arg_spec_t EXTRA_TABLES_ARG = ARG_LIST(
    "extra-tables", 'x', "a list of extra SSDTs to load"
);
static arg_spec_t ENUMERATE_NAMESPACE_ARG = ARG_FLAG(
    "enumerate-namespace", 'd', "dump the entire namespace after loading it"
);
static arg_spec_t RUN_PTS3_ARG = ARG_FLAG(
    "run-pts3", 's', "run _PTS(3) after loading the namespace"
);
static arg_spec_t WHILE_LOOP_TIMEOUT_ARG = ARG_PARAM(
    "while-loop-timeout", 't',
    "number of seconds to use for the while loop timeout"
);
static arg_spec_t LOG_LEVEL_ARG = ARG_PARAM(
    "log-level", 'l',
    "log level to set, one of: debug, trace, info, warning, error"
);
static arg_spec_t BUILTIN_ARG = ARG_PARAM(
    "builtin", 'a',
    "name of a builtin API test to run"
);
static arg_spec_t LIST_BUILTIN_ARG = ARG_FLAG(
    "list-builtin", 'b', "list the builtin API tests, one per line, and exit"
);
static arg_spec_t HELP_ARG = ARG_HELP(
    "help", 'h', "Display this menu and exit"
);

static arg_spec_t *const POSITIONAL_ARGS[] = {
    &DSDT_PATH_ARG,
};

static arg_spec_t *const OPTION_ARGS[] = {
    &EXPECT_ARG,
    &EXTRA_TABLES_ARG,
    &ENUMERATE_NAMESPACE_ARG,
    &RUN_PTS3_ARG,
    &WHILE_LOOP_TIMEOUT_ARG,
    &LOG_LEVEL_ARG,
    &BUILTIN_ARG,
    &LIST_BUILTIN_ARG,
    &HELP_ARG,
};

static const arg_parser_t PARSER = {
    .positional_args = POSITIONAL_ARGS,
    .num_positional_args = UACPI_ARRAY_SIZE(POSITIONAL_ARGS),
    .option_args = OPTION_ARGS,
    .num_option_args = UACPI_ARRAY_SIZE(OPTION_ARGS),
};

int main(int argc, char *argv[])
{
    const char *dsdt_path = NULL;
    const struct api_test *api_test = NULL;
    const char *expected_value = NULL;
    uacpi_object_type expected_type = UACPI_OBJECT_UNINITIALIZED;
    bool dump_namespace, run_pts3;
    uacpi_log_level log_level;
    size_t i;

    parse_args(&PARSER, argc, argv);

    if (is_set(&LIST_BUILTIN_ARG)) {
        for (i = 0; i < UACPI_ARRAY_SIZE(builtin_tests); ++i)
            puts(builtin_tests[i].name);
        return 0;
    }

    uacpi_context_set_loop_timeout(get_uint_or(&WHILE_LOOP_TIMEOUT_ARG, 3));

    if (is_set(&BUILTIN_ARG)) {
        if (DSDT_PATH_ARG.values.count != 0)
            error("a builtin test can't be given a DSDT to run against");

        api_test = find_api_test(
            builtin_tests, UACPI_ARRAY_SIZE(builtin_tests),
            get(&BUILTIN_ARG)
        );
        if (api_test == NULL)
            error("unknown builtin test '%s'", get(&BUILTIN_ARG));
    } else {
        dsdt_path = get(&DSDT_PATH_ARG);
    }

    if (api_test == NULL && is_set(&EXPECT_ARG)) {
        if (EXPECT_ARG.values.count != 2)
            error("bad --expect format");

        expected_type = string_to_object_type(EXPECT_ARG.values.blobs[0].data);
        expected_value = EXPECT_ARG.values.blobs[1].data;

        api_test = find_api_test(
            api_tests, UACPI_ARRAY_SIZE(api_tests), expected_value
        );
    }

    dump_namespace = is_set(&ENUMERATE_NAMESPACE_ARG);
    run_pts3 = is_set(&RUN_PTS3_ARG);
    // Don't spam the log with traces if enumeration is enabled
    log_level = dump_namespace ? UACPI_LOG_INFO : UACPI_LOG_TRACE;

    if (is_set(&LOG_LEVEL_ARG))
        log_level = log_level_from_string(get(&LOG_LEVEL_ARG));

    uacpi_context_set_log_level(log_level);

    run_test(
        dsdt_path, &EXTRA_TABLES_ARG.values, api_test,
        expected_type, expected_value, dump_namespace, run_pts3
    );

    return 0;
}

#include "helpers.h"
#include "os.h"
#include "tests.h"
#include <inttypes.h>
#include <string.h>
#include <uacpi/acpi.h>
#include <uacpi/io.h>
#include <uacpi/kernel_api.h>
#include <uacpi/namespace.h>
#include <uacpi/notify.h>
#include <uacpi/opregion.h>
#include <uacpi/resources.h>
#include <uacpi/sleep.h>
#include <uacpi/tables.h>
#include <uacpi/types.h>
#include <uacpi/utilities.h>

static void check_ok(uacpi_object **objects, uacpi_object_array *arr)
{
    uacpi_u64 ret;
    uacpi_status st = uacpi_eval_integer(UACPI_NULL, "CHEK", arr, &ret);

    ensure_ok_status(st);
    if (!ret)
        error("integer check failed");
    uacpi_object_unref(objects[1]);
}

static void check_dereference_named_object(void)
{
    uacpi_object *ref, *obj;
    uacpi_u64 value;
    int i;

    /*
     * Dropping the references that we get must leave the ones that the
     * namespace has alone, so do it more than once.
     */
    for (i = 0; i < 3; i++) {
        ensure_ok_status(uacpi_eval_simple_typed(
            UACPI_NULL, "\\RINT", UACPI_OBJECT_REFERENCE_BIT, &ref
        ));
        ensure_ok_status(uacpi_object_get_dereferenced(ref, &obj));
        uacpi_object_unref(ref);

        ensure_ok_status(uacpi_object_get_integer(obj, &value));
        if (value != 0xCAFEBABE)
            error("dereferenced an unexpected value %"PRIu64, value);
        uacpi_object_unref(obj);
    }

    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\INTG", &value));
    if (value != 0xCAFEBABE)
        error("INTG has an unexpected value %"PRIu64, value);
}

static void check_assign_package(void)
{
    uacpi_object *objects[5], *element;
    uacpi_object_array in, out;
    uacpi_data_view view;
    size_t i;

    view.const_text = "string";
    view.length = 6;

    element = uacpi_object_create_integer(0xCAFE);
    in.objects = &element;
    in.count = 1;

    objects[0] = uacpi_object_create_uninitialized();
    objects[1] = uacpi_object_create_integer(0xDEADBEEF);
    objects[2] = uacpi_object_create_string(view);
    objects[3] = uacpi_object_create_buffer(view);
    objects[4] = uacpi_object_create_reference(element);

    for (i = 0; i < UACPI_ARRAY_SIZE(objects); i++) {
        ensure_ok_status(uacpi_object_assign_package(objects[i], in));
        ensure_ok_status(uacpi_object_get_package(objects[i], &out));
        if (out.count != 1 || out.objects[0] != element)
            error("object %zu has unexpected contents", i);

        uacpi_object_unref(objects[i]);
    }

    uacpi_object_unref(element);
}

void test_object_api(void)
{
    uacpi_status st;
    uacpi_object_array arr;
    uacpi_object *objects[2];
    uacpi_data_view view;
    uacpi_object *tmp;
    uint8_t buffer[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    uacpi_object *pkg[3];
    uacpi_object_array arr1;

    arr.objects = objects;
    objects[0] = uacpi_object_create_integer(1);

    // Calling with a wrong number of arguments must fail cleanly
    arr.count = 1;
    st = uacpi_eval(UACPI_NULL, "CHEK", &arr, UACPI_NULL);
    if (st != UACPI_STATUS_INVALID_ARGUMENT)
        error("expected call with a bad arg count to fail");
    arr.count = UACPI_ARRAY_SIZE(objects);

    st = uacpi_object_create_integer_safe(
        0xDEADBEEFDEADBEEF, UACPI_OVERFLOW_DISALLOW, &objects[1]
    );
    if (st != UACPI_STATUS_INVALID_ARGUMENT)
        error("expected integer creation to fail");

    objects[1] = uacpi_object_create_integer(0xDEADBEEF);
    check_ok(objects, &arr);

    st = uacpi_object_assign_integer(objects[0], 2);
    ensure_ok_status(st);

    objects[1] = uacpi_object_create_cstring("Hello World");
    uacpi_object_ref(objects[1]);
    check_ok(objects, &arr);

    view.const_text = "Hello World";
    // Don't include the null byte to check if this is accounted for
    view.length = 11;

    uacpi_object_assign_string(objects[1], view);
    check_ok(objects, &arr);

    st = uacpi_object_assign_integer(objects[0], 3);
    ensure_ok_status(st);
    tmp = uacpi_object_create_cstring("XXXX");
    objects[1] = uacpi_object_create_reference(tmp);
    uacpi_object_unref(tmp);
    check_ok(objects, &arr);

    st = uacpi_object_assign_integer(objects[0], 4);
    ensure_ok_status(st);
    view.const_bytes = buffer;
    view.length = sizeof(buffer);
    objects[1] = uacpi_object_create_buffer(view);
    check_ok(objects, &arr);

    st = uacpi_object_assign_integer(objects[0], 5);
    ensure_ok_status(st);

    pkg[0] = uacpi_object_create_uninitialized();
    view.const_text = "First Element";
    view.length = strlen(view.const_text);
    uacpi_object_assign_string(pkg[0], view);

    pkg[1] = uacpi_object_create_cstring("test");
    st = uacpi_object_assign_integer(pkg[1], 2);
    ensure_ok_status(st);

    buffer[0] = 1;
    buffer[1] = 2;
    buffer[2] = 3;
    view.const_bytes = buffer;
    view.length = 3;
    pkg[2] = uacpi_object_create_buffer(view);
    st = uacpi_object_assign_buffer(pkg[2], view);

    arr1.objects = pkg;
    arr1.count = 3;
    objects[1] = uacpi_object_create_package(arr1);
    uacpi_object_assign_package(objects[1], arr1);
    check_ok(objects, &arr);
    uacpi_object_unref(pkg[0]);
    uacpi_object_unref(pkg[1]);
    uacpi_object_unref(pkg[2]);

    uacpi_object_unref(objects[0]);

    check_assign_package();
    check_dereference_named_object();
}

void test_invalid_cid(void)
{
    static const char *const devices[] = { "\\DEV0", "\\DEV1" };
    uacpi_namespace_node *node;
    uacpi_pnp_id_list *list;
    size_t i;

    for (i = 0; i < UACPI_ARRAY_SIZE(devices); i++) {
        ensure_ok_status(uacpi_namespace_node_find(
            UACPI_NULL, devices[i], &node
        ));
        if (uacpi_eval_cid(node, &list) !=
            UACPI_STATUS_AML_INCOMPATIBLE_OBJECT_TYPE)
            error("%s._CID was not rejected", devices[i]);
    }

    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\DEV2", &node));
    ensure_ok_status(uacpi_eval_cid(node, &list));
    if (list->num_ids != 2 || strcmp(list->ids[0].value, "TEST0001") != 0 ||
        strcmp(list->ids[1].value, "PNP0C02") != 0)
        error("DEV2._CID has unexpected contents");
    uacpi_free_pnp_id_list(list);
}

static uacpi_status eval_object(const char *path)
{
    uacpi_object *obj = UACPI_NULL;
    uacpi_status st;

    st = uacpi_eval_simple(UACPI_NULL, path, &obj);
    if (uacpi_unlikely_error(st)) {
        if (obj != UACPI_NULL)
            error("%s returned both an object and an error", path);
        return st;
    }

    uacpi_object_unref(obj);
    return UACPI_STATUS_OK;
}

static uacpi_status eval_cid(const char *path)
{
    uacpi_namespace_node *node;
    uacpi_pnp_id_list *list;
    uacpi_status st;

    st = uacpi_namespace_node_find(UACPI_NULL, path, &node);
    if (uacpi_unlikely_error(st))
        return st;

    st = uacpi_eval_cid(node, &list);
    if (uacpi_likely_success(st))
        uacpi_free_pnp_id_list(list);

    return st;
}

static void fail_every_alloc(
    uacpi_status (*eval)(const char*), const char *path
)
{
    uacpi_status st;
    uacpi_u32 n;

    for (n = 1;; n++) {
        fail_nth_alloc(n);
        st = eval(path);

        if (cancel_alloc_failure()) {
            ensure_ok_status(st);
            break;
        }

        if (st != UACPI_STATUS_OUT_OF_MEMORY)
            error("%s: unexpected status at allocation %u", path, n);
    }

    if (n == 1)
        error("%s didn't allocate anything", path);
}

static void test_many_names_oom(void)
{
    uacpi_status st;
    uacpi_u32 n;

    for (n = 1;; n++) {
        fail_nth_alloc(n);
        st = uacpi_execute_simple(UACPI_NULL, "\\MANY");

        if (cancel_alloc_failure())
            break;

        // Not an error if it's the hash table, that one is optional
        if (st != UACPI_STATUS_OK && st != UACPI_STATUS_OUT_OF_MEMORY)
            error("unexpected status at allocation %u", n);
    }

    ensure_ok_status(st);
}

// The address of the device is looked up when the region is first accessed
static void test_pci_oom(void)
{
    uacpi_status st;
    uacpi_u64 id;
    uacpi_u32 n;

    for (n = 1;; n++) {
        fail_nth_alloc(n);
        st = uacpi_eval_simple_integer(UACPI_NULL, "\\RPCI", &id);
        cancel_alloc_failure();

        if (st == UACPI_STATUS_OK)
            break;
        if (st != UACPI_STATUS_OUT_OF_MEMORY)
            error("unexpected status at allocation %u", n);
    }

    if (id != 0xA000001C)
        error("accessed the wrong PCI device after %u failures", n - 1);
}

void test_eval_oom(void)
{
    static const char *const paths[] = { "\\PKG0", "\\RPKG", "\\RLCL" };
    size_t i;

    for (i = 0; i < UACPI_ARRAY_SIZE(paths); i++)
        fail_every_alloc(eval_object, paths[i]);

    fail_every_alloc(eval_cid, "\\DEV0");
    test_many_names_oom();
    test_pci_oom();
}

static uacpi_status check_removed_node(
    uacpi_handle opaque, uacpi_namespace_node *node, uacpi_u64 value
)
{
    uacpi_u64 *out_value = opaque;
    uacpi_namespace_node *parent;
    const uacpi_char *path;

    // Wait for the method that has created the node to finish
    while (uacpi_namespace_node_find(UACPI_NULL, "\\DEV1", &parent) !=
           UACPI_STATUS_NOT_FOUND)
        millisecond_sleep(1);

    path = uacpi_namespace_node_generate_absolute_path(node);
    if (path == UACPI_NULL || strcmp(path, "\\DEV1.DEV2") != 0)
        error("unexpected path of a removed node");
    uacpi_free_absolute_path(path);

    *out_value = value;
    return UACPI_STATUS_OK;
}

static uacpi_status check_method_local_alias(
    uacpi_handle opaque, uacpi_namespace_node *node, uacpi_u64 value
)
{
    uacpi_u64 *out_value = opaque;
    uacpi_namespace_node *alias;

    UACPI_UNUSED(node);

    if (uacpi_namespace_node_find(UACPI_NULL, "\\ALI0", &alias) !=
        UACPI_STATUS_DENIED)
        error("a method-local alias is visible to the host");

    *out_value = value;
    return uacpi_execute_simple(UACPI_NULL, "\\DONE");
}

void test_namespace_node_lifetime(void)
{
    uacpi_namespace_node *node;
    uacpi_namespace_node_info *info;
    uacpi_u64 value = 0;
    uacpi_status st;

    st = uacpi_namespace_node_resolve_from_aml_namepath(
        UACPI_NULL, "NOPE", &node
    );
    if (st != UACPI_STATUS_NOT_FOUND)
        error("unexpected status: %s", uacpi_status_to_string(st));

    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\DEV0", &node));
    ensure_ok_status(uacpi_get_namespace_node_info(node, &info));
    if (info->type != UACPI_OBJECT_DEVICE)
        error("DEV0 has an unexpected type %d", info->type);
    uacpi_free_namespace_node_info(info);

    work_threads_start();

    ensure_ok_status(uacpi_install_notify_handler(
        uacpi_namespace_root(), check_removed_node, &value
    ));
    ensure_ok_status(uacpi_execute_simple(UACPI_NULL, "\\NTFY"));
    ensure_ok_status(uacpi_kernel_wait_for_work_completion());
    if (value != 0x80)
        error("DEV2 wasn't notified");
    ensure_ok_status(uacpi_uninstall_notify_handler(
        uacpi_namespace_root(), check_removed_node
    ));

    ensure_ok_status(uacpi_install_notify_handler(
        uacpi_namespace_root(), check_method_local_alias, &value
    ));
    ensure_ok_status(uacpi_execute_simple(UACPI_NULL, "\\ALIA"));
    ensure_ok_status(uacpi_kernel_wait_for_work_completion());
    if (value != 0x81)
        error("DEV3 wasn't notified");
    ensure_ok_status(uacpi_uninstall_notify_handler(
        uacpi_namespace_root(), check_method_local_alias
    ));

    work_threads_stop();
}

void test_invalid_sleep_package(void)
{
    uacpi_status st;

    ensure_ok_status(uacpi_prepare_for_sleep_state(UACPI_SLEEP_STATE_S3));

    st = uacpi_prepare_for_sleep_state(UACPI_SLEEP_STATE_S4);
    if (st != UACPI_STATUS_AML_INCOMPATIBLE_OBJECT_TYPE)
        error("unexpected status: %s", uacpi_status_to_string(st));
}

#define NUM_SHARED_OBJECTS 5000
static uacpi_object *g_shared_objects[NUM_SHARED_OBJECTS];

static void unref_shared_objects(void *opaque)
{
    size_t i;

    UACPI_UNUSED(opaque);

    for (i = 0; i < NUM_SHARED_OBJECTS; i++)
        uacpi_object_unref(g_shared_objects[i]);
}

static void dereference_named_object(void *opaque)
{
    uacpi_object *ref, *obj;
    size_t i;

    UACPI_UNUSED(opaque);

    for (i = 0; i < NUM_SHARED_OBJECTS; i++) {
        ensure_ok_status(uacpi_eval_simple(UACPI_NULL, "\\RINT", &ref));
        ensure_ok_status(uacpi_object_get_dereferenced(ref, &obj));
        uacpi_object_unref(ref);
        uacpi_object_unref(obj);
    }
}

static void run_alongside_overwrites(void (*fn)(void*))
{
    thread_t thread;
    size_t i;

    thread_create(&thread, fn, NULL);
    for (i = 0; i < NUM_SHARED_OBJECTS; i++)
        ensure_ok_status(uacpi_execute_simple(UACPI_NULL, "\\OVER"));
    thread_join(&thread);
}

void test_object_refs_with_threads(void)
{
    uacpi_u64 value;
    thread_t thread;
    size_t i;

    work_threads_start();

    // Both threads drop the last two references to the same objects
    for (i = 0; i < NUM_SHARED_OBJECTS; i++) {
        g_shared_objects[i] = uacpi_object_create_integer(i);
        uacpi_object_ref(g_shared_objects[i]);
    }
    thread_create(&thread, unref_shared_objects, NULL);
    unref_shared_objects(NULL);
    thread_join(&thread);


    // AML overwrites the object that the references lead to
    for (i = 0; i < NUM_SHARED_OBJECTS; i++) {
        ensure_ok_status(uacpi_eval_simple(
            UACPI_NULL, "\\RINT", &g_shared_objects[i]
        ));
    }
    run_alongside_overwrites(unref_shared_objects);
    run_alongside_overwrites(dereference_named_object);

    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\INTG", &value));
    if (value != 1)
        error("INTG has an unexpected value %"PRIu64, value);

    work_threads_stop();
}

#define CHECK_VALUE(x, y) \
    if ((x) != (y))       \
        error("check at %d failed", __LINE__);
#define CHECK_STRING(x, y) \
    if (strcmp((x), (y)))  \
        error("check at %d failed", __LINE__);

static void eval_one(uacpi_object *arg, uacpi_address_space type)
{
    uacpi_object_array arr = { 0 };
    uacpi_u64 out_value;
    uacpi_status st;

    arr.objects = &arg;
    arr.count = 1;

    st = uacpi_object_assign_integer(arg, type);
    ensure_ok_status(st);
    st = uacpi_eval_integer(NULL, "CHEK", &arr, &out_value);
    ensure_ok_status(st);

    if (!out_value)
        error("%s test failed", uacpi_address_space_to_string(type));
}

static uacpi_status ipmi_handler(uacpi_region_op op, uacpi_handle op_data)
{
    uacpi_region_ipmi_rw_data *ipmi = op_data;
    uint64_t response;
    const char *command;

    if (op == UACPI_REGION_OP_ATTACH || op == UACPI_REGION_OP_DETACH)
        return UACPI_STATUS_OK;
    CHECK_VALUE(op, UACPI_REGION_OP_IPMI_COMMAND);

    CHECK_VALUE(ipmi->in_out_message.length, 66);

    command = ipmi->in_out_message.const_text;
    if (!strcmp(command, "IPMICommandDEADBEE0"))
        response = 0xDEADBEE0;
    else if (!strcmp(command, "IPMICommandDEADBEEF"))
        response = 0xDEADBEEF;
    else
        error("invalid IPMI command %s", command);

    CHECK_VALUE(ipmi->command, response);

    memcpy(ipmi->in_out_message.data, &response, sizeof(response));
    return UACPI_STATUS_OK;
}

static uacpi_status gpio_handler(uacpi_region_op op, uacpi_handle op_data)
{
    uacpi_region_gpio_rw_data *rw_data = op_data;
    uacpi_resource *res;
    uacpi_status ret;
    uacpi_resource_gpio_connection *gpio;
    uacpi_namespace_node *gpio_node;
    uacpi_u64 bit_offset;
    uacpi_u64 *state;
    uacpi_u64 i;

    switch (op) {
    case UACPI_REGION_OP_ATTACH: {
        uacpi_region_attach_data *att_data = op_data;

        CHECK_VALUE(att_data->gpio_info.num_pins, 6);
        att_data->out_region_context = do_calloc(1, sizeof(uint64_t));
        return UACPI_STATUS_OK;
    }
    case UACPI_REGION_OP_DETACH: {
        uacpi_region_detach_data *det_data = op_data;

        free(det_data->region_context);
        return UACPI_STATUS_OK;
    }
    default:
        break;
    }

    ret = uacpi_get_resource_from_buffer(rw_data->connection, &res);
    ensure_ok_status(ret);

    CHECK_VALUE(res->type, UACPI_RESOURCE_TYPE_GPIO_CONNECTION);
    gpio = &res->gpio_connection;

    ret = uacpi_namespace_node_find(NULL, gpio->source.string, &gpio_node);
    ensure_ok_status(ret);

    ret = uacpi_eval_simple_integer(gpio_node, "_UID", &bit_offset);
    ensure_ok_status(ret);

    bit_offset *= 16;
    state = rw_data->region_context;

    if (rw_data->num_pins == 0 || rw_data->num_pins > 3)
        error("bogus number of pins %d", rw_data->num_pins);

    if (op == UACPI_REGION_OP_GPIO_READ)
        rw_data->value = 0;

    for (i = 0; i < rw_data->num_pins; ++i) {
        uint64_t abs_pin = i + rw_data->pin_offset;
        bool value;

        if (op == UACPI_REGION_OP_GPIO_READ) {
            value = (*state >> bit_offset) & (1ull << abs_pin);

            if (value)
                rw_data->value |= (1ull << i);
        } else {
            unsigned long long mask = 1ull << abs_pin;

            CHECK_VALUE(op, UACPI_REGION_OP_GPIO_WRITE);
            value = rw_data->value & (1ull << i);

            if (value)
                *state |= mask;
            else
                *state &= ~mask;
        }
    }

    uacpi_free_resource(res);
    return UACPI_STATUS_OK;
}

static uacpi_status pcc_handler(uacpi_region_op op, uacpi_handle op_data)
{
    uacpi_region_pcc_send_data *rw_data = op_data;
    uint32_t x;

    if (op == UACPI_REGION_OP_ATTACH) {
        uacpi_region_attach_data *att_data = op_data;

        CHECK_VALUE(att_data->pcc_info.buffer.length, 0xFF);
        CHECK_VALUE(att_data->pcc_info.subspace_id, 0xCA)

        att_data->out_region_context = att_data->pcc_info.buffer.data;
        return UACPI_STATUS_OK;
    }

    if (op == UACPI_REGION_OP_DETACH)
        return UACPI_STATUS_OK;
    CHECK_VALUE(op, UACPI_REGION_OP_PCC_SEND);

    CHECK_VALUE(rw_data->buffer.data, rw_data->region_context);
    CHECK_STRING(rw_data->buffer.const_text, "HELLO");

    memcpy(&x, rw_data->buffer.bytes + 8, sizeof(x));

    /*
     * The second one is what the response to the first one turns into once
     * the first byte of it is overwritten with that of the command.
     */
    if (x == 0xDEADBEEF) {
        x = 0xBEEFDEAD;
    } else {
        CHECK_VALUE(x, 0xBEEFDEEF);
        x = 0xFEEDFACE;
    }

    memcpy(rw_data->buffer.bytes + 8, &x, sizeof(x));

    // The number of commands sent so far, which is right past the command
    rw_data->buffer.bytes[12]++;

    return UACPI_STATUS_OK;
}

static uacpi_status prm_handler(uacpi_region_op op, uacpi_handle op_data)
{
    static const char response[] = "goodbyeworld";
    uacpi_region_prm_rw_data *rw_data = op_data;

    if (op == UACPI_REGION_OP_ATTACH || op == UACPI_REGION_OP_DETACH)
        return UACPI_STATUS_OK;
    CHECK_VALUE(op, UACPI_REGION_OP_PRM_COMMAND);

    CHECK_VALUE(rw_data->in_out_message.length, 26);
    CHECK_STRING(rw_data->in_out_message.const_text, "helloworld");

    memcpy(rw_data->in_out_message.text, response, sizeof(response));

    return UACPI_STATUS_OK;
}

static uacpi_status ffixedhw_handler(uacpi_region_op op, uacpi_handle op_data)
{
    static const char response[] = "ok";
    uacpi_region_ffixedhw_rw_data *rw_data = op_data;

    if (op == UACPI_REGION_OP_ATTACH) {
        uacpi_region_attach_data *att_data = op_data;

        CHECK_VALUE(att_data->generic_info.base, 0xCAFEBABE);
        CHECK_VALUE(att_data->generic_info.length, 0xFEFECACA)
        return UACPI_STATUS_OK;
    }

    if (op == UACPI_REGION_OP_DETACH)
        return UACPI_STATUS_OK;
    CHECK_VALUE(op, UACPI_REGION_OP_FFIXEDHW_COMMAND);

    CHECK_VALUE(rw_data->in_out_message.length, 256);
    CHECK_STRING(rw_data->in_out_message.const_text, "someguidandstuff");

    memcpy(rw_data->in_out_message.text, "ok", sizeof(response));

    return UACPI_STATUS_OK;
}

static uacpi_status generic_serial_bus_handler(
    uacpi_region_op op, uacpi_handle op_data
)
{
    uacpi_region_serial_rw_data *rw_data = op_data;
    uacpi_resource *res;
    uacpi_status ret;
    uacpi_resource_i2c_connection *gpio;
    uacpi_namespace_node *i2c_node;
    uacpi_u64 i2c_offset;
    uacpi_u16 response;

    if (op == UACPI_REGION_OP_ATTACH || op == UACPI_REGION_OP_DETACH)
        return UACPI_STATUS_OK;
    CHECK_VALUE(
        true, (op == UACPI_REGION_OP_SERIAL_READ ||
               op == UACPI_REGION_OP_SERIAL_WRITE)
    );

    ret = uacpi_get_resource_from_buffer(rw_data->connection, &res);
    ensure_ok_status(ret);

    CHECK_VALUE(res->type, UACPI_RESOURCE_TYPE_SERIAL_I2C_CONNECTION);
    gpio = &res->i2c_connection;

    ret = uacpi_namespace_node_find(
        NULL, gpio->common.source.string, &i2c_node
    );
    ensure_ok_status(ret);

    ret = uacpi_eval_simple_integer(i2c_node, "_UID", &i2c_offset);
    ensure_ok_status(ret);

    switch ((int)rw_data->command) {
    case 0x111:
        CHECK_VALUE(op, UACPI_REGION_OP_SERIAL_WRITE);
        CHECK_VALUE(i2c_offset, 0);
        CHECK_VALUE(rw_data->in_out_buffer.length, 2);
        CHECK_VALUE(rw_data->access_attribute, UACPI_ACCESS_ATTRIBUTE_QUICK);
        break;
    case 0x121:
        CHECK_VALUE(op, UACPI_REGION_OP_SERIAL_WRITE);
        CHECK_VALUE(i2c_offset, 0);
        CHECK_VALUE(rw_data->in_out_buffer.length, 3);
        CHECK_VALUE(
            rw_data->access_attribute, UACPI_ACCESS_ATTRIBUTE_SEND_RECEIVE
        );
        break;
    case 0x122:
        CHECK_VALUE(op, UACPI_REGION_OP_SERIAL_WRITE);
        CHECK_VALUE(i2c_offset, 0);
        CHECK_VALUE(rw_data->in_out_buffer.length, 3);
        CHECK_VALUE(rw_data->access_attribute, UACPI_ACCESS_ATTRIBUTE_BYTE);
        break;
    case 0x124:
        CHECK_VALUE(op, UACPI_REGION_OP_SERIAL_READ);
        CHECK_VALUE(i2c_offset, 0);
        CHECK_VALUE(rw_data->in_out_buffer.length, 4);
        CHECK_VALUE(rw_data->access_attribute, UACPI_ACCESS_ATTRIBUTE_WORD);
        break;
    case 0x128:
        CHECK_VALUE(op, UACPI_REGION_OP_SERIAL_READ);
        CHECK_VALUE(i2c_offset, 0);
        CHECK_VALUE(rw_data->in_out_buffer.length, 257);
        CHECK_VALUE(rw_data->access_attribute, UACPI_ACCESS_ATTRIBUTE_BLOCK);
        break;
    case 0x228:
        CHECK_VALUE(op, UACPI_REGION_OP_SERIAL_WRITE);
        CHECK_VALUE(i2c_offset, 0);
        CHECK_VALUE(rw_data->in_out_buffer.length, 4);
        CHECK_VALUE(
            rw_data->access_attribute, UACPI_ACCESS_ATTRIBUTE_PROCESS_CALL
        );
        break;
    case 0x229:
        CHECK_VALUE(op, UACPI_REGION_OP_SERIAL_READ);
        CHECK_VALUE(i2c_offset, 0);
        CHECK_VALUE(rw_data->in_out_buffer.length, 257);
        CHECK_VALUE(
            rw_data->access_attribute, UACPI_ACCESS_ATTRIBUTE_BLOCK_PROCESS_CALL
        );
        break;
    case 0x23B:
        CHECK_VALUE(op, UACPI_REGION_OP_SERIAL_WRITE);
        CHECK_VALUE(i2c_offset, 1);
        CHECK_VALUE(rw_data->in_out_buffer.length, 17);
        CHECK_VALUE(rw_data->access_attribute, UACPI_ACCESS_ATTRIBUTE_BYTES);
        CHECK_VALUE(rw_data->access_length, 15);
        break;
    case 0x23C:
        CHECK_VALUE(op, UACPI_REGION_OP_SERIAL_READ);
        CHECK_VALUE(i2c_offset, 1);
        CHECK_VALUE(rw_data->in_out_buffer.length, 257);
        CHECK_VALUE(
            rw_data->access_attribute, UACPI_ACCESS_ATTRIBUTE_RAW_BYTES
        );
        CHECK_VALUE(rw_data->access_length, 255);
        break;
    case 0x23D:
        CHECK_VALUE(op, UACPI_REGION_OP_SERIAL_READ);
        CHECK_VALUE(i2c_offset, 1);
        CHECK_VALUE(rw_data->in_out_buffer.length, 257);
        CHECK_VALUE(
            rw_data->access_attribute, UACPI_ACCESS_ATTRIBUTE_RAW_PROCESS_BYTES
        );
        CHECK_VALUE(rw_data->access_length, 123);
        break;
    default:
        error("bad serial command %" PRIu64, rw_data->command);
    }

    if (op == UACPI_REGION_OP_SERIAL_WRITE) {
        uacpi_u16 value;

        memcpy(&value, rw_data->in_out_buffer.const_bytes, sizeof(value));
        CHECK_VALUE(value, rw_data->command);
    }

    response = rw_data->command + 1;
    memcpy(rw_data->in_out_buffer.bytes, &response, sizeof(response));

    uacpi_free_resource(res);
    return UACPI_STATUS_OK;
}

static void check_connected(
    uacpi_object *arg, const char *method, bool connected
)
{
    uacpi_object_array arr = { 0 };
    uacpi_u64 out_value;
    uacpi_status st;

    arr.objects = &arg;
    arr.count = 1;

    st = uacpi_object_assign_integer(arg, connected);
    ensure_ok_status(st);
    st = uacpi_eval_integer(NULL, method, &arr, &out_value);
    ensure_ok_status(st);

    if (!out_value)
        error("%s test failed", method);
}

#define OEM_ADDRESS_SPACE ((uacpi_address_space)0x80)

/*
 * Lets AML know that a region was attached or detached, which is not something
 * that it's able to tell by itself, by evaluating the ATCH and DTCH methods of
 * the device that the region belongs to.
 */
static uacpi_status oem_handler(uacpi_region_op op, uacpi_handle op_data)
{
    switch (op) {
    case UACPI_REGION_OP_ATTACH: {
        uacpi_region_attach_data *attach_data = op_data;
        uacpi_namespace_node *device;
        uacpi_status st;

        device = uacpi_namespace_node_parent(attach_data->region_node);

        st = uacpi_eval(device, "ATCH", NULL, NULL);
        if (st != UACPI_STATUS_NOT_FOUND)
            ensure_ok_status(st);

        return UACPI_STATUS_OK;
    }
    case UACPI_REGION_OP_DETACH: {
        uacpi_region_detach_data *detach_data = op_data;
        uacpi_namespace_node *device;
        uacpi_status st;

        device = uacpi_namespace_node_parent(detach_data->region_node);

        st = uacpi_eval(device, "DTCH", NULL, NULL);
        if (st != UACPI_STATUS_NOT_FOUND)
            ensure_ok_status(st);

        return UACPI_STATUS_OK;
    }
    case UACPI_REGION_OP_READ: {
        uacpi_region_rw_data *rw_data = op_data;

        rw_data->value = 0x5A;
        return UACPI_STATUS_OK;
    }
    case UACPI_REGION_OP_WRITE:
        return UACPI_STATUS_OK;
    default:
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
}

#define UNINSTALLER_ADDRESS_SPACE ((uacpi_address_space)0x81)

struct uninstaller_ctx {
    // The device to uninstall the handler of, if any
    uacpi_namespace_node *device;

    // How that went
    uacpi_status st;
};

/*
 * Uninstalls the handler of the device that it was given as soon as it's told
 * to detach a region, and reports how that went via its context.
 */
static uacpi_status uninstaller_handler(
    uacpi_region_op op, uacpi_handle op_data
)
{
    switch (op) {
    case UACPI_REGION_OP_DETACH: {
        uacpi_region_detach_data *detach_data = op_data;
        struct uninstaller_ctx *ctx = detach_data->handler_context;

        if (ctx->device == NULL)
            return UACPI_STATUS_OK;

        ctx->st = uacpi_uninstall_address_space_handler(
            ctx->device, UNINSTALLER_ADDRESS_SPACE, uninstaller_handler
        );
        return UACPI_STATUS_OK;
    }
    case UACPI_REGION_OP_READ: {
        uacpi_region_rw_data *rw_data = op_data;

        rw_data->value = 0;
        return UACPI_STATUS_OK;
    }
    case UACPI_REGION_OP_ATTACH:
    case UACPI_REGION_OP_WRITE:
        return UACPI_STATUS_OK;
    default:
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
}

void test_gas_mappings(void)
{
    struct acpi_gas gas = { 0 };
    uacpi_u64 value;
    uacpi_status st;
    uacpi_u8 i;

    gas.address_space_id = UACPI_ADDRESS_SPACE_SYSTEM_MEMORY;
    gas.register_bit_offset = 4;
    gas.register_bit_width = 8;
    gas.access_size = 1;
    gas.address = 0x10000;

    st = uacpi_gas_read(&gas, &value);
    ensure_ok_status(st);
    st = uacpi_gas_write(&gas, value);
    ensure_ok_status(st);

    gas.register_bit_offset = 0;
    gas.register_bit_width = 24;
    gas.address = 0x20000;

    st = uacpi_gas_read(&gas, &value);
    ensure_ok_status(st);
    st = uacpi_gas_write(&gas, value);
    ensure_ok_status(st);

    // Every access size, from a byte to a qword
    for (i = 1; i <= 4; i++) {
        gas.register_bit_offset = 1;
        gas.register_bit_width = (4u << i) - 1;
        gas.access_size = i;
        gas.address = 0x30000 + i * 0x1000;

        st = uacpi_gas_read(&gas, &value);
        ensure_ok_status(st);
        st = uacpi_gas_write(&gas, value);
        ensure_ok_status(st);
    }
}

void test_address_spaces(void)
{
    uacpi_status st;
    uacpi_object *arg;
    struct uninstaller_ctx self_ctx = { 0 };
    struct uninstaller_ctx old_ctx = { 0 }, new_ctx = { 0 }, taken_ctx = { 0 };
    uacpi_namespace_node *oem_device, *ipmi_device, *taken_device;
    uacpi_namespace_node *gpio_device;
    uacpi_u64 out_value;

    arg = uacpi_object_create_integer(0);

    st = uacpi_install_address_space_handler(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_IPMI, ipmi_handler, NULL
    );
    ensure_ok_status(st);
    eval_one(arg, UACPI_ADDRESS_SPACE_IPMI);
    check_connected(arg, "CREG", true);

    st = uacpi_install_address_space_handler(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_GENERAL_PURPOSE_IO,
        gpio_handler, NULL
    );
    ensure_ok_status(st);
    eval_one(arg, UACPI_ADDRESS_SPACE_GENERAL_PURPOSE_IO);

    st = uacpi_install_address_space_handler(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_PCC, pcc_handler, NULL
    );
    ensure_ok_status(st);
    eval_one(arg, UACPI_ADDRESS_SPACE_PCC);

    st = uacpi_install_address_space_handler(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_PRM, prm_handler, NULL
    );
    ensure_ok_status(st);
    eval_one(arg, UACPI_ADDRESS_SPACE_PRM);

    /*
     * A handler is only uninstalled by whoever is able to tell which one it
     * is, as it might not be the handler that they think it is.
     */
    st = uacpi_uninstall_address_space_handler(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_PRM, pcc_handler
    );
    if (st != UACPI_STATUS_INVALID_ARGUMENT) {
        error(
            "unexpected status for a handler that is not the one installed: %s",
            uacpi_status_to_string(st)
        );
    }

    // It's still there as a result
    st = uacpi_install_address_space_handler(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_PRM, prm_handler, NULL
    );
    if (st != UACPI_STATUS_ALREADY_EXISTS)
        error("a handler was uninstalled by someone that it doesn't belong to");

    st = uacpi_uninstall_address_space_handler(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_PRM, prm_handler
    );
    ensure_ok_status(st);

    st = uacpi_uninstall_address_space_handler(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_PRM, prm_handler
    );
    if (st != UACPI_STATUS_NO_HANDLER)
        error("a handler was uninstalled more than once");

    st = uacpi_install_address_space_handler(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_FFIXEDHW, ffixedhw_handler,
        NULL
    );
    ensure_ok_status(st);
    eval_one(arg, UACPI_ADDRESS_SPACE_FFIXEDHW);

    st = uacpi_install_address_space_handler(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_GENERIC_SERIAL_BUS,
        generic_serial_bus_handler, NULL
    );
    ensure_ok_status(st);
    eval_one(arg, UACPI_ADDRESS_SPACE_GENERIC_SERIAL_BUS);

    st = uacpi_install_address_space_handler(
        uacpi_namespace_root(), OEM_ADDRESS_SPACE, oem_handler, NULL
    );
    ensure_ok_status(st);
    eval_one(arg, OEM_ADDRESS_SPACE);

    /*
     * A handler that is being uninstalled is told to detach its regions, and
     * is free to do whatever it wants in response, which includes trying to
     * uninstall itself. There's nothing left to uninstall by then.
     */
    self_ctx.device = uacpi_namespace_root();

    st = uacpi_install_address_space_handler(
        uacpi_namespace_root(), UNINSTALLER_ADDRESS_SPACE,
        uninstaller_handler, &self_ctx
    );
    ensure_ok_status(st);

    st = uacpi_eval_simple_integer(NULL, "\\OEM4.READ", &out_value);
    ensure_ok_status(st);

    st = uacpi_uninstall_address_space_handler(
        uacpi_namespace_root(), UNINSTALLER_ADDRESS_SPACE, uninstaller_handler
    );
    ensure_ok_status(st);

    if (self_ctx.st != UACPI_STATUS_NO_HANDLER) {
        error(
            "unexpected status for a handler that uninstalls itself: %s",
            uacpi_status_to_string(self_ctx.st)
        );
    }

    /*
     * Same thing, but for a handler that is yet to be installed. The region
     * that it's about to take over is detached from the handler that it had
     * before, which uninstalls the new one in response.
     */
    st = uacpi_namespace_node_find(NULL, "\\OEM5", &taken_device);
    ensure_ok_status(st);
    old_ctx.device = taken_device;

    st = uacpi_install_address_space_handler(
        uacpi_namespace_root(), UNINSTALLER_ADDRESS_SPACE,
        uninstaller_handler, &old_ctx
    );
    ensure_ok_status(st);

    st = uacpi_eval_simple_integer(NULL, "\\OEM5.READ", &out_value);
    ensure_ok_status(st);

    st = uacpi_install_address_space_handler(
        taken_device, UNINSTALLER_ADDRESS_SPACE, uninstaller_handler, &new_ctx
    );
    if (st != UACPI_STATUS_NO_HANDLER) {
        error(
            "unexpected status for a handler that was uninstalled early: %s",
            uacpi_status_to_string(st)
        );
    }
    ensure_ok_status(old_ctx.st);

    // It's gone for real
    st = uacpi_uninstall_address_space_handler(
        taken_device, UNINSTALLER_ADDRESS_SPACE, uninstaller_handler
    );
    if (st != UACPI_STATUS_NO_HANDLER)
        error("a handler that was uninstalled early is still there");

    old_ctx.device = NULL;
    st = uacpi_uninstall_address_space_handler(
        uacpi_namespace_root(), UNINSTALLER_ADDRESS_SPACE, uninstaller_handler
    );
    ensure_ok_status(st);

    /*
     * A handler that is told to detach a region because a closer one takes it
     * over is free to uninstall itself in response as well.
     */
    taken_ctx.device = uacpi_namespace_root();

    st = uacpi_install_address_space_handler(
        uacpi_namespace_root(), UNINSTALLER_ADDRESS_SPACE,
        uninstaller_handler, &taken_ctx
    );
    ensure_ok_status(st);

    st = uacpi_eval_simple_integer(NULL, "\\OEM5.READ", &out_value);
    ensure_ok_status(st);

    st = uacpi_install_address_space_handler(
        taken_device, UNINSTALLER_ADDRESS_SPACE, uninstaller_handler, &new_ctx
    );
    ensure_ok_status(st);
    ensure_ok_status(taken_ctx.st);

    st = uacpi_uninstall_address_space_handler(
        uacpi_namespace_root(), UNINSTALLER_ADDRESS_SPACE, uninstaller_handler
    );
    if (st != UACPI_STATUS_NO_HANDLER)
        error("a handler that uninstalled itself is still there");

    st = uacpi_uninstall_address_space_handler(
        taken_device, UNINSTALLER_ADDRESS_SPACE, uninstaller_handler
    );
    ensure_ok_status(st);

    /*
     * A region is also detached when a handler that is closer to it comes
     * along, which is the case for the only region that this device has.
     */
    st = uacpi_namespace_node_find(NULL, "\\OEM1", &oem_device);
    ensure_ok_status(st);

    st = uacpi_install_address_space_handler(
        oem_device, OEM_ADDRESS_SPACE, oem_handler, NULL
    );
    ensure_ok_status(st);

    st = uacpi_eval_simple_integer(NULL, "COEM", &out_value);
    ensure_ok_status(st);
    if (!out_value)
        error("OEM address space test failed");

    /*
     * This one is overwritten by the time it's attached, so there's nothing
     * left to access. AML has no way of handling that, so do it for it.
     */
    st = uacpi_eval(NULL, "\\OEM2.READ", NULL, NULL);
    if (st != UACPI_STATUS_NO_HANDLER) {
        error(
            "unexpected status for a region that is gone: %s",
            uacpi_status_to_string(st)
        );
    }

    st = uacpi_eval_simple_integer(NULL, "COE2", &out_value);
    ensure_ok_status(st);
    if (!out_value)
        error("OEM address space attach test failed");

    /*
     * A region that is accessed by its handler while it's still being
     * attached ends up attached twice, out of which only one is kept.
     */
    st = uacpi_eval_simple_integer(NULL, "\\OEM6.READ", &out_value);
    ensure_ok_status(st);
    if (out_value != 0x5A)
        error("unexpected value of a region that was attached twice");

    st = uacpi_eval_simple_integer(NULL, "COE6", &out_value);
    ensure_ok_status(st);
    if (!out_value)
        error("OEM address space double attach test failed");

    // Give one of the IPMI regions a handler that is closer to it
    st = uacpi_namespace_node_find(NULL, "\\IPM2", &ipmi_device);
    ensure_ok_status(st);

    st = uacpi_install_address_space_handler(
        ipmi_device, UACPI_ADDRESS_SPACE_IPMI, ipmi_handler, NULL
    );
    ensure_ok_status(st);
    check_connected(arg, "CRG2", true);

    /*
     * The regions of an address space are disconnected once its handler is
     * gone, no matter how many other handlers were installed after it.
     */
    st = uacpi_uninstall_address_space_handler(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_IPMI, ipmi_handler
    );
    ensure_ok_status(st);
    check_connected(arg, "CREG", false);

    // This only applies to the regions that the handler was actually serving
    check_connected(arg, "CRG2", true);

    st = uacpi_uninstall_address_space_handler(
        ipmi_device, UACPI_ADDRESS_SPACE_IPMI, ipmi_handler
    );
    ensure_ok_status(st);
    check_connected(arg, "CRG2", false);

    /*
     * A region is disconnected while it still has its handler, which is only
     * told to detach it once _REG is done making use of it.
     */
    st = uacpi_uninstall_address_space_handler(
        uacpi_namespace_root(), OEM_ADDRESS_SPACE, oem_handler
    );
    ensure_ok_status(st);

    st = uacpi_eval_simple_integer(NULL, "COE3", &out_value);
    ensure_ok_status(st);
    if (!out_value)
        error("OEM address space disconnect test failed");

    /*
     * A region is left with no handler once the one that was closer to it is
     * uninstalled, even if there's another one further up. There's nothing
     * for it to be connected to in that case, no matter who asks for it.
     */
    st = uacpi_install_address_space_handler(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_IPMI, ipmi_handler, NULL
    );
    ensure_ok_status(st);
    check_connected(arg, "CREG", true);
    check_connected(arg, "CRG2", true);

    st = uacpi_install_address_space_handler(
        ipmi_device, UACPI_ADDRESS_SPACE_IPMI, ipmi_handler, NULL
    );
    ensure_ok_status(st);

    st = uacpi_uninstall_address_space_handler(
        ipmi_device, UACPI_ADDRESS_SPACE_IPMI, ipmi_handler
    );
    ensure_ok_status(st);
    check_connected(arg, "CRG2", false);

    st = uacpi_reg_all_opregions(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_IPMI
    );
    ensure_ok_status(st);
    check_connected(arg, "CREG", true);
    check_connected(arg, "CRG2", false);

    st = uacpi_uninstall_address_space_handler(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_IPMI, ipmi_handler
    );
    ensure_ok_status(st);
    check_connected(arg, "CREG", false);

    /*
     * The _REG of a GPIO controller that has no GeneralPurposeIo regions is
     * only executed for a handler that is installed to the controller itself,
     * not for the one at the root.
     */
    st = uacpi_eval_simple_integer(NULL, "\\GPO2.AVBL", &out_value);
    ensure_ok_status(st);
    if (out_value != 0)
        error("GPIO _REG was executed for a handler of another device");

    st = uacpi_namespace_node_find(NULL, "\\GPO2", &gpio_device);
    ensure_ok_status(st);

    st = uacpi_install_address_space_handler(
        gpio_device, UACPI_ADDRESS_SPACE_GENERAL_PURPOSE_IO, gpio_handler, NULL
    );
    ensure_ok_status(st);

    st = uacpi_eval_simple_integer(NULL, "\\GPO2.AVBL", &out_value);
    ensure_ok_status(st);
    if (out_value != 1)
        error("GPIO _REG was not executed for a controller with no regions");

    st = uacpi_uninstall_address_space_handler(
        gpio_device, UACPI_ADDRESS_SPACE_GENERAL_PURPOSE_IO, gpio_handler
    );
    ensure_ok_status(st);

    uacpi_object_unref(arg);
}

struct gl_probe_ctx {
    uacpi_u32 release_seq;
    bool try_release;
    uacpi_status acquire_st;
    uacpi_status release_st;
};

static void gl_probe_thread(void *opaque)
{
    struct gl_probe_ctx *ctx = opaque;
    uacpi_u32 seq = 0;

    if (ctx->try_release)
        ctx->release_st = uacpi_release_global_lock(ctx->release_seq);

    ctx->acquire_st = uacpi_acquire_global_lock(0, &seq);
    if (ctx->acquire_st == UACPI_STATUS_OK)
        ensure_ok_status(uacpi_release_global_lock(seq));
}

static uacpi_status probe_global_lock_from_other_thread(
    bool try_release, uacpi_u32 release_seq, uacpi_status *out_release_st
)
{
    struct gl_probe_ctx ctx = { 0 };
    thread_t thread;

    ctx.try_release = try_release;
    ctx.release_seq = release_seq;

    thread_create(&thread, gl_probe_thread, &ctx);
    thread_join(&thread);

    if (out_release_st != NULL)
        *out_release_st = ctx.release_st;

    return ctx.acquire_st;
}

struct aml_mutex_probe_ctx {
    uacpi_u64 acquired;
};

static void aml_mutex_probe_thread(void *opaque)
{
    struct aml_mutex_probe_ctx *ctx = opaque;

    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\MTRY", &ctx->acquired));
}

static bool probe_aml_mutex_from_other_thread(void)
{
    struct aml_mutex_probe_ctx ctx = { 0 };
    thread_t thread;

    thread_create(&thread, aml_mutex_probe_thread, &ctx);
    thread_join(&thread);

    return ctx.acquired != 0;
}

void test_global_lock(void)
{
    uacpi_status st, rel_st;
    uacpi_u32 seq, seq2, seq3, next_seq;

    st = uacpi_acquire_global_lock(0xFFFF, &seq);
    ensure_ok_status(st);

    // Only the sequence number of this very acquire is good for a release
    st = uacpi_release_global_lock(seq + 1);
    if (st != UACPI_STATUS_INVALID_ARGUMENT)
        error("released the global lock with a bogus sequence number");

    st = uacpi_release_global_lock(seq);
    ensure_ok_status(st);

    // ...and only once
    st = uacpi_release_global_lock(seq);
    if (st != UACPI_STATUS_INVALID_ARGUMENT)
        error("released the global lock twice");

    st = uacpi_acquire_global_lock(0xFFFF, &next_seq);
    ensure_ok_status(st);
    if (next_seq == seq)
        error("the sequence number of the global lock was reused");

    st = uacpi_release_global_lock(next_seq);
    ensure_ok_status(st);

    // Nested public acquires on the same thread reuse the same sequence number
    st = uacpi_acquire_global_lock(0xFFFF, &seq);
    ensure_ok_status(st);
    st = uacpi_acquire_global_lock(0, &seq2);
    ensure_ok_status(st);
    st = uacpi_acquire_global_lock(0, &seq3);
    ensure_ok_status(st);

    if (seq2 != seq || seq3 != seq)
        error("nested global lock acquires returned different sequence numbers");

    st = uacpi_release_global_lock(seq);
    ensure_ok_status(st);
    st = uacpi_release_global_lock(seq2);
    ensure_ok_status(st);
    st = uacpi_release_global_lock(seq3);
    ensure_ok_status(st);

    st = uacpi_release_global_lock(seq);
    if (st != UACPI_STATUS_INVALID_ARGUMENT)
        error("released nested global lock too many times");

    // Verify ownership & cross-thread behavior with threads active
    work_threads_start();

    st = uacpi_acquire_global_lock(0xFFFF, &seq);
    ensure_ok_status(st);
    st = uacpi_acquire_global_lock(0, &seq2);
    ensure_ok_status(st);

    // Non-owner thread must neither release nor acquire the lock
    rel_st = UACPI_STATUS_OK;
    st = probe_global_lock_from_other_thread(true, seq, &rel_st);
    if (rel_st != UACPI_STATUS_INVALID_ARGUMENT)
        error("non-owner thread released the global lock");
    if (st != UACPI_STATUS_TIMEOUT)
        error("other thread acquired held global lock");

    // Releasing one level must still keep the lock held
    ensure_ok_status(uacpi_release_global_lock(seq));
    st = probe_global_lock_from_other_thread(false, 0, NULL);
    if (st != UACPI_STATUS_TIMEOUT)
        error("global lock released before outermost public release");

    // Outermost release makes it available again
    ensure_ok_status(uacpi_release_global_lock(seq2));
    st = probe_global_lock_from_other_thread(false, 0, NULL);
    ensure_ok_status(st);

    work_threads_stop();
}

struct glk_ec_ctx {
    bool try_extra_release;
    bool saw_access;
};

static uacpi_status glk_ec_handler(uacpi_region_op op, uacpi_handle op_data)
{
    switch (op) {
    case UACPI_REGION_OP_ATTACH:
    case UACPI_REGION_OP_DETACH:
        return UACPI_STATUS_OK;
    case UACPI_REGION_OP_READ:
    case UACPI_REGION_OP_WRITE: {
        uacpi_region_rw_data *rw = op_data;
        struct glk_ec_ctx *ctx = rw->handler_context;
        uacpi_status st;
        uacpi_u32 seq;

        // Honor _GLK = 1 by acquiring the global lock around every EC access
        st = uacpi_acquire_global_lock(0xFFFF, &seq);
        if (st != UACPI_STATUS_OK)
            return st;

        // Another thread must see the global lock as held
        if (probe_global_lock_from_other_thread(false, 0, NULL) !=
            UACPI_STATUS_TIMEOUT)
            error("global lock was not held inside EC handler");

        if (op == UACPI_REGION_OP_READ)
            rw->value = 0x5A;

        st = uacpi_release_global_lock(seq);
        if (st != UACPI_STATUS_OK)
            return st;

        /*
         * If AML holds the global lock around this access, an extra release
         * from the public API must fail and leave AML's hold intact.
         */
        if (ctx->try_extra_release) {
            if (uacpi_release_global_lock(seq) != UACPI_STATUS_INVALID_ARGUMENT)
                error("extra public release stole AML's global lock hold");

            if (probe_global_lock_from_other_thread(false, 0, NULL) !=
                UACPI_STATUS_TIMEOUT)
                error("AML's global lock hold was dropped by extra release");
        }

        ctx->saw_access = true;
        return UACPI_STATUS_OK;
    }
    default:
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
}

static uacpi_status nested_mutex_oem_handler(
    uacpi_region_op op, uacpi_handle op_data
)
{
    switch (op) {
    case UACPI_REGION_OP_ATTACH:
    case UACPI_REGION_OP_DETACH:
        return UACPI_STATUS_OK;
    case UACPI_REGION_OP_READ: {
        uacpi_region_rw_data *rw = op_data;
        uacpi_u64 val = 0;

        /*
         * Inner execution_context acquiring & releasing MUT0 already held by
         * MOUT
         */
        ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\MIN1", &val));
        if (!val)
            error("MIN1 failed to acquire already-owned MUT0");

        if (probe_aml_mutex_from_other_thread())
            error("MIN1 dropped outer MOUT's hold on MUT0");

        // Inner execution_context leaking MUT0 must only unwind its own holds
        ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\MIN2", &val));
        if (!val)
            error("MIN2 failed to acquire already-owned MUT0");

        if (probe_aml_mutex_from_other_thread())
            error("MIN2 teardown dropped outer MOUT's hold on MUT0");

        rw->value = 0xA5;
        return UACPI_STATUS_OK;
    }
    default:
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
}

void test_global_lock_nesting(void)
{
    uacpi_namespace_node *ec_dev;
    struct glk_ec_ctx ec_ctx = { 0 };
    uacpi_status st;
    uacpi_u64 val = 0;
    uacpi_u32 seq;

    work_threads_start();

    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\EC0", &ec_dev));
    ensure_ok_status(uacpi_install_address_space_handler(
        ec_dev, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER,
        glk_ec_handler, &ec_ctx
    ));
    ensure_ok_status(uacpi_install_address_space_handler(
        uacpi_namespace_root(), (uacpi_address_space)0x82,
        nested_mutex_oem_handler, UACPI_NULL
    ));

    // 1. AML Lock field -> EC handler acquires/releases global lock
    ec_ctx.try_extra_release = true;
    ec_ctx.saw_access = false;
    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\EC0.RLCK", &val));
    if (!ec_ctx.saw_access || val != 0x5A)
        error("Lock field EC read returned unexpected result");
    ensure_ok_status(probe_global_lock_from_other_thread(false, 0, NULL));

    // 2. AML Acquire(\_GL) -> NoLock EC field -> EC handler acquires/releases
    ec_ctx.try_extra_release = true;
    ec_ctx.saw_access = false;
    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\EC0.RGLK", &val));
    if (!ec_ctx.saw_access || val != 0x5A)
        error("Acquire(\\_GL) + NoLock EC read returned unexpected result");
    ensure_ok_status(probe_global_lock_from_other_thread(false, 0, NULL));

    // 3. Public acquire -> AML Lock field -> EC handler acquires/releases
    ec_ctx.try_extra_release = false;
    ec_ctx.saw_access = false;
    ensure_ok_status(uacpi_acquire_global_lock(0xFFFF, &seq));
    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\EC0.RLCK", &val));
    if (!ec_ctx.saw_access || val != 0x5A)
        error("public acquire + Lock field EC read returned unexpected result");
    if (probe_global_lock_from_other_thread(false, 0, NULL) !=
        UACPI_STATUS_TIMEOUT)
        error("global lock was dropped while outer public acquire was still held");
    ensure_ok_status(uacpi_release_global_lock(seq));
    ensure_ok_status(probe_global_lock_from_other_thread(false, 0, NULL));

    /*
     * 4. Public acquire -> AML Acquire(\_GL) + Release(\_GL) must not leak
     * depth
     */
    ensure_ok_status(uacpi_acquire_global_lock(0xFFFF, &seq));
    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\ACRL", &val));
    if (!val)
        error("ACRL failed to acquire \\_GL under outer public acquire");
    if (probe_global_lock_from_other_thread(false, 0, NULL) !=
        UACPI_STATUS_TIMEOUT)
        error("ACRL dropped outer public global lock hold");
    ensure_ok_status(uacpi_release_global_lock(seq));
    st = probe_global_lock_from_other_thread(false, 0, NULL);
    if (st != UACPI_STATUS_OK)
        error("ACRL leaked global lock depth (probe returned %s)",
              uacpi_status_to_string(st));

    /*
     * 5. Public acquire -> AML leaks Acquire(\_GL) x2, teardown unwinds only
     * AML
     */
    ensure_ok_status(uacpi_acquire_global_lock(0xFFFF, &seq));
    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\LEAK", &val));
    if (!val)
        error("LEAK failed to acquire \\_GL under outer public acquire");
    if (probe_global_lock_from_other_thread(false, 0, NULL) !=
        UACPI_STATUS_TIMEOUT)
        error("LEAK teardown dropped outer public global lock hold");
    ensure_ok_status(uacpi_release_global_lock(seq));
    ensure_ok_status(probe_global_lock_from_other_thread(false, 0, NULL));

    // 6. Public acquire -> unpaired AML Release(\_GL) must not drop outer hold
    ensure_ok_status(uacpi_acquire_global_lock(0xFFFF, &seq));
    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\UREL", &val));
    if (!val)
        error("UREL failed");
    if (probe_global_lock_from_other_thread(false, 0, NULL) !=
        UACPI_STATUS_TIMEOUT)
        error("unpaired AML Release(\\_GL) dropped outer public global lock hold");
    ensure_ok_status(uacpi_release_global_lock(seq));
    ensure_ok_status(probe_global_lock_from_other_thread(false, 0, NULL));

    // 7. Nested uacpi_eval() acquiring/releasing/leaking a regular AML mutex
    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\MOUT", &val));
    if (val != 0xA5)
        error("MOUT returned unexpected value %"PRIu64, val);
    if (!probe_aml_mutex_from_other_thread())
        error("MUT0 remained locked after nested uacpi_eval()");

    ensure_ok_status(uacpi_uninstall_address_space_handler(
        uacpi_namespace_root(), (uacpi_address_space)0x82,
        nested_mutex_oem_handler
    ));
    ensure_ok_status(uacpi_uninstall_address_space_handler(
        ec_dev, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER,
        glk_ec_handler
    ));

    work_threads_stop();
}

struct mutex_api_probe_ctx {
    uacpi_namespace_node *node;
    uacpi_status acquire_st;
    uacpi_status release_st;
};

static void mutex_api_probe_thread(void *opaque)
{
    struct mutex_api_probe_ctx *ctx = opaque;

    ctx->release_st = uacpi_release_aml_mutex(ctx->node);

    ctx->acquire_st = uacpi_acquire_aml_mutex(ctx->node, 0);
    if (ctx->acquire_st == UACPI_STATUS_OK)
        ensure_ok_status(uacpi_release_aml_mutex(ctx->node));
}

static void expect_aml_mutex_held(uacpi_namespace_node *node, bool held)
{
    struct mutex_api_probe_ctx ctx = { 0 };
    uacpi_status expected_st;
    thread_t thread;

    ctx.node = node;
    thread_create(&thread, mutex_api_probe_thread, &ctx);
    thread_join(&thread);

    expected_st = held ? UACPI_STATUS_TIMEOUT : UACPI_STATUS_OK;
    if (ctx.acquire_st != expected_st) {
        error("expected acquiring the mutex to return '%s', got '%s'",
              uacpi_status_to_string(expected_st),
              uacpi_status_to_string(ctx.acquire_st));
    }

    if (ctx.release_st != UACPI_STATUS_INVALID_ARGUMENT)
        error("released a mutex that the thread wasn't holding");

    if (probe_aml_mutex_from_other_thread() == held)
        error("AML disagrees on whether the mutex is held");
}

static void expect_release_fails(uacpi_namespace_node *node)
{
    if (uacpi_release_aml_mutex(node) != UACPI_STATUS_INVALID_ARGUMENT)
        error("released a mutex too many times");
}

static uacpi_status mutex_api_handler(uacpi_region_op op, uacpi_handle op_data)
{
    uacpi_region_rw_data *rw = op_data;
    uacpi_namespace_node *node;

    switch (op) {
    case UACPI_REGION_OP_ATTACH:
    case UACPI_REGION_OP_DETACH:
        return UACPI_STATUS_OK;
    case UACPI_REGION_OP_READ:
        break;
    default:
        return UACPI_STATUS_INVALID_ARGUMENT;
    }

    node = rw->handler_context;

    expect_release_fails(node);
    expect_aml_mutex_held(node, true);

    ensure_ok_status(uacpi_acquire_aml_mutex(node, 0));
    ensure_ok_status(uacpi_release_aml_mutex(node));

    expect_release_fails(node);
    expect_aml_mutex_held(node, true);

    rw->value = 0xA5;
    return UACPI_STATUS_OK;
}

static uacpi_namespace_node *get_mutex_from_dlm(void)
{
    uacpi_namespace_node *dev, *node;
    uacpi_object *dlm;
    uacpi_object_array locks, info;

    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\DEV0", &dev));
    ensure_ok_status(uacpi_eval_simple_package(dev, "_DLM", &dlm));

    ensure_ok_status(uacpi_object_get_package(dlm, &locks));
    ensure_ok_status(uacpi_object_get_package(locks.objects[0], &info));
    ensure_ok_status(uacpi_object_resolve_as_aml_namepath(
        info.objects[0], dev, &node
    ));

    uacpi_object_unref(dlm);
    return node;
}

void test_aml_mutex_api(void)
{
    static const char *const nested_methods[] = {
        "\\MTRY", "\\LEAK", "\\UREL"
    };
    uacpi_namespace_node *node, *gl_node, *dev;
    uacpi_u64 val = 0;
    size_t i;

    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\_GL", &gl_node));
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\DEV0", &dev));
    node = get_mutex_from_dlm();

    if (uacpi_acquire_aml_mutex(UACPI_NULL, 0) != UACPI_STATUS_INVALID_ARGUMENT)
        error("acquired a NULL mutex");
    if (uacpi_acquire_aml_mutex(dev, 0) != UACPI_STATUS_INVALID_ARGUMENT)
        error("acquired a device");

    expect_release_fails(node);
    ensure_ok_status(uacpi_acquire_aml_mutex(node, 0xFFFF));
    ensure_ok_status(uacpi_acquire_aml_mutex(node, 0));
    ensure_ok_status(uacpi_release_aml_mutex(node));
    ensure_ok_status(uacpi_release_aml_mutex(node));
    expect_release_fails(node);

    work_threads_start();

    expect_aml_mutex_held(node, false);
    ensure_ok_status(uacpi_acquire_aml_mutex(node, 0xFFFF));
    ensure_ok_status(uacpi_acquire_aml_mutex(node, 0));
    expect_aml_mutex_held(node, true);

    for (i = 0; i < UACPI_ARRAY_SIZE(nested_methods); i++) {
        ensure_ok_status(uacpi_eval_simple_integer(
            UACPI_NULL, nested_methods[i], &val
        ));
        if (!val)
            error("%s failed to acquire the mutex", nested_methods[i]);
        expect_aml_mutex_held(node, true);
    }

    ensure_ok_status(uacpi_release_aml_mutex(node));
    expect_aml_mutex_held(node, true);
    ensure_ok_status(uacpi_release_aml_mutex(node));
    expect_aml_mutex_held(node, false);

    ensure_ok_status(uacpi_install_address_space_handler(
        uacpi_namespace_root(), (uacpi_address_space)0x82,
        mutex_api_handler, node
    ));
    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\RHLD", &val));
    if (val != 0xA5)
        error("RHLD returned an unexpected value %"PRIu64, val);
    expect_aml_mutex_held(node, false);
    ensure_ok_status(uacpi_uninstall_address_space_handler(
        uacpi_namespace_root(), (uacpi_address_space)0x82, mutex_api_handler
    ));

    ensure_ok_status(uacpi_acquire_aml_mutex(gl_node, 0xFFFF));
    if (probe_global_lock_from_other_thread(false, 0, NULL) !=
        UACPI_STATUS_TIMEOUT)
        error("other thread acquired held global lock");
    ensure_ok_status(uacpi_release_aml_mutex(gl_node));
    ensure_ok_status(probe_global_lock_from_other_thread(false, 0, NULL));

    work_threads_stop();
}

#define DRAIN_ADDRESS_SPACE ((uacpi_address_space)0x83)

struct ec_abba_ctx {
    mutex_t lock;
    condvar_t cv;
    bool a_in_handler;
    bool b_holding_gl;
    uacpi_status a_eval_st;
    uacpi_u64 a_val;
};

static bool pred_a_in_handler(void *opaque)
{
    struct ec_abba_ctx *ctx = opaque;
    return ctx->a_in_handler;
}

static bool pred_b_holding_gl(void *opaque)
{
    struct ec_abba_ctx *ctx = opaque;
    return ctx->b_holding_gl;
}

static uacpi_status ec_abba_handler(uacpi_region_op op, uacpi_handle op_data)
{
    switch (op) {
    case UACPI_REGION_OP_ATTACH:
    case UACPI_REGION_OP_DETACH:
        return UACPI_STATUS_OK;
    case UACPI_REGION_OP_READ: {
        uacpi_region_rw_data *rw = op_data;
        struct ec_abba_ctx *ctx = rw->handler_context;
        uacpi_status st;
        uacpi_u32 seq;

        if (rw->offset == 0) {
            /*
             * Thread A is inside a NoLock EC handler. Signal Thread B to take
             * the global lock and wait until it holds it, then acquire the
             * global lock ourselves (honoring _GLK = 1). Thread B will then
             * access a Lock field on the same EC region before releasing the
             * global lock.
             */
            mutex_lock(&ctx->lock);
            ctx->a_in_handler = true;
            condvar_broadcast(&ctx->cv);
            condvar_wait(&ctx->cv, &ctx->lock, pred_b_holding_gl, ctx);
            mutex_unlock(&ctx->lock);
        }

        st = uacpi_acquire_global_lock(0xFFFF, &seq);
        if (st != UACPI_STATUS_OK)
            return st;

        rw->value = rw->offset == 0 ? 0x5A : 0x5B;

        return uacpi_release_global_lock(seq);
    }
    default:
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
}

static void ec_abba_thread_a(void *opaque)
{
    struct ec_abba_ctx *ctx = opaque;

    ctx->a_eval_st = uacpi_eval_simple_integer(
        UACPI_NULL, "\\EC0.RNLK", &ctx->a_val
    );
}

struct drain_test_ctx {
    mutex_t lock;
    condvar_t cv;

    bool park_on_read;
    bool park_on_attach;
    bool kill_on_read;

    bool in_callback;
    bool release_callback;
    bool callback_finished;
    bool detached;
    bool saw_detached_during_kill;

    uacpi_namespace_node *uninstall_dev;
    uacpi_status uninstall_st;
    bool uninstall_done;
    bool detached_before_uninstall_ret;

    uacpi_status eval_st;
    uacpi_u64 eval_val;
    const char *eval_path;

    thread_t *finish_on_detach;
};

static bool pred_in_callback(void *opaque)
{
    struct drain_test_ctx *ctx = opaque;
    return ctx->in_callback;
}

static bool pred_release_callback(void *opaque)
{
    struct drain_test_ctx *ctx = opaque;
    return ctx->release_callback;
}

static uacpi_status drain_test_handler(
    uacpi_region_op op, uacpi_handle op_data
)
{
    switch (op) {
    case UACPI_REGION_OP_ATTACH: {
        uacpi_region_attach_data *attach = op_data;
        struct drain_test_ctx *ctx = attach->handler_context;

        if (ctx->park_on_attach) {
            mutex_lock(&ctx->lock);
            ctx->in_callback = true;
            condvar_broadcast(&ctx->cv);
            condvar_wait(&ctx->cv, &ctx->lock, pred_release_callback, ctx);
            ctx->callback_finished = true;
            mutex_unlock(&ctx->lock);
        }

        return UACPI_STATUS_OK;
    }
    case UACPI_REGION_OP_DETACH: {
        uacpi_region_detach_data *detach = op_data;
        struct drain_test_ctx *ctx = detach->handler_context;

        mutex_lock(&ctx->lock);
        if ((ctx->park_on_read || ctx->park_on_attach || ctx->kill_on_read) &&
            !ctx->callback_finished)
            error("DETACH ran while an in-flight callback had not finished");
        ctx->detached = true;
        mutex_unlock(&ctx->lock);

        if (ctx->finish_on_detach != NULL) {
            ensure_ok_status(uacpi_execute_simple(UACPI_NULL, "\\DRN3.DONE"));
            thread_join(ctx->finish_on_detach);
            return UACPI_STATUS_INTERNAL_ERROR;
        }

        return UACPI_STATUS_OK;
    }
    case UACPI_REGION_OP_READ: {
        uacpi_region_rw_data *rw = op_data;
        struct drain_test_ctx *ctx = rw->handler_context;

        if (ctx->finish_on_detach != NULL) {
            mutex_lock(&ctx->lock);
            ctx->in_callback = true;
            condvar_broadcast(&ctx->cv);
            mutex_unlock(&ctx->lock);
        } else if (ctx->park_on_read) {
            mutex_lock(&ctx->lock);
            ctx->in_callback = true;
            condvar_broadcast(&ctx->cv);
            condvar_wait(&ctx->cv, &ctx->lock, pred_release_callback, ctx);
            ctx->callback_finished = true;
            mutex_unlock(&ctx->lock);
        } else if (ctx->kill_on_read) {
            ensure_ok_status(uacpi_execute_simple(UACPI_NULL, "\\DRN2.KILL"));

            mutex_lock(&ctx->lock);
            ctx->saw_detached_during_kill = ctx->detached;
            ctx->callback_finished = true;
            mutex_unlock(&ctx->lock);
        }

        rw->value = 0x33;
        return UACPI_STATUS_OK;
    }
    default:
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
}

static void drain_eval_thread(void *opaque)
{
    struct drain_test_ctx *ctx = opaque;

    ctx->eval_st = uacpi_eval_simple_integer(
        UACPI_NULL, ctx->eval_path, &ctx->eval_val
    );
}

static void drain_uninstall_thread(void *opaque)
{
    struct drain_test_ctx *ctx = opaque;
    uacpi_status st;

    st = uacpi_uninstall_address_space_handler(
        ctx->uninstall_dev, DRAIN_ADDRESS_SPACE, drain_test_handler
    );

    mutex_lock(&ctx->lock);
    ctx->uninstall_st = st;
    ctx->detached_before_uninstall_ret = ctx->detached;
    ctx->uninstall_done = true;
    mutex_unlock(&ctx->lock);
}

static uacpi_status unexpected_handler(
    uacpi_region_op op, uacpi_handle op_data
)
{
    UACPI_UNUSED(op_data);

    error("region op %d after the handler was uninstalled", op);
    return UACPI_STATUS_OK;
}

// The handler is uninstalled while the _REG of a new region is still running
static void test_uninstall_during_creation(void)
{
    struct drain_test_ctx drain = { 0 };
    uacpi_namespace_node *dev;
    uacpi_u64 is_in_reg = 0;
    thread_t thread;

    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\CRT0", &dev));
    ensure_ok_status(uacpi_install_address_space_handler(
        dev, DRAIN_ADDRESS_SPACE, unexpected_handler, UACPI_NULL
    ));

    drain.eval_path = "\\CRT0.READ";
    thread_create(&thread, drain_eval_thread, &drain);

    while (!is_in_reg) {
        ensure_ok_status(uacpi_eval_simple_integer(
            UACPI_NULL, "\\CRT0.STAT", &is_in_reg
        ));
        millisecond_sleep(1);
    }

    ensure_ok_status(uacpi_uninstall_address_space_handler(
        dev, DRAIN_ADDRESS_SPACE, unexpected_handler
    ));
    ensure_ok_status(uacpi_execute_simple(UACPI_NULL, "\\CRT0.DONE"));

    thread_join(&thread);
    if (drain.eval_st != UACPI_STATUS_NO_HANDLER)
        error("unexpected status: %s", uacpi_status_to_string(drain.eval_st));
}

static uacpi_status overwrite_device_handler(
    uacpi_region_op op, uacpi_handle op_data
)
{
    UACPI_UNUSED(op_data);

    if (op == UACPI_REGION_OP_DETACH)
        return uacpi_execute_simple(UACPI_NULL, "\\OVR0.OVER");

    return UACPI_STATUS_OK;
}

// The previous handler gets rid of the device that a new one is installed to
static void test_overwritten_device(void)
{
    uacpi_namespace_node *dev;
    uacpi_u64 val;
    uacpi_status st;

    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\OVR0", &dev));
    ensure_ok_status(uacpi_install_address_space_handler(
        uacpi_namespace_root(), DRAIN_ADDRESS_SPACE,
        overwrite_device_handler, UACPI_NULL
    ));
    ensure_ok_status(uacpi_eval_simple_integer(
        UACPI_NULL, "\\OVR0.READ", &val
    ));

    st = uacpi_install_address_space_handler(
        dev, DRAIN_ADDRESS_SPACE, drain_test_handler, UACPI_NULL
    );
    if (st != UACPI_STATUS_NO_HANDLER)
        error("unexpected status: %s", uacpi_status_to_string(st));

    ensure_ok_status(uacpi_uninstall_address_space_handler(
        uacpi_namespace_root(), DRAIN_ADDRESS_SPACE, overwrite_device_handler
    ));
}

struct self_uninstall_ctx {
    uacpi_namespace_node *dev;
    const char *path_to_read_on_attach;
    unsigned num_detached;
    unsigned num_uninstalled;
};

static uacpi_status self_uninstall_handler(
    uacpi_region_op op, uacpi_handle op_data
)
{
    uacpi_status st;

    switch (op) {
    case UACPI_REGION_OP_ATTACH: {
        uacpi_region_attach_data *attach = op_data;
        struct self_uninstall_ctx *ctx = attach->handler_context;
        const char *path = ctx->path_to_read_on_attach;
        uacpi_u64 val;

        ctx->path_to_read_on_attach = NULL;
        if (path == NULL)
            return UACPI_STATUS_OK;

        return uacpi_eval_simple_integer(UACPI_NULL, path, &val);
    }
    case UACPI_REGION_OP_DETACH: {
        uacpi_region_detach_data *detach = op_data;
        struct self_uninstall_ctx *ctx = detach->handler_context;

        ctx->num_detached++;

        st = uacpi_uninstall_address_space_handler(
            ctx->dev, DRAIN_ADDRESS_SPACE, self_uninstall_handler
        );
        if (st == UACPI_STATUS_OK)
            ctx->num_uninstalled++;
        else if (st != UACPI_STATUS_NO_HANDLER)
            ensure_ok_status(st);

        return UACPI_STATUS_OK;
    }
    case UACPI_REGION_OP_READ:
        ((uacpi_region_rw_data*)op_data)->value = 0x44;
        return UACPI_STATUS_OK;
    default:
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
}

static void test_self_uninstall(void)
{
    struct self_uninstall_ctx ctx = { 0 };
    uacpi_u64 val;

    // A region that is overwritten by AML
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\SLF0", &ctx.dev));
    ensure_ok_status(uacpi_install_address_space_handler(
        ctx.dev, DRAIN_ADDRESS_SPACE, self_uninstall_handler, &ctx
    ));

    ensure_ok_status(uacpi_eval_simple_integer(
        UACPI_NULL, "\\SLF0.READ", &val
    ));
    ensure_ok_status(uacpi_execute_simple(UACPI_NULL, "\\SLF0.KILL"));
    if (ctx.num_detached != 1 || ctx.num_uninstalled != 1)
        error("handler of an overwritten region didn't uninstall itself");

    // A region that is attached once more while it's being attached
    memset(&ctx, 0, sizeof(ctx));
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\SLF1", &ctx.dev));
    ctx.path_to_read_on_attach = "\\SLF1.READ";
    ensure_ok_status(uacpi_install_address_space_handler(
        ctx.dev, DRAIN_ADDRESS_SPACE, self_uninstall_handler, &ctx
    ));

    // The handler is gone by the time that the region is attached
    if (uacpi_eval_simple_integer(UACPI_NULL, "\\SLF1.READ", &val) !=
        UACPI_STATUS_NO_HANDLER)
        error("SLF1.READ succeeded without a handler");
    if (ctx.num_detached != 2 || ctx.num_uninstalled != 1)
        error("handler of a region attached twice didn't uninstall itself");
}

void test_opregion_concurrency(void)
{
    uacpi_namespace_node *ec_dev, *drn0_dev, *drn1_dev, *drn2_dev, *drn3_dev;
    struct ec_abba_ctx abba = { 0 };
    struct drain_test_ctx drain = { 0 };
    thread_t thread_a, thread_b;
    uacpi_u64 val = 0;
    uacpi_u32 seq;

    work_threads_start();

    /*
     * 1. NoLock EC (_GLK = 1) vs Lock EC on the same region must not AB-BA
     * deadlock
     */
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\EC0", &ec_dev));
    mutex_init(&abba.lock);
    condvar_init(&abba.cv);

    ensure_ok_status(uacpi_install_address_space_handler(
        ec_dev, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER,
        ec_abba_handler, &abba
    ));

    thread_create(&thread_a, ec_abba_thread_a, &abba);

    mutex_lock(&abba.lock);
    condvar_wait(&abba.cv, &abba.lock, pred_a_in_handler, &abba);
    mutex_unlock(&abba.lock);

    ensure_ok_status(uacpi_acquire_global_lock(0xFFFF, &seq));

    mutex_lock(&abba.lock);
    abba.b_holding_gl = true;
    condvar_broadcast(&abba.cv);
    mutex_unlock(&abba.lock);

    /*
     * Give Thread A a moment to enter uacpi_acquire_global_lock(), then access
     * the Lock field on the same EC region while still holding the global lock.
     */
    millisecond_sleep(10);
    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\EC0.RLCK", &val));
    if (val != 0x5B)
        error("Lock EC read returned unexpected value %"PRIu64, val);

    ensure_ok_status(uacpi_release_global_lock(seq));
    thread_join(&thread_a);

    ensure_ok_status(abba.a_eval_st);
    if (abba.a_val != 0x5A)
        error("NoLock EC read returned unexpected value %"PRIu64, abba.a_val);

    ensure_ok_status(uacpi_uninstall_address_space_handler(
        ec_dev, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, ec_abba_handler
    ));
    condvar_free(&abba.cv);
    mutex_free(&abba.lock);

    /*
     * 2. Uninstall must drain an in-flight READ before invoking DETACH or
     * returning
     */
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\DRN0", &drn0_dev));
    mutex_init(&drain.lock);
    condvar_init(&drain.cv);

    ensure_ok_status(uacpi_install_address_space_handler(
        drn0_dev, DRAIN_ADDRESS_SPACE, drain_test_handler, &drain
    ));

    // Pre-attach REG0
    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\DRN0.READ", &val));

    drain.park_on_read = true;
    drain.eval_path = "\\DRN0.READ";
    drain.uninstall_dev = drn0_dev;
    thread_create(&thread_a, drain_eval_thread, &drain);

    mutex_lock(&drain.lock);
    condvar_wait(&drain.cv, &drain.lock, pred_in_callback, &drain);
    mutex_unlock(&drain.lock);

    thread_create(&thread_b, drain_uninstall_thread, &drain);
    millisecond_sleep(20);

    mutex_lock(&drain.lock);
    if (drain.detached || drain.uninstall_done)
        error("uninstall detached or returned while READ was still in flight");
    drain.release_callback = true;
    condvar_broadcast(&drain.cv);
    mutex_unlock(&drain.lock);

    thread_join(&thread_a);
    thread_join(&thread_b);

    ensure_ok_status(drain.eval_st);
    ensure_ok_status(drain.uninstall_st);
    if (!drain.detached || !drain.detached_before_uninstall_ret)
        error("DETACH did not complete before uninstall returned");

    // 3. Uninstall must drain an in-flight ATTACH and its undo-DETACH
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\DRN1", &drn1_dev));
    drain.park_on_read = false;
    drain.park_on_attach = true;
    drain.in_callback = false;
    drain.release_callback = false;
    drain.callback_finished = false;
    drain.detached = false;
    drain.uninstall_done = false;
    drain.detached_before_uninstall_ret = false;
    drain.eval_path = "\\DRN1.READ";
    drain.uninstall_dev = drn1_dev;

    ensure_ok_status(uacpi_install_address_space_handler(
        drn1_dev, DRAIN_ADDRESS_SPACE, drain_test_handler, &drain
    ));

    thread_create(&thread_a, drain_eval_thread, &drain);

    mutex_lock(&drain.lock);
    condvar_wait(&drain.cv, &drain.lock, pred_in_callback, &drain);
    mutex_unlock(&drain.lock);

    thread_create(&thread_b, drain_uninstall_thread, &drain);
    millisecond_sleep(20);

    mutex_lock(&drain.lock);
    if (drain.detached || drain.uninstall_done)
        error("uninstall detached or returned while ATTACH was still in flight");
    drain.release_callback = true;
    condvar_broadcast(&drain.cv);
    mutex_unlock(&drain.lock);

    thread_join(&thread_a);
    thread_join(&thread_b);

    if (drain.eval_st != UACPI_STATUS_NO_HANDLER)
        error("expected NO_HANDLER after region detached mid-ATTACH, got %s",
              uacpi_status_to_string(drain.eval_st));
    ensure_ok_status(drain.uninstall_st);
    if (!drain.detached || !drain.detached_before_uninstall_ret)
        error("undo-DETACH did not complete before uninstall returned");

    /*
     * 4. CopyObject overwriting a region during READ defers DETACH until READ
     * ends
     */
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\DRN2", &drn2_dev));
    drain.park_on_attach = false;
    drain.kill_on_read = false;
    drain.callback_finished = false;
    drain.detached = false;
    drain.saw_detached_during_kill = false;

    ensure_ok_status(uacpi_install_address_space_handler(
        drn2_dev, DRAIN_ADDRESS_SPACE, drain_test_handler, &drain
    ));

    // Pre-attach REG2
    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\DRN2.READ", &val));

    drain.kill_on_read = true;
    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\DRN2.READ", &val));
    if (val != 0x33)
        error("DRN2.READ returned unexpected value %"PRIu64, val);
    if (drain.saw_detached_during_kill)
        error("DETACH ran prematurely before READ returned");
    if (!drain.detached)
        error("deferred DETACH did not run after READ returned");

    ensure_ok_status(uacpi_uninstall_address_space_handler(
        drn2_dev, DRAIN_ADDRESS_SPACE, drain_test_handler
    ));

    // 5. The method that has created a region finishes while it's in DETACH
    ensure_ok_status(uacpi_namespace_node_find(
        UACPI_NULL, "\\DRN3", &drn3_dev
    ));
    drain.kill_on_read = false;
    drain.in_callback = false;
    drain.detached = false;
    drain.finish_on_detach = &thread_a;
    drain.eval_path = "\\DRN3.READ";

    ensure_ok_status(uacpi_install_address_space_handler(
        drn3_dev, DRAIN_ADDRESS_SPACE, drain_test_handler, &drain
    ));

    thread_create(&thread_a, drain_eval_thread, &drain);

    mutex_lock(&drain.lock);
    condvar_wait(&drain.cv, &drain.lock, pred_in_callback, &drain);
    mutex_unlock(&drain.lock);

    ensure_ok_status(uacpi_uninstall_address_space_handler(
        drn3_dev, DRAIN_ADDRESS_SPACE, drain_test_handler
    ));
    ensure_ok_status(drain.eval_st);
    if (!drain.detached)
        error("a region created by a running method was not detached");

    // 6. A handler may uninstall itself in response to any DETACH
    test_self_uninstall();

    // 7. A device might be gone by the time its regions have a new handler
    test_overwritten_device();

    // 8. A region that is still being created has to be seen by uninstall
    test_uninstall_during_creation();

    condvar_free(&drain.cv);
    mutex_free(&drain.lock);
    work_threads_stop();
}

static uacpi_status reg_opregions_handler(
    uacpi_region_op op, uacpi_handle op_data
)
{
    switch (op) {
    case UACPI_REGION_OP_ATTACH:
    case UACPI_REGION_OP_DETACH:
    case UACPI_REGION_OP_WRITE:
        return UACPI_STATUS_OK;
    case UACPI_REGION_OP_READ: {
        uacpi_region_rw_data *rw = op_data;

        rw->value = 0x42;
        return UACPI_STATUS_OK;
    }
    default:
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
}

static void check_int_path(const char *path, uacpi_u64 expected)
{
    uacpi_u64 val = 0;

    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, path, &val));
    if (val != expected) {
        error(
            "%s: expected %"PRIu64", got %"PRIu64,
            path, expected, val
        );
    }
}

void test_reg_opregions(void)
{
    uacpi_namespace_node *root, *sb, *ec0, *eco1, *dev1, *pwr0;
    uacpi_namespace_node *orph, *oemd, *oemr, *gpo0, *alld;
    uacpi_status st;
    uacpi_u64 val = 0;

    root = uacpi_namespace_root();
    sb = uacpi_namespace_get_predefined(UACPI_PREDEFINED_NAMESPACE_SB);
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\_SB.EC0", &ec0));
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\_SB.ECO1", &eco1));
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\_SB.DEV1", &dev1));
    ensure_ok_status(
        uacpi_namespace_node_find(UACPI_NULL, "\\_SB.DEV1.PWR0", &pwr0)
    );
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\_SB.ORPH", &orph));
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\_SB.OEMD", &oemd));
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\_SB.OEMR", &oemr));
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\_SB.GPO0", &gpo0));
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\_SB.ALLD", &alld));

    // Parameter validation
    st = uacpi_reg_opregions(
        UACPI_NULL, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, 1
    );
    if (st != UACPI_STATUS_INVALID_ARGUMENT)
        error("expected INVALID_ARGUMENT for NULL scope");

    st = uacpi_reg_opregions(
        root, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, 0
    );
    if (st != UACPI_STATUS_INVALID_ARGUMENT)
        error("expected INVALID_ARGUMENT for max_depth == 0");

    // Spaces that don't need _REG succeed immediately
    ensure_ok_status(
        uacpi_reg_opregions(root, UACPI_ADDRESS_SPACE_SYSTEM_MEMORY, 1)
    );

    // No EC handler installed yet, must return NO_HANDLER and not run _REG
    st = uacpi_reg_opregions(
        ec0, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, UACPI_MAX_DEPTH_ANY
    );
    if (st != UACPI_STATUS_NO_HANDLER)
        error("expected NO_HANDLER before EC handler install");

    st = uacpi_reg_opregions(
        eco1, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, 1
    );
    if (st != UACPI_STATUS_NO_HANDLER)
        error("expected NO_HANDLER for orphan EC before handler install");

    check_int_path("\\_SB.EC0.CONS", 0);
    check_int_path("\\_SB.ECO1.CONS", 0);

    /*
     * Install EC handler at the root without running any _REG methods, even
     * though the namespace is already loaded and initialized.
     */
    ensure_ok_status(uacpi_install_address_space_handler_no_reg(
        root, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER,
        reg_opregions_handler, UACPI_NULL
    ));

    // Nothing should have had _REG executed yet
    check_int_path("\\RCON", 0);
    check_int_path("\\_SB.SCON", 0);
    check_int_path("\\_SB.EC0.CONS", 0);
    check_int_path("\\_SB.EC0.SUB0.CONS", 0);
    check_int_path("\\_SB.EC0.SUB0.SUB1.CONS", 0);
    check_int_path("\\_SB.ECO1.CONS", 0);
    check_int_path("\\_SB.DEV1.CONS", 0);
    check_int_path("\\_SB.DEV1.PWR0.CONS", 0);
    check_int_path("\\_SB.DEV1.CHLD.CONS", 0);
    check_int_path("\\_SB.ORPH.CONS", 0);
    check_int_path("\\_SB.ABSN.CONS", 0);
    check_int_path("\\_SB.ABSN.CHLD.CONS", 0);

    // The handler itself is already connected and usable
    ensure_ok_status(uacpi_eval_simple_integer(UACPI_NULL, "\\_SB.EC0.READ", &val));
    if (val != 0x42)
        error("EC read after no-reg install returned unexpected value %"PRIu64, val);

    // 1. EC's own scope at unlimited depth via ancestor (root) handler
    ensure_ok_status(uacpi_reg_opregions(
        ec0, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, UACPI_MAX_DEPTH_ANY
    ));
    check_int_path("\\_SB.EC0.CONS", 1);
    check_int_path("\\_SB.EC0.SUB0.CONS", 1);
    check_int_path("\\_SB.EC0.SUB0.SUB1.CONS", 1);
    check_int_path("\\RCON", 0);
    check_int_path("\\_SB.SCON", 0);
    check_int_path("\\_SB.DEV1.CONS", 0);
    check_int_path("\\_SB.ABSN.CONS", 0);

    // Calling again on already-registered regions is a no-op
    ensure_ok_status(uacpi_reg_opregions(
        ec0, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, UACPI_MAX_DEPTH_ANY
    ));
    check_int_path("\\_SB.EC0.CONS", 1);
    check_int_path("\\_SB.EC0.SUB0.CONS", 1);
    check_int_path("\\_SB.EC0.SUB0.SUB1.CONS", 1);

    // 2. Orphan EC _REG on an EC with no EmbeddedControl regions
    ensure_ok_status(uacpi_reg_opregions(
        eco1, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, UACPI_MAX_DEPTH_ANY
    ));
    check_int_path("\\_SB.ECO1.CONS", 1);

    // 3. Depth-1 on root (\) and non-device scope (\_SB)
    ensure_ok_status(
        uacpi_reg_opregions(root, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, 1)
    );
    check_int_path("\\RCON", 1);
    check_int_path("\\_SB.SCON", 0);
    check_int_path("\\_SB.DEV1.CONS", 0);

    ensure_ok_status(
        uacpi_reg_opregions(sb, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, 1)
    );
    check_int_path("\\_SB.SCON", 1);
    check_int_path("\\_SB.DEV1.CONS", 0);
    check_int_path("\\_SB.ABSN.CONS", 0);

    // 4. Depth-1 on DEV1, then PowerResource scope PWR0, then depth-2 on DEV1
    ensure_ok_status(
        uacpi_reg_opregions(dev1, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, 1)
    );
    check_int_path("\\_SB.DEV1.CONS", 1);
    check_int_path("\\_SB.DEV1.PWR0.CONS", 0);
    check_int_path("\\_SB.DEV1.CHLD.CONS", 0);

    ensure_ok_status(
        uacpi_reg_opregions(pwr0, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, 1)
    );
    check_int_path("\\_SB.DEV1.PWR0.CONS", 1);
    check_int_path("\\_SB.DEV1.CHLD.CONS", 0);

    ensure_ok_status(
        uacpi_reg_opregions(dev1, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, 2)
    );
    check_int_path("\\_SB.DEV1.CONS", 1);
    check_int_path("\\_SB.DEV1.PWR0.CONS", 1);
    check_int_path("\\_SB.DEV1.CHLD.CONS", 1);

    // 5. Non-EC device with an orphan EC _REG at depth 1
    ensure_ok_status(
        uacpi_reg_opregions(orph, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, 1)
    );
    check_int_path("\\_SB.ORPH.CONS", 1);

    // Absent device ABSN and its child were skipped and never got _REG
    check_int_path("\\_SB.ABSN.CONS", 0);
    check_int_path("\\_SB.ABSN.CHLD.CONS", 0);

    // 6. Non-EC/GPIO space does NOT run orphan _REG, only real regions
    ensure_ok_status(uacpi_install_address_space_handler_no_reg(
        root, (uacpi_address_space)0x83, reg_opregions_handler, UACPI_NULL
    ));
    check_int_path("\\_SB.OEMD.CONS", 0);
    check_int_path("\\_SB.OEMR.CONS", 0);

    ensure_ok_status(uacpi_reg_opregions(oemd, (uacpi_address_space)0x83, 1));
    check_int_path("\\_SB.OEMD.CONS", 0);

    ensure_ok_status(uacpi_reg_opregions(oemr, (uacpi_address_space)0x83, 1));
    check_int_path("\\_SB.OEMR.CONS", 1);

    ensure_ok_status(uacpi_uninstall_address_space_handler(
        root, (uacpi_address_space)0x83, reg_opregions_handler
    ));
    check_int_path("\\_SB.OEMR.DISS", 1);

    // 7. GPIO no-reg install + orphan _REG
    st = uacpi_reg_opregions(
        gpo0, UACPI_ADDRESS_SPACE_GENERAL_PURPOSE_IO, 1
    );
    if (st != UACPI_STATUS_NO_HANDLER)
        error("expected NO_HANDLER before GPIO handler install");
    check_int_path("\\_SB.GPO0.CONS", 0);

    ensure_ok_status(uacpi_install_address_space_handler_no_reg(
        gpo0, UACPI_ADDRESS_SPACE_GENERAL_PURPOSE_IO,
        reg_opregions_handler, UACPI_NULL
    ));
    check_int_path("\\_SB.GPO0.CONS", 0);

    ensure_ok_status(uacpi_reg_opregions(
        gpo0, UACPI_ADDRESS_SPACE_GENERAL_PURPOSE_IO, 1
    ));
    check_int_path("\\_SB.GPO0.CONS", 1);

    ensure_ok_status(uacpi_uninstall_address_space_handler(
        gpo0, UACPI_ADDRESS_SPACE_GENERAL_PURPOSE_IO, reg_opregions_handler
    ));

    /*
     * 8. An EC further down only gets its orphan _REG executed once its own
     * regions would be within reach, here by uacpi_reg_all_opregions() on a
     * device that only has the root handler.
     */
    ensure_ok_status(
        uacpi_reg_opregions(alld, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, 2)
    );
    check_int_path("\\_SB.ALLD.SUB0.ECO2.CONS", 0);

    ensure_ok_status(
        uacpi_reg_all_opregions(alld, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER)
    );
    check_int_path("\\_SB.ALLD.SUB0.ECO2.CONS", 1);

    /*
     * Uninstall root EC handler: _REG(3, 0) must run for every connected
     * region and must NOT run for the skipped absent device subtree.
     */
    ensure_ok_status(uacpi_uninstall_address_space_handler(
        root, UACPI_ADDRESS_SPACE_EMBEDDED_CONTROLLER, reg_opregions_handler
    ));
    check_int_path("\\RDIS", 1);
    check_int_path("\\_SB.SDIS", 1);
    check_int_path("\\_SB.EC0.DISS", 1);
    check_int_path("\\_SB.EC0.SUB0.DISS", 1);
    check_int_path("\\_SB.EC0.SUB0.SUB1.DISS", 1);
    check_int_path("\\_SB.DEV1.DISS", 1);
    check_int_path("\\_SB.DEV1.PWR0.DISS", 1);
    check_int_path("\\_SB.DEV1.CHLD.DISS", 1);
    check_int_path("\\_SB.ABSN.DISS", 0);
    check_int_path("\\_SB.ABSN.CHLD.DISS", 0);
}

void test_bad_checksum_tables(void)
{
    // A zero checksum doesn't make this header sum up to zero
    static struct acpi_sdt_hdr bad_table = {
        .signature = { 'T', 'E', 'S', 'T' },
        .length = sizeof(struct acpi_sdt_hdr),
    };
    uacpi_status st;
    uacpi_size idx;
    uacpi_table tbl;
    int i;

    // The table is mapped by its virtual address like the runner's own ones
    g_expect_virtual_addresses = true;

    idx = uacpi_table_count();
    st = uacpi_table_install_physical(
        (uacpi_phys_addr)(uintptr_t)&bad_table, UACPI_NULL
    );
    ensure_ok_status(st);

    // The first reference finds the bad checksum, the second one refuses early
    for (i = 0; i < 2; ++i) {
        st = uacpi_table_ref_by_index(idx);
        if (st != UACPI_STATUS_BAD_CHECKSUM)
            error(
                "referenced a table with a bad checksum: %s",
                uacpi_status_to_string(st)
            );
    }

    // Neither of the failed references may keep the tables locked
    st = uacpi_table_find_by_signature(ACPI_DSDT_SIGNATURE, &tbl);
    ensure_ok_status(st);

    st = uacpi_table_unref(&tbl);
    ensure_ok_status(st);

    st = uacpi_table_install_physical(
        (uacpi_phys_addr)(uintptr_t)&bad_table, &tbl
    );
    if (st != UACPI_STATUS_BAD_CHECKSUM)
        error(
            "installed a table with a bad checksum: %s",
            uacpi_status_to_string(st)
        );

    g_expect_virtual_addresses = false;
}

#ifdef UACPI_NAMESPACE_NODE_USER_DATA
static char user_data_key_a, user_data_key_b;

struct notified_node_attach {
    uacpi_bool called;
    uacpi_status status;
};

static uacpi_status attach_to_notified_node(
    uacpi_handle ctx, uacpi_namespace_node *node, uacpi_u64 value
)
{
    struct notified_node_attach *attach = ctx;

    UACPI_UNUSED(value);

    attach->status = uacpi_namespace_node_attach_user_data(
        node, &user_data_key_a, UACPI_NULL
    );
    attach->called = UACPI_TRUE;
    return UACPI_STATUS_OK;
}

static void expect_user_data(
    uacpi_namespace_node *node, const void *key, void *expected
)
{
    void *value = node;

    ensure_ok_status(uacpi_namespace_node_get_user_data(node, key, &value));
    if (value != expected)
        error("user data is %p, expected %p", value, expected);
}

static void expect_no_user_data(uacpi_namespace_node *node, const void *key)
{
    uacpi_status st;
    void *value;

    st = uacpi_namespace_node_get_user_data(node, key, &value);
    if (st != UACPI_STATUS_NOT_FOUND)
        error("expected NOT_FOUND, got %s", uacpi_status_to_string(st));
}

void test_namespace_node_user_data(void)
{
    uacpi_namespace_node *root, *dev0;
    struct notified_node_attach attach = { 0 };
    int value_a, value_b;
    uacpi_status st;

    root = uacpi_namespace_root();
    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, "\\DEV0", &dev0));

    expect_no_user_data(dev0, &user_data_key_a);

    ensure_ok_status(
        uacpi_namespace_node_attach_user_data(dev0, &user_data_key_a, &value_a)
    );
    st = uacpi_namespace_node_attach_user_data(
        dev0, &user_data_key_a, &value_b
    );
    if (st != UACPI_STATUS_ALREADY_EXISTS)
        error("expected ALREADY_EXISTS, got %s", uacpi_status_to_string(st));

    ensure_ok_status(
        uacpi_namespace_node_attach_user_data(
            dev0, &user_data_key_b, UACPI_NULL
        )
    );
    expect_user_data(dev0, &user_data_key_a, &value_a);
    expect_user_data(dev0, &user_data_key_b, UACPI_NULL);
    expect_no_user_data(root, &user_data_key_a);

    ensure_ok_status(
        uacpi_namespace_node_detach_user_data(dev0, &user_data_key_a)
    );
    expect_no_user_data(dev0, &user_data_key_a);
    expect_user_data(dev0, &user_data_key_b, UACPI_NULL);

    st = uacpi_namespace_node_detach_user_data(dev0, &user_data_key_a);
    if (st != UACPI_STATUS_NOT_FOUND)
        error("expected NOT_FOUND, got %s", uacpi_status_to_string(st));

    expect_no_user_data(dev0, UACPI_NULL);
    ensure_ok_status(
        uacpi_namespace_node_attach_user_data(dev0, UACPI_NULL, &value_a)
    );
    st = uacpi_namespace_node_attach_user_data(dev0, UACPI_NULL, &value_b);
    if (st != UACPI_STATUS_ALREADY_EXISTS)
        error("expected ALREADY_EXISTS, got %s", uacpi_status_to_string(st));

    expect_user_data(dev0, UACPI_NULL, &value_a);
    expect_user_data(dev0, &user_data_key_b, UACPI_NULL);
    expect_no_user_data(root, UACPI_NULL);

    ensure_ok_status(
        uacpi_namespace_node_attach_user_data(root, UACPI_NULL, UACPI_NULL)
    );
    ensure_ok_status(uacpi_namespace_node_detach_user_data(dev0, UACPI_NULL));
    expect_no_user_data(dev0, UACPI_NULL);
    expect_user_data(dev0, &user_data_key_b, UACPI_NULL);
    expect_user_data(root, UACPI_NULL, UACPI_NULL);

    st = uacpi_namespace_node_attach_user_data(
        UACPI_NULL, &user_data_key_a, &value_a
    );
    if (st != UACPI_STATUS_INVALID_ARGUMENT)
        error("expected INVALID_ARGUMENT, got %s", uacpi_status_to_string(st));

    st = uacpi_namespace_node_get_user_data(dev0, &user_data_key_b, UACPI_NULL);
    if (st != UACPI_STATUS_INVALID_ARGUMENT)
        error("expected INVALID_ARGUMENT, got %s", uacpi_status_to_string(st));

    ensure_ok_status(
        uacpi_install_notify_handler(root, attach_to_notified_node, &attach)
    );

    /*
     * Without the work threads, the notify handler runs inline while the
     * interpreter still has the namespace locked.
     */
    work_threads_start();

    ensure_ok_status(uacpi_execute_simple(UACPI_NULL, "\\LOCL"));
    ensure_ok_status(uacpi_kernel_wait_for_work_completion());

    if (!attach.called)
        error("the notify handler was never called");
    if (attach.status != UACPI_STATUS_DENIED) {
        error(
            "attach to a temporary node returned %s, expected DENIED",
            uacpi_status_to_string(attach.status)
        );
    }

    ensure_ok_status(
        uacpi_uninstall_notify_handler(root, attach_to_notified_node)
    );
}
#endif

#ifdef UACPI_PHYS_ADDR_IS_32BITS
static uacpi_u64 g_handler_address;

static uacpi_status record_address_handler(
    uacpi_region_op op, uacpi_handle op_data
)
{
    uacpi_region_rw_data *data = op_data;

    switch (op) {
    case UACPI_REGION_OP_ATTACH:
    case UACPI_REGION_OP_DETACH:
        return UACPI_STATUS_OK;
    case UACPI_REGION_OP_READ:
        g_handler_address = data->address;
        data->value = 0;
        return UACPI_STATUS_OK;
    default:
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
}

void test_mappings_above_4gib(void)
{
    struct acpi_gas gas = { 0 };
    uacpi_namespace_node *hmem;
    uacpi_u64 value;
    uacpi_status st;

    st = uacpi_eval_simple_integer(UACPI_NULL, "\\RMHI", &value);
    ensure_status(st, UACPI_STATUS_MAPPING_FAILED);

    st = uacpi_eval_simple_integer(UACPI_NULL, "\\RIHI", &value);
    ensure_status(st, UACPI_STATUS_MAPPING_FAILED);

    st = uacpi_eval_simple_integer(UACPI_NULL, "\\LDHI", &value);
    ensure_status(st, UACPI_STATUS_MAPPING_FAILED);

    gas.address_space_id = UACPI_ADDRESS_SPACE_SYSTEM_MEMORY;
    gas.register_bit_width = 8;
    gas.access_size = 1;
    gas.address = (1ull << 32) | 0x10000;

    st = uacpi_gas_read(&gas, &value);
    ensure_status(st, UACPI_STATUS_MAPPING_FAILED);

    gas.address_space_id = UACPI_ADDRESS_SPACE_SYSTEM_IO;
    gas.address = (1ull << 32) | 0x900;

    st = uacpi_gas_read(&gas, &value);
    ensure_status(st, UACPI_STATUS_MAPPING_FAILED);

    st = uacpi_namespace_node_find(UACPI_NULL, "\\HMEM", &hmem);
    ensure_ok_status(st);

    st = uacpi_install_address_space_handler(
        hmem, UACPI_ADDRESS_SPACE_SYSTEM_MEMORY, record_address_handler,
        UACPI_NULL
    );
    ensure_ok_status(st);

    st = uacpi_eval_simple_integer(UACPI_NULL, "\\RHRF", &value);
    ensure_ok_status(st);

    if (g_handler_address != 0x100030004) {
        error(
            "handler got address 0x%016"PRIX64", expected 0x100030004",
            g_handler_address
        );
    }

    st = uacpi_uninstall_address_space_handler(
        hmem, UACPI_ADDRESS_SPACE_SYSTEM_MEMORY, record_address_handler
    );
    ensure_ok_status(st);
}
#endif

#if UACPI_POINTER_SIZE == 4
static uacpi_status attach_only_handler(uacpi_region_op op, uacpi_handle data)
{
    UACPI_UNUSED(data);

    switch (op) {
    case UACPI_REGION_OP_ATTACH:
    case UACPI_REGION_OP_DETACH:
        return UACPI_STATUS_OK;
    default:
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
}

void test_regions_of_4gib_or_more(void)
{
    uacpi_u64 value;
    uacpi_status st;

    st = uacpi_eval_simple_integer(UACPI_NULL, "\\RMBG", &value);
    ensure_status(st, UACPI_STATUS_MAPPING_FAILED);

    st = uacpi_eval_simple_integer(UACPI_NULL, "\\RIBG", &value);
    ensure_status(st, UACPI_STATUS_MAPPING_FAILED);

    st = uacpi_install_address_space_handler(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_PCC, attach_only_handler,
        UACPI_NULL
    );
    ensure_ok_status(st);

    st = uacpi_eval_simple_integer(UACPI_NULL, "\\RPBG", &value);
    ensure_status(st, UACPI_STATUS_OUT_OF_MEMORY);
}
#endif

#define REPLACED_ADDRESS_SPACE 0x84

static uacpi_status replaced_region_handler(
    uacpi_region_op op, uacpi_handle op_data
)
{
    switch (op) {
    case UACPI_REGION_OP_ATTACH:
    case UACPI_REGION_OP_DETACH:
    case UACPI_REGION_OP_WRITE:
        return UACPI_STATUS_OK;
    case UACPI_REGION_OP_READ: {
        uacpi_region_rw_data *rw = op_data;

        rw->value = 0;
        return uacpi_execute_simple(UACPI_NULL, rw->handler_context);
    }
    default:
        return UACPI_STATUS_INVALID_ARGUMENT;
    }
}

static uacpi_status unexpected_ffixedhw_handler(
    uacpi_region_op op, uacpi_handle op_data
)
{
    UACPI_UNUSED(op_data);

    if (op == UACPI_REGION_OP_FFIXEDHW_COMMAND)
        error("sent a command to a region that has replaced another one");

    return UACPI_STATUS_OK;
}

static void check_replaced_region(
    const char *device, const char *access, char *replace
)
{
    uacpi_namespace_node *node;
    uacpi_status st;

    ensure_ok_status(uacpi_namespace_node_find(UACPI_NULL, device, &node));
    ensure_ok_status(uacpi_install_address_space_handler(
        node, REPLACED_ADDRESS_SPACE, replaced_region_handler, replace
    ));

    st = uacpi_execute_simple(UACPI_NULL, access);
    if (st != UACPI_STATUS_AML_INCOMPATIBLE_OBJECT_TYPE)
        error("%s: unexpected status: %s", access, uacpi_status_to_string(st));

    ensure_ok_status(uacpi_uninstall_address_space_handler(
        node, REPLACED_ADDRESS_SPACE, replaced_region_handler
    ));
}

void test_replaced_regions(void)
{
    ensure_ok_status(uacpi_install_address_space_handler(
        uacpi_namespace_root(), UACPI_ADDRESS_SPACE_FFIXEDHW,
        unexpected_ffixedhw_handler, UACPI_NULL
    ));

    // Both take more than one access, the first one replaces the region
    check_replaced_region("\\DEV0", "\\DEV0.READ", "\\DEV0.REPL");
    check_replaced_region("\\DEV1", "\\DEV1.WRIT", "\\DEV1.REPL");
}

void test_init_oom(void)
{
    uacpi_status st;
    uacpi_u32 n;

    // The tables are looked up by their virtual address again
    g_expect_virtual_addresses = true;
    uacpi_state_reset();

    for (n = 1;; n++) {
        fail_nth_alloc(n);
        st = uacpi_initialize(UACPI_FLAG_NO_ACPI_MODE);

        if (cancel_alloc_failure())
            break;
        if (st != UACPI_STATUS_OUT_OF_MEMORY)
            error("unexpected status at allocation %u", n);
    }

    ensure_ok_status(st);
    g_expect_virtual_addresses = false;
}

void test_load_fadt(void)
{
    uacpi_bool is_reduced;

    // Whether the load itself succeeds is not important
    uacpi_execute_simple(UACPI_NULL, "\\LDFA");

    ensure_ok_status(uacpi_is_platform_reduced_hardware(&is_reduced));
    if (is_reduced)
        error("AML has replaced the FADT");
}

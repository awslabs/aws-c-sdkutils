/**
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0.
 */

#include <aws/common/byte_buf.h>
#include <aws/sdkutils/endpoints_bdd_engine.h>
#include <aws/sdkutils/partitions.h>
#include <aws/sdkutils/private/endpoints_types_impl.h>
#include <aws/testing/aws_test_harness.h>

AWS_TEST_CASE(endpoints_bdd_loader_basic, s_test_bdd_loader_basic)
static int s_test_bdd_loader_basic(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;

    aws_sdkutils_library_init(allocator);

    struct aws_byte_buf bytecode;
    ASSERT_SUCCESS(aws_byte_buf_init_from_file(&bytecode, allocator, "bdd/endpoint-bdd-encoded.bin"));

    struct aws_byte_buf partitions_buf;
    ASSERT_SUCCESS(aws_byte_buf_init_from_file(&partitions_buf, allocator, "sample_partitions.json"));
    struct aws_byte_cursor partitions_json = aws_byte_cursor_from_buf(&partitions_buf);

    struct aws_partitions_config *partitions = aws_partitions_config_new_from_string(allocator, partitions_json);
    ASSERT_NOT_NULL(partitions);

    struct aws_endpoints_bdd_engine *engine =
        aws_endpoints_bdd_engine_new_from_bytecode(allocator, aws_byte_cursor_from_buf(&bytecode), partitions);
    ASSERT_NOT_NULL(engine);

    ASSERT_TRUE(aws_byte_cursor_eq_c_str(&engine->version, "1.1"));
    ASSERT_UINT_EQUALS(17, aws_array_list_length(&engine->parameters));
    ASSERT_UINT_EQUALS(76, aws_array_list_length(&engine->conditions));
    ASSERT_UINT_EQUALS(97, aws_array_list_length(&engine->results));

    aws_endpoints_bdd_engine_release(engine);
    aws_partitions_config_release(partitions);
    aws_byte_buf_clean_up(&partitions_buf);
    aws_byte_buf_clean_up(&bytecode);

    return AWS_OP_SUCCESS;
}

AWS_TEST_CASE(endpoints_bdd_compiler_loader_roundtrip, s_test_bdd_compiler_loader_roundtrip)
static int s_test_bdd_compiler_loader_roundtrip(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;

    aws_sdkutils_library_init(allocator);

    struct aws_byte_buf bytecode;
    ASSERT_SUCCESS(aws_byte_buf_init_from_file(&bytecode, allocator, "simple_bdd_test.bin"));

    struct aws_byte_buf partitions_buf;
    ASSERT_SUCCESS(aws_byte_buf_init_from_file(&partitions_buf, allocator, "sample_partitions.json"));
    struct aws_byte_cursor partitions_json = aws_byte_cursor_from_buf(&partitions_buf);

    struct aws_partitions_config *partitions = aws_partitions_config_new_from_string(allocator, partitions_json);
    ASSERT_NOT_NULL(partitions);

    struct aws_endpoints_bdd_engine *engine =
        aws_endpoints_bdd_engine_new_from_bytecode(allocator, aws_byte_cursor_from_buf(&bytecode), partitions);
    ASSERT_NOT_NULL(engine);

    ASSERT_TRUE(aws_byte_cursor_eq_c_str(&engine->version, "1.1"));
    ASSERT_UINT_EQUALS(2, aws_array_list_length(&engine->parameters));
    ASSERT_UINT_EQUALS(2, aws_array_list_length(&engine->conditions));
    ASSERT_UINT_EQUALS(3, aws_array_list_length(&engine->results));
    ASSERT_UINT_EQUALS(3, aws_array_list_length(&engine->nodes));

    aws_endpoints_bdd_engine_release(engine);
    aws_partitions_config_release(partitions);
    aws_byte_buf_clean_up(&partitions_buf);
    aws_byte_buf_clean_up(&bytecode);

    return AWS_OP_SUCCESS;
}

/* Bytecode buffers carry no alignment guarantee; loading must not depend on where the node data lands. */
AWS_TEST_CASE(endpoints_bdd_loader_misaligned, s_test_bdd_loader_misaligned)
static int s_test_bdd_loader_misaligned(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;

    aws_sdkutils_library_init(allocator);

    struct aws_byte_buf bytecode;
    ASSERT_SUCCESS(aws_byte_buf_init_from_file(&bytecode, allocator, "bdd/endpoint-bdd-encoded.bin"));

    struct aws_byte_buf partitions_buf;
    ASSERT_SUCCESS(aws_byte_buf_init_from_file(&partitions_buf, allocator, "sample_partitions.json"));
    struct aws_partitions_config *partitions =
        aws_partitions_config_new_from_string(allocator, aws_byte_cursor_from_buf(&partitions_buf));
    ASSERT_NOT_NULL(partitions);

    struct aws_endpoints_bdd_engine *reference =
        aws_endpoints_bdd_engine_new_from_bytecode(allocator, aws_byte_cursor_from_buf(&bytecode), partitions);
    ASSERT_NOT_NULL(reference);
    size_t node_count = aws_array_list_length(&reference->nodes);

    for (size_t offset = 1; offset < sizeof(int32_t); ++offset) {
        struct aws_byte_buf shifted;
        ASSERT_SUCCESS(aws_byte_buf_init(&shifted, allocator, bytecode.len + offset));
        memset(shifted.buffer, 0, offset);
        memcpy(shifted.buffer + offset, bytecode.buffer, bytecode.len);
        struct aws_byte_cursor cursor = aws_byte_cursor_from_array(shifted.buffer + offset, bytecode.len);

        struct aws_endpoints_bdd_engine *engine =
            aws_endpoints_bdd_engine_new_from_bytecode(allocator, cursor, partitions);
        ASSERT_NOT_NULL(engine);
        ASSERT_INT_EQUALS(reference->root_ref, engine->root_ref);
        ASSERT_UINT_EQUALS(node_count, aws_array_list_length(&engine->nodes));

        for (size_t i = 0; i < node_count; ++i) {
            struct aws_endpoints_bdd_node *expected = NULL;
            struct aws_endpoints_bdd_node *actual = NULL;
            ASSERT_SUCCESS(aws_array_list_get_at_ptr(&reference->nodes, (void **)&expected, i));
            ASSERT_SUCCESS(aws_array_list_get_at_ptr(&engine->nodes, (void **)&actual, i));
            ASSERT_INT_EQUALS(0, ((uintptr_t)actual) % sizeof(int32_t));
            ASSERT_INT_EQUALS(expected->condition_index, actual->condition_index);
            ASSERT_INT_EQUALS(expected->high_ref, actual->high_ref);
            ASSERT_INT_EQUALS(expected->low_ref, actual->low_ref);
        }

        aws_endpoints_bdd_engine_release(engine);
        aws_byte_buf_clean_up(&shifted);
    }

    aws_endpoints_bdd_engine_release(reference);
    aws_partitions_config_release(partitions);
    aws_byte_buf_clean_up(&partitions_buf);
    aws_byte_buf_clean_up(&bytecode);

    return AWS_OP_SUCCESS;
}

static void s_write_le16(struct aws_byte_buf *buf, uint16_t value) {
    aws_byte_buf_write_u8(buf, (uint8_t)(value & 0xFF));
    aws_byte_buf_write_u8(buf, (uint8_t)(value >> 8));
}

static void s_write_le32(struct aws_byte_buf *buf, uint32_t value) {
    s_write_le16(buf, (uint16_t)(value & 0xFFFF));
    s_write_le16(buf, (uint16_t)(value >> 16));
}

static void s_write_header_and_params(struct aws_byte_buf *bytecode, uint16_t num_params) {
    struct aws_byte_cursor strings = aws_byte_cursor_from_c_str("1.1");

    s_write_le32(bytecode, 0x45504452); /* magic */
    s_write_le32(bytecode, (uint32_t)strings.len);
    aws_byte_buf_write_from_whole_cursor(bytecode, strings);
    s_write_le16(bytecode, 0); /* version */
    s_write_le16(bytecode, (uint16_t)strings.len);

    s_write_le16(bytecode, num_params);
    for (uint16_t i = 0; i < num_params; ++i) {
        aws_byte_buf_write_u8(bytecode, 1); /* string parameter */
        s_write_le16(bytecode, 0);          /* name */
        s_write_le16(bytecode, (uint16_t)strings.len);
        aws_byte_buf_write_u8_n(bytecode, 0, 3); /* no default, not required, no built in */
    }
}

static void s_write_results_and_nodes(
    struct aws_byte_buf *bytecode,
    uint16_t num_results,
    uint32_t node_count,
    uint16_t nodes_size) {

    s_write_le16(bytecode, num_results);
    for (uint16_t i = 0; i < num_results; ++i) {
        aws_byte_buf_write_u8(bytecode, 0x21); /* error result */
        aws_byte_buf_write_u8(bytecode, 0);    /* empty value */
    }
    s_write_le32(bytecode, 1); /* root ref */
    s_write_le32(bytecode, node_count);
    s_write_le16(bytecode, nodes_size);
    aws_byte_buf_write_u8(bytecode, 0); /* padding */
    aws_byte_buf_write_u8_n(bytecode, 0, nodes_size);
}

/* Loads bytecode with specified number of parameters, conditions and error results.
 * Each condition and result uses 1 expr. */
static struct aws_endpoints_bdd_engine *s_new_engine_with_counts(
    struct aws_allocator *allocator,
    struct aws_partitions_config *partitions,
    uint16_t num_params,
    uint16_t num_conditions,
    uint16_t num_results,
    struct aws_byte_buf *bytecode) {

    aws_byte_buf_init(
        bytecode, allocator, 64 + (size_t)num_params * 8 + (size_t)num_conditions * 5 + (size_t)num_results * 2);
    s_write_header_and_params(bytecode, num_params);

    s_write_le16(bytecode, num_conditions);
    for (uint16_t i = 0; i < num_conditions; ++i) {
        aws_byte_buf_write_u8(bytecode, 0x10); /* condition */
        aws_byte_buf_write_u8(bytecode, (uint8_t)AWS_ENDPOINTS_FN_IS_SET);
        s_write_le16(bytecode, 0);          /* no args */
        aws_byte_buf_write_u8(bytecode, 0); /* no assign */
    }

    s_write_results_and_nodes(bytecode, num_results, 1, 12);

    return aws_endpoints_bdd_engine_new_from_bytecode(allocator, aws_byte_cursor_from_buf(bytecode), partitions);
}

AWS_TEST_CASE(endpoints_bdd_loader_max_exprs, s_test_bdd_loader_max_exprs)
static int s_test_bdd_loader_max_exprs(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;

    aws_sdkutils_library_init(allocator);

    struct aws_byte_buf partitions_buf;
    ASSERT_SUCCESS(aws_byte_buf_init_from_file(&partitions_buf, allocator, "sample_partitions.json"));
    struct aws_partitions_config *partitions =
        aws_partitions_config_new_from_string(allocator, aws_byte_cursor_from_buf(&partitions_buf));
    ASSERT_NOT_NULL(partitions);

    /* 1 expr is used by condition and loader adds 1 of its own for no match result */
    struct aws_byte_buf bytecode;
    struct aws_endpoints_bdd_engine *engine =
        s_new_engine_with_counts(allocator, partitions, 1, 1, AWS_BDD_MAX_EXPRS - 2, &bytecode);
    ASSERT_NOT_NULL(engine);
    ASSERT_UINT_EQUALS(AWS_BDD_MAX_EXPRS, engine->expr_len);
    aws_endpoints_bdd_engine_release(engine);
    aws_byte_buf_clean_up(&bytecode);

    ASSERT_NULL(s_new_engine_with_counts(allocator, partitions, 1, 1, AWS_BDD_MAX_EXPRS - 1, &bytecode));
    aws_byte_buf_clean_up(&bytecode);

    aws_partitions_config_release(partitions);
    aws_byte_buf_clean_up(&partitions_buf);

    return AWS_OP_SUCCESS;
}

AWS_TEST_CASE(endpoints_bdd_loader_empty_sections, s_test_bdd_loader_empty_sections)
static int s_test_bdd_loader_empty_sections(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;

    aws_sdkutils_library_init(allocator);

    struct aws_byte_buf partitions_buf;
    ASSERT_SUCCESS(aws_byte_buf_init_from_file(&partitions_buf, allocator, "sample_partitions.json"));
    struct aws_partitions_config *partitions =
        aws_partitions_config_new_from_string(allocator, aws_byte_cursor_from_buf(&partitions_buf));
    ASSERT_NOT_NULL(partitions);

    struct aws_byte_buf bytecode;

    /* no parameters */
    ASSERT_NULL(s_new_engine_with_counts(allocator, partitions, 0, 1, 1, &bytecode));
    ASSERT_INT_EQUALS(AWS_ERROR_INVALID_ARGUMENT, aws_last_error());
    aws_byte_buf_clean_up(&bytecode);

    /* no conditions */
    aws_reset_error();
    ASSERT_NULL(s_new_engine_with_counts(allocator, partitions, 1, 0, 1, &bytecode));
    ASSERT_INT_EQUALS(AWS_ERROR_INVALID_ARGUMENT, aws_last_error());
    aws_byte_buf_clean_up(&bytecode);

    aws_partitions_config_release(partitions);
    aws_byte_buf_clean_up(&partitions_buf);

    return AWS_OP_SUCCESS;
}

struct bounds_test_case {
    const char *name;
    /* function called by the condition. all args are booleans, except for the first one if nested_tag is set. */
    uint8_t fn;
    uint16_t argc;
    /* 5 - function, 6 - array */
    uint8_t nested_tag;
    uint8_t nested_fn;
    uint16_t nested_count;
    uint32_t node_count;
    uint16_t nodes_size;
    int expected_error;
};

static void s_write_bools(struct aws_byte_buf *bytecode, uint16_t count) {
    for (uint16_t i = 0; i < count; ++i) {
        aws_byte_buf_write_u8(bytecode, 2);
        aws_byte_buf_write_u8(bytecode, 1);
    }
}

AWS_TEST_CASE(endpoints_bdd_loader_bounds, s_test_bdd_loader_bounds)
static int s_test_bdd_loader_bounds(struct aws_allocator *allocator, void *ctx) {
    (void)ctx;

    aws_sdkutils_library_init(allocator);

    struct aws_byte_buf partitions_buf;
    ASSERT_SUCCESS(aws_byte_buf_init_from_file(&partitions_buf, allocator, "sample_partitions.json"));
    struct aws_partitions_config *partitions =
        aws_partitions_config_new_from_string(allocator, aws_byte_cursor_from_buf(&partitions_buf));
    ASSERT_NOT_NULL(partitions);

    const uint8_t fn = AWS_ENDPOINTS_FN_COALESCE;
    const uint16_t max_args = AWS_ENDPOINTS_MAX_ELEMENTS_ARGV;
    const uint16_t max_elements = AWS_ENDPOINTS_MAX_ELEMENTS_EXPR_ARRAY;
    const struct bounds_test_case test_cases[] = {
        {"max args", fn, max_args, 0, 0, 0, 1, 12, 0},
        {"too many args", fn, max_args + 1, 0, 0, 0, 1, 12, AWS_ERROR_INVALID_ARGUMENT},
        {"unknown fn", AWS_ENDPOINTS_FN_LAST, 1, 0, 0, 0, 1, 12, AWS_ERROR_INVALID_ARGUMENT},
        {"nested max args", fn, 1, 5, fn, max_args, 1, 12, 0},
        {"nested too many args", fn, 1, 5, fn, max_args + 1, 1, 12, AWS_ERROR_INVALID_ARGUMENT},
        {"nested unknown fn", fn, 1, 5, AWS_ENDPOINTS_FN_LAST, 1, 1, 12, AWS_ERROR_INVALID_ARGUMENT},
        {"max array elements", fn, 1, 6, 0, max_elements, 1, 12, 0},
        {"too many array elements", fn, 1, 6, 0, max_elements + 1, 1, 12, AWS_ERROR_INVALID_ARGUMENT},
        {"no nodes", fn, 1, 0, 0, 0, 0, 0, AWS_ERROR_INVALID_ARGUMENT},
        /* count * 12 is 12 when truncated to 32 bits */
        {"node count overflow", fn, 1, 0, 0, 0, 0x40000001, 12, AWS_ERROR_INVALID_ARGUMENT},
    };

    for (size_t i = 0; i < AWS_ARRAY_SIZE(test_cases); ++i) {
        const struct bounds_test_case *test_case = &test_cases[i];

        struct aws_byte_buf bytecode;
        aws_byte_buf_init(&bytecode, allocator, 256);
        s_write_header_and_params(&bytecode, 1);

        s_write_le16(&bytecode, 1);             /* condition count */
        aws_byte_buf_write_u8(&bytecode, 0x10); /* condition */
        aws_byte_buf_write_u8(&bytecode, test_case->fn);
        s_write_le16(&bytecode, test_case->argc);
        if (test_case->nested_tag != 0) {
            aws_byte_buf_write_u8(&bytecode, test_case->nested_tag);
            if (test_case->nested_tag == 5) {
                aws_byte_buf_write_u8(&bytecode, test_case->nested_fn);
            }
            s_write_le16(&bytecode, test_case->nested_count);
            s_write_bools(&bytecode, test_case->nested_count);
            s_write_bools(&bytecode, test_case->argc - 1);
        } else {
            s_write_bools(&bytecode, test_case->argc);
        }
        aws_byte_buf_write_u8(&bytecode, 0); /* no assign */

        s_write_results_and_nodes(&bytecode, 1, test_case->node_count, test_case->nodes_size);

        aws_reset_error();
        struct aws_endpoints_bdd_engine *engine =
            aws_endpoints_bdd_engine_new_from_bytecode(allocator, aws_byte_cursor_from_buf(&bytecode), partitions);
        if (test_case->expected_error == 0) {
            ASSERT_NOT_NULL(engine, "%s", test_case->name);
        } else {
            ASSERT_NULL(engine, "%s", test_case->name);
            ASSERT_INT_EQUALS(test_case->expected_error, aws_last_error(), "%s", test_case->name);
        }

        aws_endpoints_bdd_engine_release(engine);
        aws_byte_buf_clean_up(&bytecode);
    }

    aws_partitions_config_release(partitions);
    aws_byte_buf_clean_up(&partitions_buf);

    return AWS_OP_SUCCESS;
}

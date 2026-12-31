/**
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0.
 */

#include "aws/sdkutils/sdkutils.h"
#include <aws/common/byte_buf.h>
#include <aws/common/encoding.h>
#include <aws/common/hash_table.h>
#include <aws/sdkutils/endpoints_bdd_engine.h>
#include <aws/sdkutils/partitions.h>
#include <aws/sdkutils/private/endpoints_types_impl.h>
#include <aws/sdkutils/private/endpoints_util.h>
#include <stdint.h>

#define BDD_MAGIC_NUMBER 0x45504452 /* "EPDR" */

enum bdd_opcode {
    BDD_OP_PARAM_STRING = 0x01,
    BDD_OP_PARAM_BOOL = 0x02,
    BDD_OP_PARAM_STRING_ARRAY = 0x03,
    BDD_OP_CONDITION = 0x10,
    BDD_OP_RESULT_ENDPOINT = 0x20,
    BDD_OP_RESULT_ERROR = 0x21,
};

/*
 * Inline replacements for aws_byte_cursor_read_u8/le16. Loading is dominated by these small reads, and the versions in
 * aws-c-common are considerably slower, because they are out-of-line and mask every read against speculative execution.
 *
 * Skipping the masking is fine here: bytecode is required to come from a trusted source, reads are of small fixed size,
 * and in well-formed bytecode they are always followed by the nodes section, so there is nothing sensitive to
 * speculatively read into. Regular bounds checks still apply. Do not copy these for parsing untrusted data.
 *
 * On failure cursor and output are left unchanged.
 */
static inline bool s_read_u8(struct aws_byte_cursor *cursor, uint8_t *out) {
    if (cursor->len < 1) {
        return false;
    }
    *out = cursor->ptr[0];
    cursor->ptr += 1;
    cursor->len -= 1;
    return true;
}

static inline bool s_read_le16(struct aws_byte_cursor *cursor, uint16_t *out) {
    if (cursor->len < 2) {
        return false;
    }
    *out = (uint16_t)(cursor->ptr[0] | (cursor->ptr[1] << 8));
    cursor->ptr += 2;
    cursor->len -= 2;
    return true;
}

/* Forward declaration */
static void s_endpoints_bdd_engine_destroy(void *data);

static void s_on_condition_array_element_clean_up(void *element) {
    struct aws_endpoints_condition *condition = element;
    aws_endpoints_condition_clean_up(condition);
}

static void s_on_results_array_element_clean_up(void *element) {
    struct aws_endpoints_bdd_result *result = element;
    switch (result->type) {
        case AWS_ENDPOINTS_RESOLVED_ENDPOINT:
            aws_endpoints_rule_data_endpoint_clean_up(&result->data.endpoint);
            break;
        case AWS_ENDPOINTS_RESOLVED_ERROR:
            aws_endpoints_rule_data_error_clean_up(&result->data.error);
            break;
        default:
            AWS_FATAL_ASSERT(false);
    }
}

static int s_validate_magic_number(struct aws_byte_cursor *cursor) {
    uint32_t magic;
    if (!aws_byte_cursor_read_le32(cursor, &magic)) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }
    if (magic != BDD_MAGIC_NUMBER) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }
    return AWS_OP_SUCCESS;
}

static int s_load_string_table(struct aws_byte_cursor *cursor, struct aws_byte_cursor *out_blob) {
    uint32_t blob_size;
    if (!aws_byte_cursor_read_le32(cursor, &blob_size)) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }
    if (cursor->len < blob_size) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }
    *out_blob = aws_byte_cursor_from_array(cursor->ptr, blob_size);
    aws_byte_cursor_advance(cursor, blob_size);
    return AWS_OP_SUCCESS;
}

static int s_read_string_ref(struct aws_byte_cursor *cursor, struct aws_byte_cursor blob, struct aws_byte_cursor *out) {
    uint16_t offset, length;
    if (!s_read_le16(cursor, &offset) || !s_read_le16(cursor, &length)) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }
    if ((size_t)offset + length > blob.len) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }
    *out = aws_byte_cursor_from_array(blob.ptr + offset, length);
    return AWS_OP_SUCCESS;
}

static int s_parse_one_parameter(
    struct aws_endpoints_bdd_engine *engine,
    struct aws_byte_cursor *cursor,
    struct aws_byte_cursor blob,
    struct aws_endpoints_parameter *param,
    size_t offset) {

    uint8_t opcode;
    if (!s_read_u8(cursor, &opcode)) {
        return AWS_OP_ERR;
    }

    switch (opcode) {
        case BDD_OP_PARAM_STRING:
            param->type = AWS_ENDPOINTS_PARAMETER_STRING;
            break;
        case BDD_OP_PARAM_BOOL:
            param->type = AWS_ENDPOINTS_PARAMETER_BOOLEAN;
            break;
        case BDD_OP_PARAM_STRING_ARRAY:
            param->type = AWS_ENDPOINTS_PARAMETER_STRING_ARRAY;
            break;
        default:
            return AWS_OP_ERR;
    }

    if (s_read_string_ref(cursor, blob, &param->name)) {
        return AWS_OP_ERR;
    }

    uint8_t has_default;
    if (!s_read_u8(cursor, &has_default)) {
        return AWS_OP_ERR;
    }
    param->has_default_value = (has_default != 0);

    if (has_default) {
        if (param->type == AWS_ENDPOINTS_PARAMETER_STRING || param->type == AWS_ENDPOINTS_PARAMETER_STRING_ARRAY) {
            struct aws_byte_cursor default_cur;
            if (s_read_string_ref(cursor, blob, &default_cur)) {
                return AWS_OP_ERR;
            }
            param->default_value.type = AWS_ENDPOINTS_VALUE_STRING;
            param->default_value.v.owning_cursor_string.cur = default_cur;
            param->default_value.is_ref = true;
        } else {
            uint8_t bool_val;
            if (!s_read_u8(cursor, &bool_val)) {
                return AWS_OP_ERR;
            }
            param->default_value.type = AWS_ENDPOINTS_VALUE_BOOLEAN;
            param->default_value.v.boolean = (bool_val != 0);
        }
    }

    uint8_t is_required;
    if (!s_read_u8(cursor, &is_required)) {
        return AWS_OP_ERR;
    }
    param->is_required = (is_required != 0);

    uint8_t has_builtin;
    if (!s_read_u8(cursor, &has_builtin)) {
        return AWS_OP_ERR;
    }
    if (has_builtin) {
        if (s_read_string_ref(cursor, blob, &param->built_in)) {
            return AWS_OP_ERR;
        }
    }

    /* We are confident about not checking the register_map to see if the value
     * already exists since parameters are the first variables to be loaded and
     * guaranteed to be unique amongst themselves.
     */
    size_t param_idx = offset + 1;
    aws_hash_table_put(&engine->register_map, &param->name, (void *)param_idx, NULL);
    param->param_idx = param_idx;

    return AWS_OP_SUCCESS;
}

static int s_load_parameters(
    struct aws_allocator *allocator,
    struct aws_endpoints_bdd_engine *engine,
    struct aws_byte_cursor *cursor) {

    struct aws_byte_cursor blob = engine->string_blob;
    struct aws_array_list *out_parameters = &engine->parameters;

    uint16_t count;
    if (!s_read_le16(cursor, &count)) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }

    if (count == 0) {
        AWS_LOGF_ERROR(AWS_LS_SDKUTILS_ENDPOINTS_PARSING, "Bytecode must have at least one parameter.");
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }

    struct aws_endpoints_parameter *parameters =
        aws_mem_calloc(allocator, count, sizeof(struct aws_endpoints_parameter));

    for (uint16_t i = 0; i < count; ++i) {
        parameters[i].allocator = allocator;
        if (s_parse_one_parameter(engine, cursor, blob, &parameters[i], i)) {
            aws_mem_release(allocator, parameters);
            goto error;
        }
    }

    aws_array_list_init_static_from_initialized(
        out_parameters, parameters, count, sizeof(struct aws_endpoints_parameter));
    engine->parameters_array_ptr = parameters;

    return AWS_OP_SUCCESS;

error:
    return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
}

static int s_decode_value(
    struct aws_endpoints_bdd_engine *engine,
    struct aws_byte_cursor *cursor,
    struct aws_byte_cursor blob,
    struct aws_endpoints_expr *out_expr);

/* Every expr must be acquired through this function, since expr array is not initialized when engine is created. */
static struct aws_endpoints_expr *s_next_expr(struct aws_endpoints_bdd_engine *engine, uint16_t *out_ref) {
    if (engine->expr_len >= AWS_BDD_MAX_EXPRS) {
        AWS_LOGF_ERROR(
            AWS_LS_SDKUTILS_ENDPOINTS_PARSING, "Too many expressions in ruleset. Increase AWS_BDD_MAX_EXPRS.");
        aws_raise_error(AWS_ERROR_SDKUTILS_ENDPOINTS_UNSUPPORTED_RULESET);
        return NULL;
    }

    struct aws_endpoints_expr *expr = &engine->expr_ptr[engine->expr_len];
    AWS_ZERO_STRUCT(*expr);
    *out_ref = engine->expr_len++;
    return expr;
}

static int s_decode_value_to_ref(
    struct aws_endpoints_bdd_engine *engine,
    struct aws_byte_cursor *cursor,
    struct aws_byte_cursor blob,
    uint16_t *out_ref) {

    struct aws_endpoints_expr *expr = s_next_expr(engine, out_ref);
    if (expr == NULL) {
        return AWS_OP_ERR;
    }

    if (s_decode_value(engine, cursor, blob, expr)) {
        return AWS_OP_ERR;
    }

    return AWS_OP_SUCCESS;
}

static int s_decode_function(
    struct aws_endpoints_bdd_engine *engine,
    struct aws_byte_cursor *cursor,
    struct aws_byte_cursor blob,
    struct aws_endpoints_expr *out_expr) {

    uint8_t fn_type;
    uint16_t argc;
    if (!s_read_u8(cursor, &fn_type) || !s_read_le16(cursor, &argc)) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }

    /* fn is used to index into function table during resolution */
    if (fn_type >= AWS_ENDPOINTS_FN_LAST) {
        AWS_LOGF_ERROR(AWS_LS_SDKUTILS_ENDPOINTS_PARSING, "Unknown function: %d", (int)fn_type);
        return aws_raise_error(AWS_ERROR_SDKUTILS_ENDPOINTS_UNSUPPORTED_RULESET);
    }

    if (argc > AWS_ENDPOINTS_MAX_ELEMENTS_ARGV) {
        AWS_LOGF_ERROR(
            AWS_LS_SDKUTILS_ENDPOINTS_PARSING,
            "Too many function arguments: %d. Increase AWS_ENDPOINTS_MAX_ELEMENTS_ARGV.",
            (int)argc);
        return aws_raise_error(AWS_ERROR_SDKUTILS_ENDPOINTS_UNSUPPORTED_RULESET);
    }

    out_expr->type = AWS_ENDPOINTS_EXPR_FUNCTION;
    out_expr->e.function.allocator = engine->allocator;
    out_expr->e.function.fn = fn_type;
    out_expr->e.function.args.argc = argc;

    for (uint16_t i = 0; i < argc; ++i) {
        if (s_decode_value_to_ref(engine, cursor, blob, &out_expr->e.function.args.argv[i])) {
            return AWS_OP_ERR;
        }
    }

    return AWS_OP_SUCCESS;
}

/* todo: this can be moved into compiler */
static bool s_is_template_string(struct aws_byte_cursor cur) {
    return cur.len > 0 && memchr(cur.ptr, '{', cur.len) != NULL;
}

static int s_decode_value(
    struct aws_endpoints_bdd_engine *engine,
    struct aws_byte_cursor *cursor,
    struct aws_byte_cursor blob,
    struct aws_endpoints_expr *out_expr) {

    uint8_t tag;
    if (!s_read_u8(cursor, &tag)) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }

    switch (tag) {
        case 0: /* None */
            out_expr->type = AWS_ENDPOINTS_EXPR_STRING;
            out_expr->e.string = aws_byte_cursor_from_c_str("");
            break;

        case 1: { /* String */
            struct aws_byte_cursor str_cur;
            if (s_read_string_ref(cursor, blob, &str_cur)) {
                return AWS_OP_ERR;
            }
            out_expr->type =
                s_is_template_string(str_cur) ? AWS_ENDPOINTS_EXPR_TEMPLATE_STRING : AWS_ENDPOINTS_EXPR_STRING;
            out_expr->e.string = str_cur;
            break;
        }

        case 2: { /* Boolean */
            uint8_t bool_val;
            if (!s_read_u8(cursor, &bool_val)) {
                return AWS_OP_ERR;
            }
            out_expr->type = AWS_ENDPOINTS_EXPR_BOOLEAN;
            out_expr->e.boolean = (bool_val != 0);
            break;
        }

        case 3: { /* Integer */
            int32_t int_val;
            if (!aws_byte_cursor_read_le_i32(cursor, &int_val)) {
                return AWS_OP_ERR;
            }
            out_expr->type = AWS_ENDPOINTS_EXPR_NUMBER;
            out_expr->e.number = (double)int_val;
            break;
        }

        case 4: { /* Reference */
            struct aws_byte_cursor ref_cur;
            if (s_read_string_ref(cursor, blob, &ref_cur)) {
                return AWS_OP_ERR;
            }
            out_expr->type = AWS_ENDPOINTS_EXPR_REFERENCE;
            struct aws_endpoints_reference ref = {.name = ref_cur};

            struct aws_hash_element *element = NULL;
            aws_hash_table_find(&engine->register_map, &ref_cur, &element);
            if (element != NULL) {
                size_t reg_index = (size_t)element->value;
                ref.bdd_ref_idx = reg_index;
            } else {
                /* We have already parsed (and loaded) all parameters and condition assigns
                 * to the register map so we are guaranteed to have encountered any reference
                 * from results. If not, the model/bytecode is malformed.
                 */
                AWS_LOGF_ERROR(
                    AWS_LS_SDKUTILS_ENDPOINTS_RESOLVE,
                    "Reference to unknown variable in bytecode. Bytecode is malformed.");
                return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
            }

            out_expr->e.reference = ref;
            break;
        }

        case 5: { /* Function */
            if (s_decode_function(engine, cursor, blob, out_expr)) {
                return AWS_OP_ERR;
            }
            break;
        }

        case 6: { /* Array */
            uint16_t length;
            if (!s_read_le16(cursor, &length)) {
                return AWS_OP_ERR;
            }

            if (length > AWS_ENDPOINTS_MAX_ELEMENTS_EXPR_ARRAY) {
                AWS_LOGF_ERROR(
                    AWS_LS_SDKUTILS_ENDPOINTS_PARSING,
                    "Too many elements in array: %d. Increase AWS_ENDPOINTS_MAX_ELEMENTS_EXPR_ARRAY.",
                    (int)length);
                return aws_raise_error(AWS_ERROR_SDKUTILS_ENDPOINTS_UNSUPPORTED_RULESET);
            }

            out_expr->type = AWS_ENDPOINTS_EXPR_ARRAY;
            out_expr->e.array.len = length;

            for (uint16_t i = 0; i < length; ++i) {
                if (s_decode_value_to_ref(engine, cursor, blob, &out_expr->e.array.ptr[i])) {
                    return AWS_OP_ERR;
                }
            }
            break;
        }

        case 7: { /* Object */
            uint16_t length;
            if (!s_read_le16(cursor, &length)) {
                return AWS_OP_ERR;
            }

            out_expr->type = AWS_ENDPOINTS_EXPR_OBJECT;
            if (aws_array_list_init_dynamic(
                    &out_expr->e.object, engine->allocator, length, sizeof(struct aws_endpoints_kv_pair))) {
                return AWS_OP_ERR;
            }

            for (uint16_t i = 0; i < length; ++i) {
                struct aws_byte_cursor key_cur;
                if (s_read_string_ref(cursor, blob, &key_cur)) {
                    return AWS_OP_ERR;
                }

                struct aws_endpoints_kv_pair pair;
                pair.allocator = engine->allocator;
                pair.key = key_cur;

                if (s_decode_value_to_ref(engine, cursor, blob, &pair.expr_ref)) {
                    return AWS_OP_ERR;
                }
            }
            break;
        }

        default:
            AWS_LOGF_ERROR(AWS_LS_SDKUTILS_ENDPOINTS_RESOLVE, "Unknown value tag: %d", (int)tag);
            return AWS_OP_ERR;
    }

    return AWS_OP_SUCCESS;
}

static int s_parse_one_condition(
    struct aws_endpoints_bdd_engine *engine,
    struct aws_byte_cursor *cursor,
    struct aws_byte_cursor blob,
    struct aws_endpoints_condition *cond) {

    uint8_t opcode;
    if (!s_read_u8(cursor, &opcode) || opcode != BDD_OP_CONDITION) {
        return AWS_OP_ERR;
    }

    struct aws_endpoints_expr *expr = s_next_expr(engine, &cond->expr_ref);
    if (expr == NULL) {
        return AWS_OP_ERR;
    }

    if (s_decode_function(engine, cursor, blob, expr)) {
        goto on_error;
    }

    uint8_t has_assign;
    if (!s_read_u8(cursor, &has_assign)) {
        goto on_error;
    }

    if (has_assign) {
        if (s_read_string_ref(cursor, blob, &cond->assign)) {
            goto on_error;
        }

        struct aws_hash_element *element = NULL;
        aws_hash_table_find(&engine->register_map, &cond->assign, &element);
        if (element != NULL) {
            size_t reg_index = (size_t)element->value;
            cond->assign_idx = reg_index;
        } else {
            cond->assign_idx = aws_hash_table_get_entry_count(&engine->register_map) + 1;
            aws_hash_table_put(&engine->register_map, &cond->assign, (void *)cond->assign_idx, NULL);
        }
    }

    return AWS_OP_SUCCESS;

on_error:
    aws_endpoints_expr_clean_up(expr);
    return AWS_OP_ERR;
}

static int s_load_conditions(
    struct aws_endpoints_bdd_engine *engine,
    struct aws_byte_cursor *cursor,
    struct aws_byte_cursor blob,
    struct aws_array_list *out_conditions,
    struct aws_endpoints_condition **out_conditions_array_ptr) {

    uint16_t count;
    if (!s_read_le16(cursor, &count)) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }

    if (count == 0) {
        AWS_LOGF_ERROR(AWS_LS_SDKUTILS_ENDPOINTS_PARSING, "Bytecode must have at least one condition.");
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }

    struct aws_endpoints_condition *conditions =
        aws_mem_calloc(engine->allocator, count, sizeof(struct aws_endpoints_condition));

    for (uint16_t i = 0; i < count; ++i) {
        if (s_parse_one_condition(engine, cursor, blob, &conditions[i])) {
            goto error;
        }
    }

    aws_array_list_init_static_from_initialized(
        out_conditions, conditions, count, sizeof(struct aws_endpoints_condition));

    *out_conditions_array_ptr = conditions;

    return AWS_OP_SUCCESS;

error:
    aws_mem_release(engine->allocator, conditions);
    aws_array_list_deep_clean_up(out_conditions, s_on_condition_array_element_clean_up);
    return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
}

static void s_callback_headers_destroy(void *data) {
    struct aws_array_list *array = data;
    struct aws_allocator *alloc = array->alloc;
    aws_array_list_clean_up(array);
    aws_mem_release(alloc, array);
}

static int s_load_results(
    struct aws_endpoints_bdd_engine *engine,
    struct aws_byte_cursor *cursor,
    struct aws_byte_cursor blob,
    struct aws_array_list *out_results) {

    uint16_t count;
    if (!s_read_le16(cursor, &count)) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }

    if (aws_array_list_init_dynamic(
            out_results, engine->allocator, count + 1, sizeof(struct aws_endpoints_bdd_result))) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }

    /* Insert NoMatchRule as results[0] */
    struct aws_endpoints_bdd_result no_match;
    AWS_ZERO_STRUCT(no_match);
    no_match.type = AWS_ENDPOINTS_RESOLVED_ERROR;

    struct aws_endpoints_expr *expr = s_next_expr(engine, &no_match.data.error.error_expr_ref);
    if (expr == NULL) {
        goto error;
    }
    expr->type = AWS_ENDPOINTS_EXPR_STRING;
    expr->e.string = aws_byte_cursor_from_c_str("No matching rule");

    if (aws_array_list_push_back(out_results, &no_match)) {
        goto error;
    }

    for (uint16_t i = 0; i < count; ++i) {
        uint8_t opcode;
        if (!s_read_u8(cursor, &opcode)) {
            goto error;
        }

        struct aws_endpoints_bdd_result result;
        AWS_ZERO_STRUCT(result);

        if (opcode == BDD_OP_RESULT_ENDPOINT) {
            result.type = AWS_ENDPOINTS_RESOLVED_ENDPOINT;

            if (s_decode_value_to_ref(engine, cursor, blob, &result.data.endpoint.url_expr_ref)) {
                goto error;
            }

            struct aws_byte_cursor props;
            if (s_read_string_ref(cursor, blob, &props)) {
                goto error;
            }

            result.data.endpoint.properties = aws_byte_buf_from_array(props.ptr, props.len);

            uint16_t headers_count;
            if (!s_read_le16(cursor, &headers_count)) {
                goto error;
            }

            /* Most endpoints have no headers. Leave the table zeroed in that case to avoid an allocation per result. */
            if (headers_count > 0) {
                aws_hash_table_init(
                    &result.data.endpoint.headers,
                    engine->allocator,
                    headers_count,
                    aws_hash_string,
                    aws_hash_callback_string_eq,
                    aws_hash_callback_string_destroy,
                    s_callback_headers_destroy);
            }

            for (uint16_t header_i = 0; header_i < headers_count; ++header_i) {
                struct aws_byte_cursor header_name;
                if (s_read_string_ref(cursor, blob, &header_name)) {
                    aws_hash_table_clean_up(&result.data.endpoint.headers);
                    goto error;
                }

                uint16_t value_count;
                if (!s_read_le16(cursor, &value_count)) {
                    aws_hash_table_clean_up(&result.data.endpoint.headers);
                    goto error;
                }

                struct aws_array_list *values = aws_mem_calloc(engine->allocator, 1, sizeof(struct aws_array_list));
                aws_array_list_init_dynamic(values, engine->allocator, value_count, sizeof(uint16_t));
                for (uint16_t value_i = 0; value_i < value_count; ++value_i) {
                    uint16_t expr_ref;
                    if (s_decode_value_to_ref(engine, cursor, blob, &expr_ref)) {
                        aws_hash_table_clean_up(&result.data.endpoint.headers);
                        aws_mem_release(engine->allocator, values);
                        goto error;
                    }
                    aws_array_list_push_back(values, &expr_ref);
                }

                aws_hash_table_put(
                    &result.data.endpoint.headers,
                    aws_string_new_from_cursor(engine->allocator, &header_name),
                    values,
                    NULL);
            }

        } else if (opcode == BDD_OP_RESULT_ERROR) {
            result.type = AWS_ENDPOINTS_RESOLVED_ERROR;

            if (s_decode_value_to_ref(engine, cursor, blob, &result.data.error.error_expr_ref)) {
                goto error;
            }

        } else {
            goto error;
        }

        if (aws_array_list_push_back(out_results, &result)) {
            goto error;
        }
    }

    return AWS_OP_SUCCESS;

error:
    aws_array_list_deep_clean_up(out_results, s_on_results_array_element_clean_up);
    return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
}

static int s_load_nodes(
    struct aws_allocator *allocator,
    struct aws_byte_cursor *cursor,
    int32_t *out_root_ref,
    struct aws_array_list *out_nodes) {

    if (!aws_byte_cursor_read_le_i32(cursor, out_root_ref)) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }

    uint32_t node_count;
    if (!aws_byte_cursor_read_le32(cursor, &node_count)) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }

    if (node_count == 0) {
        AWS_LOGF_ERROR(AWS_LS_SDKUTILS_ENDPOINTS_PARSING, "Bytecode must have at least one node.");
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }

    uint16_t data_length;
    if (!s_read_le16(cursor, &data_length)) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }

    if (cursor->len < data_length) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }

    uint8_t padding = 0;
    if (!s_read_u8(cursor, &padding)) {
        return AWS_OP_ERR;
    }
    aws_byte_cursor_advance(cursor, padding);

    struct aws_byte_cursor data = aws_byte_cursor_advance(cursor, data_length);

    /* 3 int32s per node. 64 bit math, since count comes from bytecode and can overflow 32 bits when multiplied. */
    uint64_t expected_size = (uint64_t)node_count * 12;
    if (data.len != expected_size) {
        return aws_raise_error(AWS_ERROR_INVALID_ARGUMENT);
    }

    /* Nodes can be used in place (zero-copy) only for aligned data on a little-endian host.
     * Alignment is not guaranteed since it depends on both the encoder's padding and the caller's buffer. */
    bool is_aligned = ((uintptr_t)data.ptr % sizeof(int32_t)) == 0; /* node is 3x int32_t */
    if (aws_is_big_endian() || !is_aligned) {
        if (aws_array_list_init_dynamic(out_nodes, allocator, node_count, sizeof(struct aws_endpoints_bdd_node))) {
            return AWS_OP_ERR;
        }
        for (uint32_t i = 0; i < node_count; ++i) {
            struct aws_endpoints_bdd_node node;
            if (!aws_byte_cursor_read_le_i32(&data, &node.condition_index) ||
                !aws_byte_cursor_read_le_i32(&data, &node.high_ref) ||
                !aws_byte_cursor_read_le_i32(&data, &node.low_ref)) {
                aws_array_list_clean_up(out_nodes);
                return AWS_OP_ERR;
            }
            aws_array_list_push_back(out_nodes, &node);
        }

    } else {
        aws_array_list_init_static_from_initialized(
            out_nodes, data.ptr, node_count, sizeof(struct aws_endpoints_bdd_node));
    }

    return AWS_OP_SUCCESS;
}

struct aws_endpoints_bdd_engine *aws_endpoints_bdd_engine_new_from_bytecode(
    struct aws_allocator *allocator,
    struct aws_byte_cursor bytecode,
    struct aws_partitions_config *partitions_config) {

    AWS_PRECONDITION(allocator);

    struct aws_endpoints_bdd_engine *engine = aws_mem_acquire(allocator, sizeof(struct aws_endpoints_bdd_engine));
    if (!engine) {
        return NULL;
    }

    /* Expr array makes up almost all of the engine and is mostly unused, so exprs are zeroed as they are loaded. */
    memset(engine, 0, offsetof(struct aws_endpoints_bdd_engine, expr_ptr));

    engine->allocator = allocator;
    aws_ref_count_init(&engine->ref_count, engine, s_endpoints_bdd_engine_destroy);
    engine->partitions_config = aws_partitions_config_acquire(partitions_config);

    if (s_validate_magic_number(&bytecode)) {
        AWS_LOGF_ERROR(AWS_LS_SDKUTILS_ENDPOINTS_RESOLVE, "Failed to validate magic number");
        goto error;
    }

    if (aws_hash_table_init(
            &engine->register_map,
            allocator,
            AWS_BDD_MAX_REGS,
            aws_hash_byte_cursor_ptr,
            aws_endpoints_byte_cursor_eq,
            NULL,
            NULL)) {
        AWS_LOGF_ERROR(AWS_LS_SDKUTILS_ENDPOINTS_RESOLVE, "Failed to create reg map");
        goto error;
    }

    if (s_load_string_table(&bytecode, &engine->string_blob)) {
        AWS_LOGF_ERROR(AWS_LS_SDKUTILS_ENDPOINTS_RESOLVE, "Failed to load string table");
        goto error;
    }

    struct aws_byte_cursor version_cur;
    if (s_read_string_ref(&bytecode, engine->string_blob, &version_cur)) {
        goto error;
    }
    engine->version = version_cur;

    if (s_load_parameters(allocator, engine, &bytecode)) {
        AWS_LOGF_ERROR(AWS_LS_SDKUTILS_ENDPOINTS_RESOLVE, "Failed to load parameters");
        goto error;
    }

    if (s_load_conditions(engine, &bytecode, engine->string_blob, &engine->conditions, &engine->conditions_array_ptr)) {
        AWS_LOGF_ERROR(AWS_LS_SDKUTILS_ENDPOINTS_RESOLVE, "Failed to load conditions");
        goto error;
    }

    if (aws_hash_table_get_entry_count(&engine->register_map) > AWS_BDD_MAX_REGS) {
        AWS_LOGF_ERROR(
            AWS_LS_SDKUTILS_ENDPOINTS_PARSING, "Too many unique variables in ruleset. Increase AWS_BDD_MAX_REGS.");
        aws_raise_error(AWS_ERROR_SDKUTILS_ENDPOINTS_UNSUPPORTED_RULESET);
        goto error;
    }

    if (s_load_results(engine, &bytecode, engine->string_blob, &engine->results)) {
        AWS_LOGF_ERROR(AWS_LS_SDKUTILS_ENDPOINTS_RESOLVE, "Failed to load results");
        goto error;
    }

    if (s_load_nodes(allocator, &bytecode, &engine->root_ref, &engine->nodes)) {
        AWS_LOGF_ERROR(AWS_LS_SDKUTILS_ENDPOINTS_RESOLVE, "Failed to load nodes");
        goto error;
    }

    AWS_LOGF_DEBUG(
        AWS_LS_SDKUTILS_ENDPOINTS_RESOLVE,
        "BDD engine loaded: %d params, %d conditions, %d results, %d nodes",
        (int)aws_array_list_length(&engine->parameters),
        (int)aws_array_list_length(&engine->conditions),
        (int)aws_array_list_length(&engine->results),
        (int)aws_array_list_length(&engine->nodes));

    return engine;

error:
    s_endpoints_bdd_engine_destroy(engine);
    return NULL;
}

static void s_endpoints_bdd_engine_destroy(void *data) {
    if (data == NULL) {
        return;
    }

    struct aws_endpoints_bdd_engine *engine = data;

    if (engine->partitions_config) {
        aws_partitions_config_release(engine->partitions_config);
    }

    aws_mem_release(engine->allocator, engine->parameters_array_ptr);
    aws_hash_table_clean_up(&engine->register_map);
    aws_mem_release(engine->allocator, engine->conditions_array_ptr);
    aws_array_list_deep_clean_up(&engine->results, s_on_results_array_element_clean_up);
    aws_array_list_clean_up(&engine->results);
    aws_array_list_clean_up(&engine->nodes);

    aws_mem_release(engine->allocator, engine);
}

struct aws_endpoints_bdd_engine *aws_endpoints_bdd_engine_acquire(struct aws_endpoints_bdd_engine *engine) {
    AWS_PRECONDITION(engine);
    if (engine) {
        aws_ref_count_acquire(&engine->ref_count);
    }
    return engine;
}

struct aws_endpoints_bdd_engine *aws_endpoints_bdd_engine_release(struct aws_endpoints_bdd_engine *engine) {
    if (engine) {
        aws_ref_count_release(&engine->ref_count);
    }
    return NULL;
}

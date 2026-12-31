/**
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0.
 */

#include <aws/common/byte_buf.h>
#include <aws/common/clock.h>
#include <aws/common/error.h>
#include <aws/sdkutils/endpoints_bdd_engine.h>
#include <aws/sdkutils/endpoints_rule_engine.h>
#include <aws/sdkutils/partitions.h>

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#define BENCH_REPS 100000

/* A benchmark that keeps going after a failure reports meaningless numbers, so bail out on any error. */
static void s_check(bool success, const char *what) {
    if (!success) {
        fprintf(stderr, "%s failed: %s\n", what, aws_error_debug_str(aws_last_error()));
        exit(EXIT_FAILURE);
    }
}

static uint64_t s_now_ns(void) {
    uint64_t now = 0;
    s_check(aws_high_res_clock_get_ticks(&now) == AWS_OP_SUCCESS, "reading clock");
    return now;
}

static void s_bench_create(
    struct aws_allocator *allocator,
    struct aws_byte_cursor bytecode,
    struct aws_partitions_config *partitions) {

    uint64_t total_ns = 0;
    for (size_t i = 0; i < BENCH_REPS; ++i) {
        uint64_t begin_ns = s_now_ns();
        struct aws_endpoints_bdd_engine *engine =
            aws_endpoints_bdd_engine_new_from_bytecode(allocator, bytecode, partitions);
        total_ns += s_now_ns() - begin_ns;

        s_check(engine != NULL, "creating engine");
        aws_endpoints_bdd_engine_release(engine);
    }

    fprintf(stdout, "create: avg %" PRIu64 " ns\n", total_ns / BENCH_REPS);
}

/* Unset params are not added to the context, unlike params that are explicitly false. */
enum bench_bool {
    BENCH_UNSET = 0,
    BENCH_FALSE,
    BENCH_TRUE,
};

struct resolve_case {
    const char *name;
    const char *region;
    const char *bucket;
    enum bench_bool accelerate;
    enum bench_bool force_path_style;
    enum bench_bool use_dual_stack;
    enum bench_bool use_fips;
    enum bench_bool use_s3_express_control_endpoint;
    const char *expected_url;
};

static const struct resolve_case s_s3_cases[] = {
    {
        .name = "s3 virtual host",
        .region = "us-west-2",
        .bucket = "bucket-name",
        .accelerate = BENCH_FALSE,
        .force_path_style = BENCH_FALSE,
        .use_dual_stack = BENCH_FALSE,
        .use_fips = BENCH_FALSE,
        .expected_url = "https://bucket-name.s3.us-west-2.amazonaws.com",
    },
    {
        .name = "s3 path style",
        .region = "us-west-2",
        .bucket = "bucket-name",
        .accelerate = BENCH_FALSE,
        .force_path_style = BENCH_TRUE,
        .use_dual_stack = BENCH_FALSE,
        .use_fips = BENCH_FALSE,
        .expected_url = "https://s3.us-west-2.amazonaws.com/bucket-name",
    },
    {
        .name = "s3 express data plane, short zone name",
        .region = "us-east-1",
        .bucket = "mybucket--abcd-ab1--x-s3",
        .accelerate = BENCH_FALSE,
        .use_dual_stack = BENCH_FALSE,
        .use_fips = BENCH_FALSE,
        .use_s3_express_control_endpoint = BENCH_FALSE,
        .expected_url = "https://mybucket--abcd-ab1--x-s3.s3express-abcd-ab1.us-east-1.amazonaws.com",
    },
    {
        .name = "s3 access point arn",
        .region = "us-west-2",
        .bucket = "arn:aws:s3:us-west-2:123456789012:accesspoint:myendpoint",
        .accelerate = BENCH_FALSE,
        .force_path_style = BENCH_FALSE,
        .use_dual_stack = BENCH_FALSE,
        .use_fips = BENCH_FALSE,
        .expected_url = "https://myendpoint-123456789012.s3-accesspoint.us-west-2.amazonaws.com",
    },
    {
        .name = "s3 outposts",
        .region = "us-west-2",
        .bucket = "arn:aws:s3-outposts:us-west-2:123456789012:outpost/op-01234567890123456/accesspoint/reports",
        .accelerate = BENCH_FALSE,
        .use_dual_stack = BENCH_FALSE,
        .use_fips = BENCH_FALSE,
        .expected_url = "https://reports-123456789012.op-01234567890123456.s3-outposts.us-west-2.amazonaws.com",
    },
};

static void s_add_string(
    struct aws_allocator *allocator,
    struct aws_endpoints_request_context *context,
    const char *name,
    const char *value) {
    s_check(
        aws_endpoints_request_context_add_string(
            allocator, context, aws_byte_cursor_from_c_str(name), aws_byte_cursor_from_c_str(value)) == AWS_OP_SUCCESS,
        "adding string context param");
}

static void s_add_bool(
    struct aws_allocator *allocator,
    struct aws_endpoints_request_context *context,
    const char *name,
    enum bench_bool value) {
    if (value == BENCH_UNSET) {
        return;
    }
    s_check(
        aws_endpoints_request_context_add_boolean(
            allocator, context, aws_byte_cursor_from_c_str(name), value == BENCH_TRUE) == AWS_OP_SUCCESS,
        "adding boolean context param");
}

static struct aws_endpoints_request_context *s_context_new(
    struct aws_allocator *allocator,
    const struct resolve_case *test_case) {
    struct aws_endpoints_request_context *context = aws_endpoints_request_context_new(allocator);
    s_check(context != NULL, "creating request context");

    s_add_string(allocator, context, "Region", test_case->region);
    s_add_string(allocator, context, "Bucket", test_case->bucket);
    s_add_bool(allocator, context, "Accelerate", test_case->accelerate);
    s_add_bool(allocator, context, "ForcePathStyle", test_case->force_path_style);
    s_add_bool(allocator, context, "UseDualStack", test_case->use_dual_stack);
    s_add_bool(allocator, context, "UseFIPS", test_case->use_fips);
    s_add_bool(allocator, context, "UseS3ExpressControlEndpoint", test_case->use_s3_express_control_endpoint);
    return context;
}

static void s_check_url(const struct resolve_case *test_case, const struct aws_endpoints_resolved_endpoint *resolved) {
    struct aws_byte_cursor url;
    s_check(aws_endpoints_resolved_endpoint_get_url(resolved, &url) == AWS_OP_SUCCESS, "getting resolved url");
    if (!aws_byte_cursor_eq_c_str(&url, test_case->expected_url)) {
        fprintf(
            stderr,
            "%s: expected %s, got " PRInSTR "\n",
            test_case->name,
            test_case->expected_url,
            AWS_BYTE_CURSOR_PRI(url));
        exit(EXIT_FAILURE);
    }
}

/* Only times resolve itself. Engine and request context are created once and reused. */
static void s_bench_resolve(
    struct aws_allocator *allocator,
    struct aws_endpoints_bdd_engine *engine,
    const struct resolve_case *test_case) {

    struct aws_endpoints_request_context *context = s_context_new(allocator, test_case);

    uint64_t total_ns = 0;
    for (size_t i = 0; i < BENCH_REPS; ++i) {
        struct aws_endpoints_resolved_endpoint *resolved = NULL;

        uint64_t begin_ns = s_now_ns();
        int result = aws_endpoints_bdd_engine_resolve(engine, context, &resolved);
        total_ns += s_now_ns() - begin_ns;

        s_check(result == AWS_OP_SUCCESS, "resolving endpoint");
        s_check_url(test_case, resolved);
        aws_endpoints_resolved_endpoint_release(resolved);
    }

    fprintf(stdout, "resolve (%s): avg %" PRIu64 " ns\n", test_case->name, total_ns / BENCH_REPS);

    aws_endpoints_request_context_release(context);
}

/* Cost of the very first resolve: create engine, build request context and resolve. */
static void s_bench_create_and_resolve(
    struct aws_allocator *allocator,
    struct aws_byte_cursor bytecode,
    struct aws_partitions_config *partitions,
    const struct resolve_case *test_case) {

    uint64_t total_ns = 0;
    for (size_t i = 0; i < BENCH_REPS; ++i) {
        struct aws_endpoints_resolved_endpoint *resolved = NULL;

        uint64_t begin_ns = s_now_ns();
        struct aws_endpoints_bdd_engine *engine =
            aws_endpoints_bdd_engine_new_from_bytecode(allocator, bytecode, partitions);
        s_check(engine != NULL, "creating engine");
        struct aws_endpoints_request_context *context = s_context_new(allocator, test_case);
        int result = aws_endpoints_bdd_engine_resolve(engine, context, &resolved);
        total_ns += s_now_ns() - begin_ns;

        s_check(result == AWS_OP_SUCCESS, "resolving endpoint");
        s_check_url(test_case, resolved);
        aws_endpoints_resolved_endpoint_release(resolved);
        aws_endpoints_request_context_release(context);
        aws_endpoints_bdd_engine_release(engine);
    }

    fprintf(stdout, "create and resolve (%s): avg %" PRIu64 " ns\n", test_case->name, total_ns / BENCH_REPS);
}

int main(void) {
    struct aws_allocator *allocator = aws_default_allocator();
    aws_sdkutils_library_init(allocator);

    /* Data files are copied next to the executable by the build; run from that directory. */
    struct aws_byte_buf bytecode;
    s_check(
        aws_byte_buf_init_from_file(&bytecode, allocator, "endpoint-bdd-encoded.bin") == AWS_OP_SUCCESS,
        "reading endpoint-bdd-encoded.bin");

    struct aws_byte_buf partitions_buf;
    s_check(
        aws_byte_buf_init_from_file(&partitions_buf, allocator, "partitions.json") == AWS_OP_SUCCESS,
        "reading partitions.json");

    struct aws_partitions_config *partitions =
        aws_partitions_config_new_from_string(allocator, aws_byte_cursor_from_buf(&partitions_buf));
    s_check(partitions != NULL, "parsing partitions.json");

    s_bench_create(allocator, aws_byte_cursor_from_buf(&bytecode), partitions);
    s_bench_create_and_resolve(allocator, aws_byte_cursor_from_buf(&bytecode), partitions, &s_s3_cases[0]);

    struct aws_endpoints_bdd_engine *engine =
        aws_endpoints_bdd_engine_new_from_bytecode(allocator, aws_byte_cursor_from_buf(&bytecode), partitions);
    s_check(engine != NULL, "creating engine");

    for (size_t i = 0; i < AWS_ARRAY_SIZE(s_s3_cases); ++i) {
        s_bench_resolve(allocator, engine, &s_s3_cases[i]);
    }

    aws_endpoints_bdd_engine_release(engine);
    aws_partitions_config_release(partitions);
    aws_byte_buf_clean_up(&partitions_buf);
    aws_byte_buf_clean_up(&bytecode);

    aws_sdkutils_library_clean_up();

    return EXIT_SUCCESS;
}

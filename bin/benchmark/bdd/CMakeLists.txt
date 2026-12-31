# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0.

set(BENCHMARK_NAME bdd-benchmark)
set(BENCHMARK_RESOURCES ${PROJECT_SOURCE_DIR}/tests/resources)

add_executable(${BENCHMARK_NAME} main.c)
aws_set_common_properties(${BENCHMARK_NAME})
target_link_libraries(${BENCHMARK_NAME} PRIVATE aws-c-sdkutils)

# Share data with the tests, so that it stays in sync with the bytecode format.
add_custom_command(TARGET ${BENCHMARK_NAME} POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy
        ${BENCHMARK_RESOURCES}/bdd/endpoint-bdd-encoded.bin
        ${BENCHMARK_RESOURCES}/partitions.json
        $<TARGET_FILE_DIR:${BENCHMARK_NAME}>
)

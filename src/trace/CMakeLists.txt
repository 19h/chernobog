# Reads execution recordings. The library needs no IDA SDK and can also be built on its own:
#
# cmake -S src/trace -B build-trace && cmake --build build-trace && ctest --test-dir build-trace
cmake_minimum_required(VERSION 3.27)
project(chernobog_trace LANGUAGES C CXX)

if(PROJECT_IS_TOP_LEVEL)
    if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
        set(CMAKE_BUILD_TYPE
            Release
            CACHE STRING "Choose the type of build." FORCE)
    endif()
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    include(CTest)
endif()
# Not a newer one that the compiler prefers: text in UTF-8 has another type there.
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# The MSVC runtime provides threads. When cross-compiling, a probe could find those of the host.
set(_trace_threads "")
if(NOT WIN32)
    find_package(Threads REQUIRED)
    set(_trace_threads Threads::Threads)
endif()
get_filename_component(_trace_root "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)

# Only the sources of the decoder are used; rxt/zstd_decoder.c includes them. Other parts of the
# archive are symbolic links, which not every Windows account may create.
set(CHERNOBOG_ZSTD_SOURCE_DIR
    ""
    CACHE PATH "Sources of zstd 1.5.7; downloaded when empty")
set(_trace_zstd "${CHERNOBOG_ZSTD_SOURCE_DIR}")
if(NOT _trace_zstd)
    set(_trace_zstd "${CMAKE_CURRENT_BINARY_DIR}/zstd-1.5.7")
    if(NOT EXISTS "${_trace_zstd}/lib/zstd.h")
        file(
            DOWNLOAD https://github.com/facebook/zstd/releases/download/v1.5.7/zstd-1.5.7.tar.gz
            "${_trace_zstd}.tar.gz"
            EXPECTED_HASH SHA256=eb33e51f49a15e023950cd7825ca74a4a2b43db8354825ac24fc1b7ee09e6fa3
            TLS_VERIFY ON)
        file(
            ARCHIVE_EXTRACT
            INPUT
            "${_trace_zstd}.tar.gz"
            DESTINATION
            "${CMAKE_CURRENT_BINARY_DIR}"
            PATTERNS
            "zstd-1.5.7/lib/*")
    endif()
endif()

add_library(chernobog_trace_zstd OBJECT rxt/zstd_decoder.c)
target_include_directories(chernobog_trace_zstd SYSTEM PRIVATE "${_trace_zstd}/lib")
set_target_properties(chernobog_trace_zstd PROPERTIES C_VISIBILITY_PRESET hidden)

# Lists what is in the cache of derived data.
set(CHERNOBOG_SQLITE_SOURCE_DIR
    ""
    CACHE PATH "Amalgamation of SQLite 3.55.0; downloaded when empty")
set(_trace_sqlite "${CHERNOBOG_SQLITE_SOURCE_DIR}")
if(NOT _trace_sqlite)
    set(_trace_sqlite "${CMAKE_CURRENT_BINARY_DIR}/sqlite-amalgamation-3550000")
    if(NOT EXISTS "${_trace_sqlite}/sqlite3.h")
        file(
            DOWNLOAD https://sqlite.org/2026/sqlite-amalgamation-3550000.zip "${_trace_sqlite}.zip"
            EXPECTED_HASH SHA3_256=d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214
            TLS_VERIFY ON)
        file(ARCHIVE_EXTRACT INPUT "${_trace_sqlite}.zip" DESTINATION "${CMAKE_CURRENT_BINARY_DIR}")
    endif()
endif()

# IDA and Python can have other copies in the same process, so that the names of this one must not
# leave the plugin.
add_library(chernobog_trace_sqlite OBJECT "${_trace_sqlite}/sqlite3.c")
set_target_properties(chernobog_trace_sqlite PROPERTIES C_VISIBILITY_PRESET hidden)
target_compile_definitions(
    chernobog_trace_sqlite
    PRIVATE SQLITE_DEFAULT_FILE_PERMISSIONS=0600
            SQLITE_DEFAULT_MEMSTATUS=0
            SQLITE_DQS=0
            SQLITE_OMIT_DEPRECATED
            SQLITE_OMIT_LOAD_EXTENSION
            SQLITE_OMIT_SHARED_CACHE
            SQLITE_THREADSAFE=2)
if(NOT MSVC)
    # It is not our code.
    target_compile_options(chernobog_trace_sqlite PRIVATE -w)
endif()

add_library(
    chernobog_trace_core STATIC
    accesses.cpp
    alignment.cpp
    allocation_calls.cpp
    allocation_report.cpp
    allocation_request.cpp
    allocations.cpp
    allocators.cpp
    baseline.cpp
    baseline_check.cpp
    bookmark_request.cpp
    bytes.cpp
    cache.cpp
    call_entries.cpp
    call_marks.cpp
    call_request.cpp
    call_values.cpp
    call_walk.cpp
    calls.cpp
    claim_checks.cpp
    claim_report.cpp
    claim_request.cpp
    claims.cpp
    code_report.cpp
    code_request.cpp
    code_source.cpp
    code_versions.cpp
    colors.cpp
    common_images.cpp
    common_places.cpp
    compared_texts.cpp
    compared_values.cpp
    comparison.cpp
    comparison_report.cpp
    comparison_request.cpp
    comparison_value_report.cpp
    comparisons.cpp
    consensus.cpp
    context_ranges.cpp
    conventions.cpp
    coverage.cpp
    coverage_request.cpp
    database.cpp
    effects.cpp
    file.cpp
    happenings.cpp
    history.cpp
    identity.cpp
    invocation_report.cpp
    invocations.cpp
    json.cpp
    kinds.cpp
    ledger.cpp
    mapping.cpp
    memory_search.cpp
    memory_uses.cpp
    memory_walk.cpp
    note_differences.cpp
    note_facts.cpp
    note_request.cpp
    note_sites.cpp
    note_text.cpp
    notes.cpp
    observation.cpp
    options.cpp
    overlay.cpp
    overlay_request.cpp
    place_counts.cpp
    priorities.cpp
    priority_request.cpp
    program_code.cpp
    program_report.cpp
    progress.cpp
    query.cpp
    register_part.cpp
    report.cpp
    report_parts.cpp
    request_parts.cpp
    requests.cpp
    session.cpp
    sha256.cpp
    state.cpp
    state_report.cpp
    state_request.cpp
    statements.cpp
    store.cpp
    strands.cpp
    summary.cpp
    terms.cpp
    text_finder.cpp
    text_report.cpp
    text_request.cpp
    text_rules.cpp
    text_uses.cpp
    texts.cpp
    translations.cpp
    used_pages.cpp
    value.cpp
    value_mapper.cpp
    value_place.cpp
    value_report.cpp
    value_request.cpp
    value_sets.cpp
    value_text.cpp
    values.cpp
    workspace.cpp
    import/importer.cpp
    import/machine_text.cpp
    import/memory_trace.cpp
    import/user_text.cpp
    rxt/chunk.cpp
    rxt/column.cpp
    rxt/config.cpp
    rxt/contents.cpp
    rxt/flow.cpp
    rxt/form.cpp
    rxt/index.cpp
    rxt/page.cpp
    rxt/recording.cpp
    rxt/replay.cpp
    rxt/rule.cpp
    rxt/shadow.cpp
    rxt/spans.cpp
    rxt/system.cpp
    rxt/transcript.cpp
    rxt/writer.cpp
    $<TARGET_OBJECTS:chernobog_trace_sqlite>
    $<TARGET_OBJECTS:chernobog_trace_zstd>)
add_library(chernobog::trace ALIAS chernobog_trace_core)
target_include_directories(chernobog_trace_core PUBLIC "${_trace_root}/src")
target_include_directories(chernobog_trace_core SYSTEM PRIVATE "${_trace_sqlite}")
target_compile_features(chernobog_trace_core PUBLIC cxx_std_17)
target_link_libraries(chernobog_trace_core PUBLIC ${_trace_threads})
# It becomes a part of the plugin, too.
set_target_properties(chernobog_trace_core PROPERTIES CXX_VISIBILITY_PRESET hidden
                                                      VISIBILITY_INLINES_HIDDEN ON)
if(MSVC)
    target_compile_options(chernobog_trace_core PRIVATE /W4 /fp:precise)
else()
    # Rules round after each operation. A compiler must not fuse them.
    target_compile_options(chernobog_trace_core PRIVATE -Wall -Wextra -Wpedantic -Wshadow
                                                        -ffp-contract=off)
endif()

add_executable(chernobog_trace_cli cli/arguments.cpp cli/main.cpp cli/output.cpp)
set_target_properties(chernobog_trace_cli PROPERTIES OUTPUT_NAME chernobog-trace)
target_link_libraries(chernobog_trace_cli PRIVATE chernobog::trace)
if(MINGW)
    target_link_options(chernobog_trace_cli PRIVATE -municode)
endif()

if(BUILD_TESTING)
    add_executable(chernobog_trace_tests "${_trace_root}/tests/trace_tests.cpp")
    target_link_libraries(chernobog_trace_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_format COMMAND chernobog_trace_tests
                                                 "${_trace_root}/tests/fixtures/trace")
    add_executable(chernobog_trace_query_tests "${_trace_root}/tests/trace_query_tests.cpp")
    target_link_libraries(chernobog_trace_query_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_query COMMAND chernobog_trace_query_tests
                                                "${_trace_root}/tests/fixtures/trace")
    add_executable(chernobog_trace_history_tests "${_trace_root}/tests/trace_history_tests.cpp")
    target_link_libraries(chernobog_trace_history_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_history COMMAND chernobog_trace_history_tests
                                                  "${_trace_root}/tests/fixtures/trace")
    add_executable(chernobog_trace_state_tests "${_trace_root}/tests/trace_state_tests.cpp")
    target_link_libraries(chernobog_trace_state_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_state COMMAND chernobog_trace_state_tests
                                                "${_trace_root}/tests/fixtures/trace")
    add_executable(chernobog_trace_machine_tests "${_trace_root}/tests/trace_machine_tests.cpp")
    target_link_libraries(chernobog_trace_machine_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_machine COMMAND chernobog_trace_machine_tests
                                                  "${_trace_root}/tests/fixtures/trace")
    add_executable(chernobog_trace_value_tests "${_trace_root}/tests/trace_value_tests.cpp")
    target_link_libraries(chernobog_trace_value_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_value COMMAND chernobog_trace_value_tests
                                                "${_trace_root}/tests/fixtures/trace")
    add_executable(chernobog_trace_note_tests "${_trace_root}/tests/trace_note_tests.cpp")
    target_link_libraries(chernobog_trace_note_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_note COMMAND chernobog_trace_note_tests
                                               "${CMAKE_CURRENT_BINARY_DIR}")
    add_executable(chernobog_trace_flow_tests "${_trace_root}/tests/trace_flow_tests.cpp")
    target_link_libraries(chernobog_trace_flow_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_flow COMMAND chernobog_trace_flow_tests
                                               "${_trace_root}/tests/fixtures/trace")
    add_executable(chernobog_trace_call_tests "${_trace_root}/tests/trace_call_tests.cpp")
    target_link_libraries(chernobog_trace_call_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_call COMMAND chernobog_trace_call_tests)
    add_executable(chernobog_trace_text_tests "${_trace_root}/tests/trace_text_tests.cpp")
    target_link_libraries(chernobog_trace_text_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_text COMMAND chernobog_trace_text_tests)
    add_executable(chernobog_trace_allocation_tests
                   "${_trace_root}/tests/trace_allocation_tests.cpp")
    target_link_libraries(chernobog_trace_allocation_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_allocation COMMAND chernobog_trace_allocation_tests)
    add_executable(chernobog_trace_comparison_tests
                   "${_trace_root}/tests/trace_comparison_tests.cpp")
    target_link_libraries(chernobog_trace_comparison_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_comparison COMMAND chernobog_trace_comparison_tests)
    add_executable(chernobog_trace_compared_value_tests
                   "${_trace_root}/tests/trace_compared_value_tests.cpp")
    target_link_libraries(chernobog_trace_compared_value_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_compared_value COMMAND chernobog_trace_compared_value_tests)
    add_executable(chernobog_trace_comparison_report_tests
                   "${_trace_root}/tests/trace_comparison_report_tests.cpp")
    target_link_libraries(chernobog_trace_comparison_report_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_comparison_report
             COMMAND chernobog_trace_comparison_report_tests "${_trace_root}/tests/fixtures/trace"
                     "${CMAKE_CURRENT_BINARY_DIR}/trace-comparison-report-test")
    add_executable(chernobog_trace_baseline_tests "${_trace_root}/tests/trace_baseline_tests.cpp")
    target_link_libraries(chernobog_trace_baseline_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_baseline COMMAND chernobog_trace_baseline_tests
                                                   "${_trace_root}/tests/fixtures/trace")
    add_executable(chernobog_trace_code_tests "${_trace_root}/tests/trace_code_tests.cpp")
    target_link_libraries(chernobog_trace_code_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_code COMMAND chernobog_trace_code_tests)
    add_executable(chernobog_trace_claim_tests "${_trace_root}/tests/trace_claim_tests.cpp")
    target_link_libraries(chernobog_trace_claim_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_claim COMMAND chernobog_trace_claim_tests
                                                "${_trace_root}/tests/fixtures/trace")
    add_executable(chernobog_trace_claim_report_tests
                   "${_trace_root}/tests/trace_claim_report_tests.cpp")
    target_link_libraries(chernobog_trace_claim_report_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_claim_report
             COMMAND chernobog_trace_claim_report_tests "${_trace_root}/tests/fixtures/trace"
                     "${CMAKE_CURRENT_BINARY_DIR}/trace-claim-report-test")
    add_executable(chernobog_trace_priority_tests "${_trace_root}/tests/trace_priority_tests.cpp")
    target_link_libraries(chernobog_trace_priority_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_priority
             COMMAND chernobog_trace_priority_tests "${_trace_root}/tests/fixtures/trace"
                     "${CMAKE_CURRENT_BINARY_DIR}/trace-priority-test")
    add_executable(chernobog_trace_code_report_tests
                   "${_trace_root}/tests/trace_code_report_tests.cpp")
    target_link_libraries(chernobog_trace_code_report_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_code_report
             COMMAND chernobog_trace_code_report_tests "${_trace_root}/tests/fixtures/trace"
                     "${CMAKE_CURRENT_BINARY_DIR}/trace-code-report-test")
    add_executable(chernobog_trace_mapping_tests "${_trace_root}/tests/trace_mapping_tests.cpp")
    target_link_libraries(chernobog_trace_mapping_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_mapping COMMAND chernobog_trace_mapping_tests
                                                  "${_trace_root}/tests/fixtures/trace")
    add_executable(chernobog_trace_overlay_tests "${_trace_root}/tests/trace_overlay_tests.cpp")
    target_link_libraries(chernobog_trace_overlay_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_overlay COMMAND chernobog_trace_overlay_tests)
    add_executable(chernobog_trace_import_tests "${_trace_root}/tests/trace_import_tests.cpp")
    target_link_libraries(chernobog_trace_import_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_import COMMAND chernobog_trace_import_tests
                                                 "${_trace_root}/tests/fixtures/trace")
    add_executable(chernobog_trace_cache_tests "${_trace_root}/tests/trace_cache_tests.cpp")
    target_link_libraries(chernobog_trace_cache_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_cache
             COMMAND chernobog_trace_cache_tests "${_trace_root}/tests/fixtures/trace"
                     "${CMAKE_CURRENT_BINARY_DIR}/trace-cache-test")
    add_executable(chernobog_trace_call_report_tests
                   "${_trace_root}/tests/trace_call_report_tests.cpp")
    target_link_libraries(chernobog_trace_call_report_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_call_report
             COMMAND chernobog_trace_call_report_tests "${_trace_root}/tests/fixtures/trace"
                     "${CMAKE_CURRENT_BINARY_DIR}/trace-call-report-test")
    add_executable(chernobog_trace_text_report_tests
                   "${_trace_root}/tests/trace_text_report_tests.cpp")
    target_link_libraries(chernobog_trace_text_report_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_text_report
             COMMAND chernobog_trace_text_report_tests "${_trace_root}/tests/fixtures/trace"
                     "${CMAKE_CURRENT_BINARY_DIR}/trace-text-report-test")
    add_executable(chernobog_trace_allocation_report_tests
                   "${_trace_root}/tests/trace_allocation_report_tests.cpp")
    target_link_libraries(chernobog_trace_allocation_report_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_allocation_report
             COMMAND chernobog_trace_allocation_report_tests "${_trace_root}/tests/fixtures/trace"
                     "${CMAKE_CURRENT_BINARY_DIR}/trace-allocation-report-test")
    add_executable(chernobog_trace_session_tests "${_trace_root}/tests/trace_session_tests.cpp")
    target_link_libraries(chernobog_trace_session_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_session
             COMMAND chernobog_trace_session_tests "${_trace_root}/tests/fixtures/trace"
                     "${CMAKE_CURRENT_BINARY_DIR}/trace-session-test")
    add_test(
        NAME chernobog.trace_cli
        COMMAND
            "${CMAKE_COMMAND}" "-DTOOL=$<TARGET_FILE:chernobog_trace_cli>"
            "-DFIXTURES=${_trace_root}/tests/fixtures/trace"
            "-DWORK=${CMAKE_CURRENT_BINARY_DIR}/trace-cli-test" -P
            "${_trace_root}/tests/trace_cli.cmake")
    # Not a test, because it needs long recordings and an idle machine.
    add_executable(chernobog_trace_benchmark "${_trace_root}/tests/trace_benchmark.cpp")
    target_link_libraries(chernobog_trace_benchmark PRIVATE chernobog::trace)
    if(CMAKE_NM AND NOT WIN32)
        add_test(
            NAME chernobog.trace_symbols
            COMMAND
                "${CMAKE_COMMAND}" "-DNM=${CMAKE_NM}"
                "-DOBJECT=$<TARGET_OBJECTS:chernobog_trace_zstd>" -P
                "${_trace_root}/tests/trace_symbols.cmake")
    endif()
endif()

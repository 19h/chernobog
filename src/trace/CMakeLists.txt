# Reads execution recordings. The library needs no IDA SDK and can also be built on its own:
#
#   cmake -S src/trace -B build-trace && cmake --build build-trace && ctest --test-dir build-trace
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
            INPUT "${_trace_zstd}.tar.gz"
            DESTINATION "${CMAKE_CURRENT_BINARY_DIR}"
            PATTERNS "zstd-1.5.7/lib/*")
    endif()
endif()

add_library(chernobog_trace_zstd OBJECT rxt/zstd_decoder.c)
target_include_directories(chernobog_trace_zstd SYSTEM PRIVATE "${_trace_zstd}/lib")
set_target_properties(chernobog_trace_zstd PROPERTIES C_VISIBILITY_PRESET hidden)

add_library(
    chernobog_trace_core STATIC
    bytes.cpp
    contexts.cpp
    coverage.cpp
    effects.cpp
    file.cpp
    progress.cpp
    query.cpp
    report.cpp
    sha256.cpp
    store.cpp
    value.cpp
    import/importer.cpp
    import/machine_text.cpp
    import/memory_trace.cpp
    import/user_text.cpp
    rxt/chunk.cpp
    rxt/column.cpp
    rxt/config.cpp
    rxt/form.cpp
    rxt/index.cpp
    rxt/page.cpp
    rxt/recording.cpp
    rxt/replay.cpp
    rxt/rule.cpp
    rxt/shadow.cpp
    rxt/transcript.cpp
    rxt/writer.cpp
    $<TARGET_OBJECTS:chernobog_trace_zstd>)
add_library(chernobog::trace ALIAS chernobog_trace_core)
target_include_directories(chernobog_trace_core PUBLIC "${_trace_root}/src")
target_compile_features(chernobog_trace_core PUBLIC cxx_std_17)
target_link_libraries(chernobog_trace_core PUBLIC ${_trace_threads})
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
    add_test(NAME chernobog.trace_format
             COMMAND chernobog_trace_tests "${_trace_root}/tests/fixtures/trace")
    add_executable(chernobog_trace_query_tests "${_trace_root}/tests/trace_query_tests.cpp")
    target_link_libraries(chernobog_trace_query_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_query
             COMMAND chernobog_trace_query_tests "${_trace_root}/tests/fixtures/trace")
    add_executable(chernobog_trace_import_tests "${_trace_root}/tests/trace_import_tests.cpp")
    target_link_libraries(chernobog_trace_import_tests PRIVATE chernobog::trace)
    add_test(NAME chernobog.trace_import
             COMMAND chernobog_trace_import_tests "${_trace_root}/tests/fixtures/trace")
    add_test(
        NAME chernobog.trace_cli
        COMMAND
            "${CMAKE_COMMAND}" "-DTOOL=$<TARGET_FILE:chernobog_trace_cli>"
            "-DFIXTURES=${_trace_root}/tests/fixtures/trace"
            "-DWORK=${CMAKE_CURRENT_BINARY_DIR}/trace-cli-test" -P
            "${_trace_root}/tests/trace_cli.cmake")
    if(CMAKE_NM AND NOT WIN32)
        add_test(
            NAME chernobog.trace_symbols
            COMMAND
                "${CMAKE_COMMAND}" "-DNM=${CMAKE_NM}"
                "-DOBJECT=$<TARGET_OBJECTS:chernobog_trace_zstd>" -P
                "${_trace_root}/tests/trace_symbols.cmake")
    endif()
endif()

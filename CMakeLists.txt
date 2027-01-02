cmake_minimum_required(VERSION 3.27)

if(POLICY CMP0091)
    cmake_policy(SET CMP0091 NEW)
endif()

# CMake initializes compiler deployment flags during project(). Set the default beforehand so
# bundled dependencies and the plugin use one minimum. Z3 4.16's C++20 formatting path requires
# Apple floating-point to_chars, available from macOS 13.3; the IDA 9.x arm64 SDK library has a
# lower 12.0 floor and is therefore compatible. Explicit caller values win.
if(CMAKE_HOST_SYSTEM_NAME STREQUAL "Darwin" AND (NOT DEFINED CMAKE_OSX_DEPLOYMENT_TARGET
                                                 OR CMAKE_OSX_DEPLOYMENT_TARGET STREQUAL ""))
    set(CMAKE_OSX_DEPLOYMENT_TARGET
        "13.3"
        CACHE STRING "Minimum supported macOS version" FORCE)
endif()

project(chernobog LANGUAGES C CXX)

if(MSVC AND (NOT DEFINED CMAKE_MSVC_RUNTIME_LIBRARY OR CMAKE_MSVC_RUNTIME_LIBRARY STREQUAL ""))
    set(CMAKE_MSVC_RUNTIME_LIBRARY
        "MultiThreaded$<$<CONFIG:Debug>:Debug>"
        CACHE STRING "MSVC runtime library" FORCE)
endif()

include(FetchContent)

# Find IDA SDK. This project targets one public ABI; an existing build cache must not silently
# retain the former 9.2/9.3 selector.
set(IDASDK_VER
    "94"
    CACHE STRING "Required IDA SDK major/minor" FORCE)
set(IDASDK $ENV{IDASDK})
message("${PROJECT_NAME}")
message("Using IDA SDK dir: ${IDASDK}")
message("-------------------")

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE
        Release
        CACHE STRING "Choose the type of build." FORCE)
endif()
set(CMAKE_SKIP_RPATH TRUE)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# ============================================================================
# Z3 Theorem Prover Integration
# ============================================================================

set(FETCHCONTENT_UPDATES_DISCONNECTED
    ON
    CACHE BOOL "Do not re-check FetchContent remotes on every build" FORCE)

message(STATUS "Building bundled Z3 from source")

FetchContent_Declare(
    z3
    GIT_REPOSITORY https://github.com/Z3Prover/z3.git
    GIT_TAG z3-4.16.0)

set(Z3_BUILD_LIBZ3_SHARED
    OFF
    CACHE BOOL "Build static Z3" FORCE)
set(Z3_BUILD_LIBZ3_MSVC_STATIC
    ON
    CACHE BOOL "Use static MSVC runtime for Z3" FORCE)
set(Z3_BUILD_EXECUTABLE
    OFF
    CACHE BOOL "Skip Z3 executable" FORCE)
set(Z3_BUILD_TEST_EXECUTABLES
    OFF
    CACHE BOOL "Skip Z3 tests" FORCE)
set(Z3_ENABLE_EXAMPLE_TARGETS
    OFF
    CACHE BOOL "Skip Z3 examples" FORCE)
set(Z3_BUILD_DOCUMENTATION
    OFF
    CACHE BOOL "Skip Z3 docs" FORCE)
set(WARNINGS_AS_ERRORS
    "OFF"
    CACHE STRING "Disable Z3 warnings as errors" FORCE)

FetchContent_MakeAvailable(z3)

if(NOT TARGET libz3)
    message(FATAL_ERROR "Expected Z3 target 'libz3' was not created")
endif()

if(TARGET libz3 AND MSVC)
    target_compile_options(libz3 PRIVATE $<$<CONFIG:Release>:/O2>)
elseif(TARGET libz3 AND CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(libz3 PRIVATE $<$<CONFIG:Release>:-O3>)
endif()

set(CHERNOBOG_Z3_INCLUDE_DIRS "${z3_SOURCE_DIR}/src/api" "${z3_SOURCE_DIR}/src/api/c++")

# ============================================================================
# rax exploratory emulator (pinned Rust staticlib, no runtime DLL/dylib/so)
# ============================================================================

if(WIN32)
    # std::thread is provided by the MSVC runtime.  CMake's cross-compiling Threads probe can
    # otherwise accept a host libpthreads and leak "-lpthreads" into an lld-link command.
    set(_chernobog_thread_libraries "")
else()
    find_package(Threads REQUIRED)
    set(_chernobog_thread_libraries Threads::Threads)
endif()

# The gitlink and this configure-time check jointly pin the embedded source. A missing or
# differently checked-out submodule fails configuration instead of fetching or borrowing a checkout
# from another repository.
set(CHERNOBOG_RAX_GIT_REVISION "c717f9b8c93b9e992bc9b1069ced0d85a72de2fc")
set(_chernobog_rax_root "${CMAKE_CURRENT_SOURCE_DIR}/vendor/rax")
if(NOT EXISTS "${_chernobog_rax_root}/capi/include/rax.h"
   OR NOT EXISTS "${_chernobog_rax_root}/capi/Cargo.toml")
    message(FATAL_ERROR "The pinned rax submodule is not initialized. Run: "
                        "git submodule update --init --recursive vendor/rax")
endif()

find_package(Git REQUIRED)
execute_process(
    COMMAND "${GIT_EXECUTABLE}" -C "${_chernobog_rax_root}" rev-parse HEAD
    RESULT_VARIABLE _chernobog_rax_git_result
    OUTPUT_VARIABLE _chernobog_rax_git_head
    ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)
if(NOT _chernobog_rax_git_result EQUAL 0)
    message(FATAL_ERROR "Unable to determine the vendor/rax submodule revision")
endif()
if(NOT _chernobog_rax_git_head STREQUAL CHERNOBOG_RAX_GIT_REVISION)
    message(
        FATAL_ERROR "vendor/rax is at ${_chernobog_rax_git_head}; expected pinned revision "
                    "${CHERNOBOG_RAX_GIT_REVISION}. Run: git submodule update --init " "vendor/rax")
endif()
execute_process(
    COMMAND "${GIT_EXECUTABLE}" -C "${_chernobog_rax_root}" status --porcelain --untracked-files=all
    RESULT_VARIABLE _chernobog_rax_status_result
    OUTPUT_VARIABLE _chernobog_rax_status
    ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)
if(NOT _chernobog_rax_status_result EQUAL 0)
    message(FATAL_ERROR "Unable to inspect the vendor/rax worktree")
endif()
if(NOT _chernobog_rax_status STREQUAL "")
    message(
        FATAL_ERROR
            "vendor/rax contains uncommitted or untracked files; embedded-source "
            "provenance would not match ${CHERNOBOG_RAX_GIT_REVISION}:\n"
            "${_chernobog_rax_status}")
endif()
set(_chernobog_rax_source_provenance "submodule:vendor/rax@${_chernobog_rax_git_head}")

include(cmake/Cobra.cmake)

add_library(
    chernobog_mba_smt_core STATIC
    src/deobf/analysis/mba_smt.cpp
    src/deobf/analysis/mba_smt_semantics.cpp
    src/deobf/analysis/mba_smt_invariants.cpp
    src/deobf/analysis/mba_smt_synthesis.cpp
    src/deobf/analysis/mba_smt_algebra.cpp
    src/deobf/analysis/mba_smt_word_view.cpp
    src/deobf/analysis/mba_smt_masks.cpp
    src/deobf/analysis/mba_smt_context.cpp)
target_include_directories(chernobog_mba_smt_core PUBLIC "${PROJECT_SOURCE_DIR}/src")
target_include_directories(chernobog_mba_smt_core SYSTEM PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
target_link_libraries(
    chernobog_mba_smt_core
    PRIVATE libz3
    PUBLIC chernobog_mba_cobra)
target_compile_features(chernobog_mba_smt_core PRIVATE cxx_std_17)

if(EXISTS "${_chernobog_rax_root}/capi/include/rax.h")
    set(_chernobog_rax_capi "${_chernobog_rax_root}/capi")
elseif(EXISTS "${_chernobog_rax_root}/include/rax.h")
    set(_chernobog_rax_capi "${_chernobog_rax_root}")
    get_filename_component(_chernobog_rax_root "${_chernobog_rax_capi}/.." ABSOLUTE)
else()
    message(FATAL_ERROR "rax.h was not found under '${_chernobog_rax_root}/capi/include' "
                        "or '${_chernobog_rax_root}/include'")
endif()
if(NOT EXISTS "${_chernobog_rax_capi}/Cargo.toml")
    message(FATAL_ERROR "rax C API Cargo.toml is missing: ${_chernobog_rax_capi}")
endif()

find_program(CHERNOBOG_CARGO_EXECUTABLE cargo REQUIRED)

string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" _chernobog_target_processor)
if(APPLE)
    set(_chernobog_apple_arches ${CMAKE_OSX_ARCHITECTURES})
    list(LENGTH _chernobog_apple_arches _chernobog_apple_arch_count)
    if(_chernobog_apple_arch_count GREATER 1)
        message(FATAL_ERROR "Embedded rax requires one architecture per build; configure "
                            "separate arm64 and x86_64 build directories")
    endif()
    if(_chernobog_apple_arch_count EQUAL 1)
        list(GET _chernobog_apple_arches 0 _chernobog_target_processor)
    endif()
    if(_chernobog_target_processor MATCHES "^(arm64|aarch64)$")
        set(CHERNOBOG_RAX_RUST_TARGET "aarch64-apple-darwin")
    elseif(_chernobog_target_processor MATCHES "^(x86_64|amd64)$")
        set(CHERNOBOG_RAX_RUST_TARGET "x86_64-apple-darwin")
    else()
        message(FATAL_ERROR "Unsupported macOS rax target: ${_chernobog_target_processor}")
    endif()
elseif(WIN32)
    if(_chernobog_target_processor MATCHES "^(x86_64|amd64)$")
        set(CHERNOBOG_RAX_RUST_TARGET "x86_64-pc-windows-msvc")
    elseif(_chernobog_target_processor MATCHES "^(arm64|aarch64)$")
        set(CHERNOBOG_RAX_RUST_TARGET "aarch64-pc-windows-msvc")
    else()
        message(FATAL_ERROR "Unsupported Windows rax target: ${_chernobog_target_processor}")
    endif()
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    if(_chernobog_target_processor MATCHES "^(x86_64|amd64)$")
        set(CHERNOBOG_RAX_RUST_TARGET "x86_64-unknown-linux-gnu")
    elseif(_chernobog_target_processor MATCHES "^(arm64|aarch64)$")
        set(CHERNOBOG_RAX_RUST_TARGET "aarch64-unknown-linux-gnu")
    else()
        message(FATAL_ERROR "Unsupported Linux rax target: ${_chernobog_target_processor}")
    endif()
else()
    message(FATAL_ERROR "Unsupported rax target system: ${CMAKE_SYSTEM_NAME}")
endif()

set(_chernobog_rax_target_dir "${CMAKE_CURRENT_BINARY_DIR}/rax-capi/cargo")
if(WIN32)
    set(_chernobog_rax_archive
        "${_chernobog_rax_target_dir}/${CHERNOBOG_RAX_RUST_TARGET}/release/rax.lib")
else()
    set(_chernobog_rax_archive
        "${_chernobog_rax_target_dir}/${CHERNOBOG_RAX_RUST_TARGET}/release/librax.a")
endif()

set(_chernobog_rax_environment "CARGO_TARGET_DIR=${_chernobog_rax_target_dir}")
if(APPLE AND CMAKE_OSX_DEPLOYMENT_TARGET)
    list(APPEND _chernobog_rax_environment
         "MACOSX_DEPLOYMENT_TARGET=${CMAKE_OSX_DEPLOYMENT_TARGET}")
endif()
if(WIN32)
    # Chernobog and bundled Z3 use the static MSVC runtime. Keep Rust and C dependencies compiled by
    # Cargo (notably zstd) on the same CRT for both native and cross builds.
    set(_chernobog_rax_cflags "/MT")
    set(_chernobog_rax_rustflags "-Ctarget-feature=+crt-static")
    string(REPLACE "-" "_" _chernobog_rust_env_target_lower "${CHERNOBOG_RAX_RUST_TARGET}")
    if(CMAKE_CROSSCOMPILING)
        string(TOUPPER "${CHERNOBOG_RAX_RUST_TARGET}" _chernobog_rust_env_target)
        string(REPLACE "-" "_" _chernobog_rust_env_target "${_chernobog_rust_env_target}")
        if(CMAKE_LINKER)
            list(APPEND _chernobog_rax_environment
                 "CARGO_TARGET_${_chernobog_rust_env_target}_LINKER=${CMAKE_LINKER}")
        endif()
        list(
            APPEND
            _chernobog_rax_environment
            "CC_${_chernobog_rust_env_target_lower}=${CMAKE_C_COMPILER}"
            "CXX_${_chernobog_rust_env_target_lower}=${CMAKE_CXX_COMPILER}"
            "AR_${_chernobog_rust_env_target_lower}=${CMAKE_AR}")
        if(XWIN_ROOT)
            string(
                APPEND
                _chernobog_rax_cflags
                " /imsvc${XWIN_ROOT}/crt/include /imsvc${XWIN_ROOT}/sdk/include/ucrt /imsvc${XWIN_ROOT}/sdk/include/shared /imsvc${XWIN_ROOT}/sdk/include/um"
            )
            string(
                APPEND
                _chernobog_rax_rustflags
                " -Lnative=${XWIN_ROOT}/crt/lib/x86_64 -Lnative=${XWIN_ROOT}/sdk/lib/ucrt/x86_64 -Lnative=${XWIN_ROOT}/sdk/lib/um/x86_64"
            )
        endif()
    endif()
    list(
        APPEND
        _chernobog_rax_environment
        "CFLAGS_${_chernobog_rust_env_target_lower}=${_chernobog_rax_cflags}"
        "CXXFLAGS_${_chernobog_rust_env_target_lower}=${_chernobog_rax_cflags}"
        "RUSTFLAGS=${_chernobog_rax_rustflags}")
endif()

add_custom_target(
    chernobog_rax_cargo
    COMMAND
        ${CMAKE_COMMAND} -E env ${_chernobog_rax_environment} ${CHERNOBOG_CARGO_EXECUTABLE} build
        --locked --release --package rax-capi --manifest-path "${_chernobog_rax_capi}/Cargo.toml"
        --target "${CHERNOBOG_RAX_RUST_TARGET}"
    BYPRODUCTS "${_chernobog_rax_archive}"
    WORKING_DIRECTORY "${_chernobog_rax_root}"
    COMMENT "Building embedded rax (${CHERNOBOG_RAX_RUST_TARGET})"
    VERBATIM)

set(_chernobog_rax_system_libraries "")
if(APPLE)
    find_library(_chernobog_corefoundation CoreFoundation REQUIRED)
    find_library(_chernobog_security Security REQUIRED)
    find_library(_chernobog_systemconfiguration SystemConfiguration REQUIRED)
    find_library(_chernobog_iconv iconv REQUIRED)
    find_library(_chernobog_objc objc REQUIRED)
    set(_chernobog_rax_system_libraries
        "${_chernobog_corefoundation}" "${_chernobog_security}" "${_chernobog_systemconfiguration}"
        "${_chernobog_iconv}" "${_chernobog_objc}" ${_chernobog_thread_libraries})
elseif(WIN32)
    set(_chernobog_rax_system_libraries ws2_32 userenv ntdll bcrypt)
else()
    set(_chernobog_rax_system_libraries ${_chernobog_thread_libraries} ${CMAKE_DL_LIBS} m rt util)
endif()

add_library(chernobog_rax_static STATIC IMPORTED GLOBAL)
set_target_properties(
    chernobog_rax_static
    PROPERTIES IMPORTED_LOCATION "${_chernobog_rax_archive}"
               INTERFACE_INCLUDE_DIRECTORIES "${_chernobog_rax_capi}/include"
               INTERFACE_LINK_LIBRARIES "${_chernobog_rax_system_libraries}")
add_dependencies(chernobog_rax_static chernobog_rax_cargo)
add_library(chernobog::rax ALIAS chernobog_rax_static)

message(STATUS "Embedded rax: provenance=${_chernobog_rax_source_provenance}, "
               "target=${CHERNOBOG_RAX_RUST_TARGET}, source=${_chernobog_rax_root}")

include(${CMAKE_CURRENT_LIST_DIR}/ida-cmake/bootstrap.cmake)
find_package(idasdk REQUIRED)

# Windows CI pins the base IDA 9.4 release SDK so release DLLs retain the original 9.4 export set.
# That is the oldest IDA one binary supports. The same binary connects to the IDA 9.4 and 9.5
# decompilers (src/common/hexrays_abi.hpp). Caller-owned IDASDK overrides must still resolve to the
# 9.4 kernel ABI; Windows CI additionally rejects imports introduced by later SDK patches.
set(CHERNOBOG_REQUIRED_IDA_SDK_VERSION 940)
set(CHERNOBOG_HEXRAYS_MAGIC_94 "00DEC0DE00000005")
set(CHERNOBOG_HEXRAYS_MAGIC_95 "00DEC0DE00000006")
if(NOT DEFINED IDASDK OR NOT EXISTS "${IDASDK}/include/pro.h")
    message(FATAL_ERROR "Could not resolve the IDA SDK include directory after bootstrap: "
                        "IDASDK='${IDASDK}'.")
endif()
file(
    STRINGS "${IDASDK}/include/pro.h" CHERNOBOG_IDA_SDK_VERSION_LINE
    REGEX "^#[ \t]*define[ \t]+IDA_SDK_VERSION[ \t]+[0-9]+"
    LIMIT_COUNT 1)
if(NOT CHERNOBOG_IDA_SDK_VERSION_LINE MATCHES "IDA_SDK_VERSION[ \t]+([0-9]+)")
    message(FATAL_ERROR "Could not read IDA_SDK_VERSION from ${IDASDK}.")
endif()
set(CHERNOBOG_IDA_SDK_VERSION "${CMAKE_MATCH_1}")
if(NOT CHERNOBOG_IDA_SDK_VERSION STREQUAL "${CHERNOBOG_REQUIRED_IDA_SDK_VERSION}")
    message(
        FATAL_ERROR
            "chernobog builds against IDA SDK 9.4 (IDA_SDK_VERSION=940) so one "
            "binary loads in IDA 9.4 and IDA 9.5; "
            "resolved IDA_SDK_VERSION=${CHERNOBOG_IDA_SDK_VERSION}.")
endif()
if(NOT EXISTS "${IDASDK}/include/hexrays.hpp")
    message(FATAL_ERROR "Could not find hexrays.hpp under ${IDASDK}.")
endif()
file(
    STRINGS "${IDASDK}/include/hexrays.hpp" CHERNOBOG_HEXRAYS_MAGIC_LINE
    REGEX "HEXRAYS_API_MAGIC[ \t]*=[ \t]*0[xX][0-9A-Fa-f]+"
    LIMIT_COUNT 1)
if(NOT CHERNOBOG_HEXRAYS_MAGIC_LINE MATCHES "0[xX]([0-9A-Fa-f]+)")
    message(FATAL_ERROR "Could not read HEXRAYS_API_MAGIC from ${IDASDK}.")
endif()
string(TOUPPER "${CMAKE_MATCH_1}" CHERNOBOG_HEXRAYS_MAGIC)
if(NOT CHERNOBOG_HEXRAYS_MAGIC STREQUAL "${CHERNOBOG_HEXRAYS_MAGIC_94}"
   AND NOT CHERNOBOG_HEXRAYS_MAGIC STREQUAL "${CHERNOBOG_HEXRAYS_MAGIC_95}")
    message(
        FATAL_ERROR
            "chernobog supports the IDA 9.4 and 9.5 Hex-Rays APIs "
            "(HEXRAYS_API_MAGIC 0x${CHERNOBOG_HEXRAYS_MAGIC_94} or "
            "0x${CHERNOBOG_HEXRAYS_MAGIC_95}); "
            "resolved HEXRAYS_API_MAGIC=0x${CHERNOBOG_HEXRAYS_MAGIC}.")
endif()

# Generate a reproducible identity for the exact binary loaded by IDA. No wall-clock timestamp is
# embedded. Hash every C/C++ and CMake build input so successive dirty builds at the same Git
# revision remain distinguishable.
execute_process(
    COMMAND "${GIT_EXECUTABLE}" -C "${CMAKE_CURRENT_SOURCE_DIR}" rev-parse --short=12 HEAD
    RESULT_VARIABLE CHERNOBOG_BUILD_REVISION_RESULT
    OUTPUT_VARIABLE CHERNOBOG_BUILD_REVISION
    ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)
if(NOT CHERNOBOG_BUILD_REVISION_RESULT EQUAL 0 OR CHERNOBOG_BUILD_REVISION STREQUAL "")
    set(CHERNOBOG_BUILD_REVISION "unknown")
endif()
execute_process(
    COMMAND "${GIT_EXECUTABLE}" -C "${CMAKE_CURRENT_SOURCE_DIR}" status --porcelain
            --untracked-files=normal
    OUTPUT_VARIABLE CHERNOBOG_BUILD_STATUS
    ERROR_QUIET OUTPUT_STRIP_TRAILING_WHITESPACE)
if(CHERNOBOG_BUILD_STATUS STREQUAL "")
    set(CHERNOBOG_BUILD_DIRTY "0")
else()
    set(CHERNOBOG_BUILD_DIRTY "1")
endif()
file(
    GLOB_RECURSE
    CHERNOBOG_PROVENANCE_INPUTS
    CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cc"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.hh"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/*.cmake"
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/*.in"
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/*.py"
    "${CMAKE_CURRENT_SOURCE_DIR}/patches/cobra/*.patch"
    "${CMAKE_CURRENT_SOURCE_DIR}/ida-cmake/*.cmake")
list(APPEND CHERNOBOG_PROVENANCE_INPUTS "${CMAKE_CURRENT_SOURCE_DIR}/CMakeLists.txt"
     "${CMAKE_CURRENT_SOURCE_DIR}/.gitmodules"
     "${CMAKE_CURRENT_SOURCE_DIR}/vendor/cobra.provenance.cmake")
list(REMOVE_DUPLICATES CHERNOBOG_PROVENANCE_INPUTS)
list(SORT CHERNOBOG_PROVENANCE_INPUTS)
set_property(
    DIRECTORY
    APPEND
    PROPERTY CMAKE_CONFIGURE_DEPENDS ${CHERNOBOG_PROVENANCE_INPUTS})
set(CHERNOBOG_SOURCE_MATERIAL "cobra:${CHERNOBOG_COBRA_PROVENANCE}\n")
foreach(CHERNOBOG_PROVENANCE_INPUT IN LISTS CHERNOBOG_PROVENANCE_INPUTS)
    file(SHA256 "${CHERNOBOG_PROVENANCE_INPUT}" CHERNOBOG_PROVENANCE_INPUT_HASH)
    file(RELATIVE_PATH CHERNOBOG_PROVENANCE_INPUT_RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}"
         "${CHERNOBOG_PROVENANCE_INPUT}")
    string(APPEND CHERNOBOG_SOURCE_MATERIAL "${CHERNOBOG_PROVENANCE_INPUT_RELATIVE}:"
           "${CHERNOBOG_PROVENANCE_INPUT_HASH}\n")
endforeach()
string(SHA256 CHERNOBOG_SOURCE_FINGERPRINT_FULL "${CHERNOBOG_SOURCE_MATERIAL}")
string(SUBSTRING "${CHERNOBOG_SOURCE_FINGERPRINT_FULL}" 0 12 CHERNOBOG_SOURCE_FINGERPRINT)
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/include/chernobog")
configure_file("${CMAKE_CURRENT_SOURCE_DIR}/cmake/build_provenance.hpp.in"
               "${CMAKE_CURRENT_BINARY_DIR}/include/chernobog/build_provenance.hpp" @ONLY)
message(
    STATUS "Chernobog build: revision=${CHERNOBOG_BUILD_REVISION}, "
           "dirty=${CHERNOBOG_BUILD_DIRTY}, source=${CHERNOBOG_SOURCE_FINGERPRINT}, "
           "IDA_SDK_VERSION=${CHERNOBOG_IDA_SDK_VERSION}, "
           "HEXRAYS_API_MAGIC=0x${CHERNOBOG_HEXRAYS_MAGIC}")

# Set plugin variables before including addons.cmake
ida_add_plugin(
    chernobog
    SOURCES
    # Plugin core
    src/plugin/deobf_plugin.cpp
    src/plugin/component_registry.cpp
    src/plugin/idc_api.cpp
    src/plugin/idc_symbolic_api.cpp
    src/plugin/idc_trace_api.cpp
    src/plugin/runtime_settings.cpp
    src/symbolic/ida/constants.cpp
    src/symbolic/ida/instructions.cpp
    src/symbolic/ida/names.cpp
    src/symbolic/ida/reader.cpp
    src/symbolic/ida/registers.cpp
    src/symbolic/ida/views.cpp
    src/symbolic/ida/x86_rules.cpp
    src/trace/ida/annotator.cpp
    src/trace/ida/conclusions.cpp
    src/trace/ida/conditions.cpp
    src/trace/ida/database.cpp
    src/trace/ida/desk.cpp
    src/trace/ida/function_reader.cpp
    src/trace/ida/instructions.cpp
    src/trace/ida/painter.cpp
    src/trace/ida/prototype_reader.cpp
    src/trace/ida/pseudocode.cpp
    src/trace/ida/scheduler.cpp
    src/trace/ida/term_reader.cpp
    src/ida_analysis/forwarder_inline.cpp
    src/ida_analysis/analysis_config.cpp
    src/ida_analysis/native_classifier.cpp
    src/ida_analysis/stack_stub.cpp
    src/ida_analysis/x86_analysis.cpp
    src/ida_analysis/x86_stream.cpp
    src/ida_analysis/get_pc_ida.cpp
    src/ida_analysis/native_engine.cpp
    src/ida_analysis/early_hexrays.cpp
    src/ida_analysis/inline_abi.cpp
    src/ida_analysis/arm64e_hexrays.cpp
    src/ida_analysis/evidence_apply.cpp
    src/vm/warbird/model.cpp
    src/vm/warbird/recovery.cpp
    src/vm/warbird/imports.cpp
    src/vm/warbird/alias.cpp
    src/vm/warbird/stack_model.cpp
    src/vm/warbird/pool_model.cpp
    src/vm/warbird/byte_memory.cpp
    src/vm/warbird/key_domain.cpp
    src/vm/warbird/explorer.cpp
    src/vm/warbird/ida.cpp
    src/vm/region.cpp
    src/vm/boundary.cpp
    src/vm/native_region.cpp
    src/vm/native_observations.cpp
    src/vm/ida_native_trace.cpp
    src/vm/semantics.cpp
    src/vm/summary_view.cpp
    src/vm/observations.cpp
    src/vm/transition.cpp
    src/vm/ida_regions.cpp
    src/deobf/deobf_main.cpp
    src/deobf/deobf_utils.cpp
    # Analysis modules (existing)
    src/deobf/analysis/pattern_match.cpp
    src/deobf/analysis/opaque_eval.cpp
    src/deobf/analysis/stack_tracker.cpp
    src/deobf/analysis/z3_solver.cpp
    src/deobf/analysis/arch_utils.cpp
    # NEW: AST-based pattern matching system
    src/deobf/analysis/ast.cpp
    src/deobf/analysis/ast_builder.cpp
    src/deobf/analysis/match_capture.cpp
    src/deobf/analysis/pattern_storage.cpp
    src/deobf/analysis/chain_simplify.cpp
    src/deobf/analysis/mba_diagnostics.cpp
    src/deobf/handlers/mba_smt.cpp
    src/deobf/handlers/mba_smt_calls.cpp
    src/deobf/handlers/mba_smt_generated.cpp
    # NEW: MBA rule system
    src/deobf/rules/pattern_rule.cpp
    src/deobf/rules/rule_verifier.cpp
    src/deobf/rules/rule_registry.cpp
    src/deobf/rules/rules_add.cpp
    src/deobf/rules/rules_sub.cpp
    src/deobf/rules/rules_xor.cpp
    src/deobf/rules/rules_and.cpp
    src/deobf/rules/rules_or.cpp
    src/deobf/rules/rules_misc.cpp
    src/deobf/rules/jump_rules.cpp
    src/deobf/rules/rules_predicate.cpp
    # Handlers
    src/deobf/handlers/peephole.cpp
    src/deobf/handlers/jump_optimizer.cpp
    src/deobf/handlers/deflatten.cpp
    src/deobf/handlers/recurrent_switch.cpp
    src/deobf/handlers/bogus_cf.cpp
    src/deobf/handlers/string_decrypt.cpp
    src/deobf/handlers/const_decrypt.cpp
    src/deobf/handlers/indirect_branch.cpp
    src/deobf/analysis/finite_targets.cpp
    src/deobf/handlers/indirect_call.cpp
    src/deobf/handlers/resolver_call_args.cpp
    src/deobf/handlers/block_merge.cpp
    src/deobf/handlers/select_chain.cpp
    src/deobf/handlers/mba_simplify.cpp
    src/deobf/handlers/vm_mba.cpp
    src/deobf/handlers/identity_call.cpp
    src/deobf/handlers/stack_string.cpp
    src/deobf/handlers/hikari_wrapper.cpp
    src/deobf/handlers/hikari_cfg.cpp
    src/deobf/handlers/native_opaque.cpp
    src/deobf/handlers/savedregs.cpp
    src/deobf/handlers/stack_alias.cpp
    src/deobf/handlers/dispatcher_thread.cpp
    src/deobf/handlers/objc_resolve.cpp
    src/deobf/handlers/global_const.cpp
    src/deobf/handlers/ptr_resolve.cpp
    src/deobf/handlers/ctree_const_fold.cpp
    src/deobf/handlers/ctree_switch_fold.cpp
    src/deobf/handlers/ctree_direct_call.cpp
    src/deobf/handlers/ctree_helper_elide.cpp
    src/deobf/handlers/ctree_indirect_call.cpp
    src/deobf/handlers/ctree_string_decrypt.cpp
    src/deobf/handlers/rotating_string_ctree.cpp
    # Current-function rax hybrid analysis (never a database sweep)
    src/hybrid/rax_loader.cpp
    src/hybrid/hybrid_config.cpp
    src/hybrid/program_model.cpp
    src/hybrid/program_model_core.cpp
    src/hybrid/abi_policy.cpp
    src/hybrid/emu_driver.cpp
    src/hybrid/emulation_workers.cpp
    src/hybrid/emulation_rax_executor.cpp
    src/hybrid/entry_state.cpp
    src/hybrid/call_summary.cpp
    src/hybrid/call_summary_policy.cpp
    src/hybrid/decoder_core.cpp
    src/hybrid/smir_analysis.cpp
    src/hybrid/static_analysis.cpp
    src/hybrid/evidence.cpp
    src/hybrid/native_read_strings.cpp
    src/hybrid/z3_bridge.cpp
    src/hybrid/solver_inspection.cpp
    src/hybrid/session.cpp)

# A workspace-local output keeps read-only SDK checkouts usable for analysis builds. The default
# remains the SDK plugin directory used by make install.
set(CHERNOBOG_PLUGIN_OUTPUT_DIR
    ""
    CACHE PATH "Optional workspace-local plugin output")
if(CHERNOBOG_PLUGIN_OUTPUT_DIR)
    get_filename_component(_chernobog_plugin_output "${CHERNOBOG_PLUGIN_OUTPUT_DIR}" ABSOLUTE
                           BASE_DIR "${CMAKE_CURRENT_BINARY_DIR}")
    set_target_properties(
        chernobog PROPERTIES LIBRARY_OUTPUT_DIRECTORY "${_chernobog_plugin_output}"
                             RUNTIME_OUTPUT_DIRECTORY "${_chernobog_plugin_output}")
endif()

target_include_directories(chernobog SYSTEM PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS}
                                                    "${_chernobog_rax_capi}/include")
add_library(
    chernobog_mba_sdk STATIC
    src/deobf/handlers/mba_smt_emission.cpp src/deobf/handlers/mba_smt_ctree.cpp
    src/deobf/handlers/mba_smt_scalar.cpp src/deobf/handlers/mba_smt_memory.cpp
    src/deobf/handlers/mba_smt_control.cpp)
target_include_directories(chernobog_mba_sdk PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(
    chernobog_mba_sdk
    PRIVATE idasdk::plugin
    PUBLIC chernobog_mba_smt_core)
target_compile_features(chernobog_mba_sdk PRIVATE cxx_std_17)

# The reader of execution recordings, with its command line. It needs neither IDA nor rax.
include(CTest)
add_subdirectory(src/trace)
# Formulas for whole functions. This part needs no IDA either.
add_subdirectory(src/symbolic)

target_link_libraries(
    chernobog
    PRIVATE chernobog_mba_sdk
            libz3
            chernobog::rax
            ${_chernobog_thread_libraries}
            chernobog_mba_smt_core
            chernobog::trace
            chernobog_symbolic_recordings)

# IDA's Python companions provide the workspaces for evidence and for execution recordings.
file(
    GLOB _companions
    RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}/python"
    CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/python/chernobog_trace/*.py")
add_custom_command(
    TARGET chernobog
    POST_BUILD
    COMMAND "${CMAKE_COMMAND}" -E make_directory "$<TARGET_FILE_DIR:chernobog>/chernobog_trace")
foreach(_companion IN ITEMS chernobog_evidence.py chernobog_trace_view.py ${_companions})
    set_property(
        TARGET chernobog
        APPEND
        PROPERTY LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/python/${_companion}")
    add_custom_command(
        TARGET chernobog
        POST_BUILD
        COMMAND
            "${CMAKE_COMMAND}" -E copy_if_different
            "${CMAKE_CURRENT_SOURCE_DIR}/python/${_companion}"
            "$<TARGET_FILE_DIR:chernobog>/${_companion}")
endforeach()

# Keep the embedded C ABI private. This prevents symbol interposition if viy and Chernobog, each
# with a potentially different pinned rax, are loaded into the same IDA process.
if(APPLE)
    target_link_options(chernobog PRIVATE "LINKER:-load_hidden,$<TARGET_FILE:chernobog_rax_static>")
elseif(UNIX)
    target_link_options(chernobog PRIVATE "LINKER:--exclude-libs,librax.a")
endif()

# Keep diagnostics enabled for project sources. The IDA SDK is a system include, so these flags do
# not turn third-party header diagnostics into project noise.
if(MSVC)
    target_compile_options(chernobog PRIVATE /W4)
else()
    target_compile_options(
        chernobog
        PRIVATE -Wall
                -Wextra
                -Wpedantic
                -Wshadow
                -Wformat
                -Wparentheses
                -Wswitch
                -Wunused-variable
                -Wunused-function
                "SHELL:-Wno-unused-parameter -Wno-sign-compare")
    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_compile_options(chernobog PRIVATE -Wunused-private-field)
    endif()
endif()

# Portable core regression tests do not require an IDA runtime. They exercise bitvector semantics
# and the alignment-sensitive hashing utilities used by the AST matcher.
if(BUILD_TESTING)
    add_executable(chernobog_arm64e_tests tests/arm64e_tests.cpp)
    target_include_directories(chernobog_arm64e_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(chernobog_arm64e_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.arm64e COMMAND chernobog_arm64e_tests)
    add_library(chernobog_arm64e_sdk_bridge MODULE tests/ida_arm64e_sdk_bridge.cpp
                                                   src/deobf/analysis/arch_utils.cpp)
    target_link_libraries(chernobog_arm64e_sdk_bridge PRIVATE chernobog_mba_sdk idasdk::plugin)
    target_compile_features(chernobog_arm64e_sdk_bridge PRIVATE cxx_std_17)
    set_target_properties(chernobog_arm64e_sdk_bridge PROPERTIES PREFIX "")
    add_executable(chernobog_finite_domain_tests tests/finite_domain_tests.cpp)
    target_include_directories(chernobog_finite_domain_tests
                               PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(chernobog_finite_domain_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.finite_domain COMMAND chernobog_finite_domain_tests)
    add_executable(
        chernobog_warbird_tests
        tests/warbird_tests.cpp
        src/vm/warbird/model.cpp
        src/vm/warbird/recovery.cpp
        src/vm/warbird/explorer.cpp
        src/vm/warbird/key_domain.cpp
        src/vm/warbird/byte_memory.cpp
        src/vm/warbird/imports.cpp
        src/vm/warbird/alias.cpp
        src/vm/warbird/stack_model.cpp
        src/vm/warbird/pool_model.cpp
        src/hybrid/program_model_core.cpp)
    target_include_directories(chernobog_warbird_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_include_directories(chernobog_warbird_tests SYSTEM PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    target_link_libraries(chernobog_warbird_tests PRIVATE libz3 chernobog::rax)
    target_compile_features(chernobog_warbird_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.warbird COMMAND chernobog_warbird_tests)
    add_executable(
        chernobog_warbird_corpus
        tests/warbird_corpus.cpp
        src/vm/warbird/model.cpp
        src/vm/warbird/recovery.cpp
        src/vm/warbird/explorer.cpp
        src/vm/warbird/key_domain.cpp
        src/vm/warbird/byte_memory.cpp
        src/vm/warbird/imports.cpp
        src/vm/warbird/alias.cpp
        src/vm/warbird/stack_model.cpp
        src/vm/warbird/pool_model.cpp
        src/hybrid/program_model_core.cpp)
    target_include_directories(chernobog_warbird_corpus PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_include_directories(chernobog_warbird_corpus SYSTEM PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    target_link_libraries(chernobog_warbird_corpus PRIVATE libz3 chernobog::rax)
    target_compile_features(chernobog_warbird_corpus PRIVATE cxx_std_17)

    add_executable(chernobog_vm_boundary_tests tests/vm_boundary_tests.cpp src/vm/boundary.cpp)
    target_include_directories(chernobog_vm_boundary_tests
                               PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(chernobog_vm_boundary_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.vm_boundaries COMMAND chernobog_vm_boundary_tests)
    add_executable(chernobog_vm_region_tests tests/vm_region_tests.cpp src/vm/region.cpp)
    target_include_directories(chernobog_vm_region_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(chernobog_vm_region_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.vm_regions COMMAND chernobog_vm_region_tests)
    add_executable(chernobog_vm_semantics_tests tests/vm_semantics_tests.cpp src/vm/region.cpp
                                                src/vm/semantics.cpp src/vm/summary_view.cpp)
    target_include_directories(chernobog_vm_semantics_tests
                               PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_include_directories(chernobog_vm_semantics_tests SYSTEM
                               PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    target_link_libraries(chernobog_vm_semantics_tests PRIVATE libz3)
    target_compile_features(chernobog_vm_semantics_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.vm_semantics COMMAND chernobog_vm_semantics_tests)
    add_executable(
        chernobog_vm_observation_tests
        tests/vm_observation_tests.cpp src/vm/region.cpp src/vm/observations.cpp
        src/vm/semantics.cpp src/vm/transition.cpp)
    target_include_directories(
        chernobog_vm_observation_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
                                               "${_chernobog_rax_capi}/include")
    target_compile_features(chernobog_vm_observation_tests PRIVATE cxx_std_17)
    target_include_directories(chernobog_vm_observation_tests SYSTEM
                               PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    target_link_libraries(chernobog_vm_observation_tests PRIVATE libz3)
    add_test(NAME chernobog.vm_observations COMMAND chernobog_vm_observation_tests)
    add_executable(
        chernobog_vm_native_observation_tests
        tests/vm_native_observation_tests.cpp
        src/vm/region.cpp
        src/vm/native_region.cpp
        src/vm/native_observations.cpp
        src/vm/semantics.cpp
        src/vm/transition.cpp
        src/hybrid/program_model_core.cpp)
    target_include_directories(
        chernobog_vm_native_observation_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
                                                      "${_chernobog_rax_capi}/include")
    target_include_directories(chernobog_vm_native_observation_tests SYSTEM
                               PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    target_link_libraries(chernobog_vm_native_observation_tests PRIVATE libz3)
    target_compile_features(chernobog_vm_native_observation_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.vm_native_observations COMMAND chernobog_vm_native_observation_tests)
    add_executable(chernobog_vm_transition_tests tests/vm_transition_tests.cpp src/vm/region.cpp
                                                 src/vm/semantics.cpp src/vm/transition.cpp)
    target_include_directories(
        chernobog_vm_transition_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
                                              "${_chernobog_rax_capi}/include")
    target_include_directories(chernobog_vm_transition_tests SYSTEM
                               PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    target_link_libraries(chernobog_vm_transition_tests PRIVATE libz3)
    target_compile_features(chernobog_vm_transition_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.vm_transitions COMMAND chernobog_vm_transition_tests)
    add_executable(
        chernobog_vm_push_handler_tests tests/vm_push_handler_tests.cpp src/vm/region.cpp
                                        src/vm/semantics.cpp src/vm/transition.cpp)
    target_include_directories(
        chernobog_vm_push_handler_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
                                                "${_chernobog_rax_capi}/include")
    target_include_directories(chernobog_vm_push_handler_tests SYSTEM
                               PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    target_link_libraries(chernobog_vm_push_handler_tests PRIVATE libz3)
    target_compile_features(chernobog_vm_push_handler_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.vm_push_handlers COMMAND chernobog_vm_push_handler_tests)
    add_executable(chernobog_x86_abstract_tests tests/x86_abstract_tests.cpp)
    target_include_directories(chernobog_x86_abstract_tests
                               PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(chernobog_x86_abstract_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.x86_abstract COMMAND chernobog_x86_abstract_tests)
    add_executable(chernobog_x86_stream_tests tests/x86_stream_tests.cpp)
    target_include_directories(chernobog_x86_stream_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(chernobog_x86_stream_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.x86_stream COMMAND chernobog_x86_stream_tests)
    if(UNIX)
        find_package(Python3 QUIET COMPONENTS Interpreter)
        if(Python3_Interpreter_FOUND)
            add_test(NAME chernobog.vmp_corpus
                     COMMAND "${Python3_EXECUTABLE}" -B
                             "${CMAKE_CURRENT_SOURCE_DIR}/tests/vmp_corpus_tests.py")
            add_test(NAME chernobog.stream_repair
                     COMMAND "${Python3_EXECUTABLE}" -I -B
                             "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_stream_repair.py")
            add_test(NAME chernobog.trace_boundary
                     COMMAND "${Python3_EXECUTABLE}" -I -B
                             "${CMAKE_CURRENT_SOURCE_DIR}/tests/trace_boundary_tests.py")
            add_test(NAME chernobog.trace_timeline
                     COMMAND "${Python3_EXECUTABLE}" -B
                             "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_trace_timeline.py")
            add_test(NAME chernobog.trace_cursor
                     COMMAND "${Python3_EXECUTABLE}" -B
                             "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_trace_trail.py")
            add_test(NAME chernobog.trace_coverage
                     COMMAND "${Python3_EXECUTABLE}" -B
                             "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_trace_coverage.py")
            add_test(NAME chernobog.trace_state_windows
                     COMMAND "${Python3_EXECUTABLE}" -B
                             "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_trace_state.py")
            add_test(NAME chernobog.trace_call_windows
                     COMMAND "${Python3_EXECUTABLE}" -B
                             "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_trace_calls.py")
            add_test(NAME chernobog.trace_evidence_window
                     COMMAND "${Python3_EXECUTABLE}" -B
                             "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_trace_evidence.py")
            add_test(NAME chernobog.trace_symbolic_window
                     COMMAND "${Python3_EXECUTABLE}" -B
                             "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_trace_symbolic.py")
            add_test(NAME chernobog.trace_python
                     COMMAND "${Python3_EXECUTABLE}" -B
                             "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_trace_session.py")
            add_test(NAME chernobog.ida_runner
                     COMMAND "${Python3_EXECUTABLE}"
                             "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_run_ida_smoke.py")
            if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
                include(cmake/ShimCompilerArguments.cmake)
                chernobog_shim_compiler_arguments(_chernobog_shim_arguments)
                add_test(
                    NAME chernobog.shim_compiler_arguments
                    COMMAND
                        "${Python3_EXECUTABLE}"
                        "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_shim_compiler_arguments.py" --cmake
                        "${CMAKE_COMMAND}" --ctest "${CMAKE_CTEST_COMMAND}")
                add_test(
                    NAME chernobog.static_analysis
                    COMMAND
                        "${Python3_EXECUTABLE}"
                        "${CMAKE_CURRENT_SOURCE_DIR}/tests/run_static_analysis_tests.py" --cxx
                        "${CMAKE_CXX_COMPILER}" ${_chernobog_shim_arguments})
                add_test(
                    NAME chernobog.block_merge
                    COMMAND
                        "${Python3_EXECUTABLE}"
                        "${CMAKE_CURRENT_SOURCE_DIR}/tests/run_block_merge_tests.py" --cxx
                        "${CMAKE_CXX_COMPILER}" ${_chernobog_shim_arguments})
            endif()
        endif()
    endif()
    add_executable(chernobog_program_model_tests tests/program_model_tests.cpp
                                                 src/hybrid/program_model_core.cpp)
    target_include_directories(chernobog_program_model_tests
                               PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(chernobog_program_model_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.program_model COMMAND chernobog_program_model_tests)

    add_executable(
        chernobog_evidence_tests
        tests/evidence_tests.cpp src/hybrid/evidence.cpp src/hybrid/native_read_strings.cpp
        src/hybrid/program_model_core.cpp src/hybrid/call_summary_policy.cpp)
    target_include_directories(chernobog_evidence_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
                                                                "${_chernobog_rax_capi}/include")
    target_compile_features(chernobog_evidence_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.evidence COMMAND chernobog_evidence_tests)

    add_executable(chernobog_rotating_string_tests tests/rotating_string_tests.cpp)
    target_include_directories(chernobog_rotating_string_tests
                               PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(chernobog_rotating_string_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.rotating_strings COMMAND chernobog_rotating_string_tests)

    add_executable(
        chernobog_hybrid_tests
        tests/hybrid_tests.cpp
        src/hybrid/rax_loader.cpp
        src/hybrid/hybrid_config.cpp
        src/hybrid/program_model_core.cpp
        src/hybrid/abi_policy.cpp
        src/hybrid/call_summary_policy.cpp
        src/hybrid/decoder_core.cpp
        src/hybrid/smir_analysis.cpp
        src/hybrid/emu_driver.cpp
        src/vm/native_region.cpp
        src/hybrid/emulation_workers.cpp
        src/hybrid/emulation_rax_executor.cpp
        src/hybrid/evidence.cpp
        src/hybrid/native_read_strings.cpp)
    target_include_directories(chernobog_hybrid_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
                                                              "${_chernobog_rax_capi}/include")
    target_link_libraries(chernobog_hybrid_tests PRIVATE chernobog::rax
                                                         ${_chernobog_thread_libraries})
    target_compile_features(chernobog_hybrid_tests PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(chernobog_hybrid_tests PRIVATE /W4)
    else()
        target_compile_options(chernobog_hybrid_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion
                                                              -Wshadow)
    endif()
    add_test(NAME chernobog.rax_hybrid COMMAND chernobog_hybrid_tests)
    add_executable(
        chernobog_analysis_prefix_tests
        tests/analysis_prefix_tests.cpp
        src/hybrid/rax_loader.cpp
        src/hybrid/hybrid_config.cpp
        src/hybrid/program_model_core.cpp
        src/hybrid/abi_policy.cpp
        src/hybrid/call_summary_policy.cpp
        src/hybrid/decoder_core.cpp
        src/hybrid/emu_driver.cpp
        src/hybrid/evidence.cpp
        src/hybrid/native_read_strings.cpp
        src/vm/native_region.cpp)
    target_include_directories(
        chernobog_analysis_prefix_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
                                                "${_chernobog_rax_capi}/include")
    target_link_libraries(chernobog_analysis_prefix_tests PRIVATE chernobog::rax
                                                                  ${_chernobog_thread_libraries})
    target_compile_features(chernobog_analysis_prefix_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.analysis_prefix COMMAND chernobog_analysis_prefix_tests)
    set_tests_properties(chernobog.analysis_prefix PROPERTIES TIMEOUT 60)
    add_executable(chernobog_analysis_sync_fixture tests/analysis_sync_fixture.c)
    if(MSVC)
        target_compile_options(chernobog_analysis_sync_fixture PRIVATE /Od)
    else()
        target_compile_options(chernobog_analysis_sync_fixture PRIVATE -O0)
    endif()

    add_executable(chernobog_core_tests tests/core_tests.cpp src/ida_analysis/native_classifier.cpp)
    target_include_directories(chernobog_core_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(chernobog_core_tests PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(chernobog_core_tests PRIVATE /W4)
    else()
        target_compile_options(chernobog_core_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion
                                                            -Wshadow)
    endif()
    add_test(NAME chernobog.core COMMAND chernobog_core_tests)

    add_executable(chernobog_stack_stub_tests tests/stack_stub_tests.cpp
                                              src/ida_analysis/stack_stub.cpp)
    target_include_directories(chernobog_stack_stub_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(chernobog_stack_stub_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.stack_stubs COMMAND chernobog_stack_stub_tests)

    add_executable(chernobog_z3_tests tests/z3_tests.cpp)
    target_include_directories(chernobog_z3_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_include_directories(chernobog_z3_tests SYSTEM PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    target_link_libraries(chernobog_z3_tests PRIVATE libz3)
    target_compile_features(chernobog_z3_tests PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(chernobog_z3_tests PRIVATE /W4)
    else()
        target_compile_options(chernobog_z3_tests PRIVATE -Wall -Wextra -Wpedantic -Wconversion
                                                          -Wshadow)
    endif()
    add_test(NAME chernobog.z3 COMMAND chernobog_z3_tests)

    add_executable(chernobog_mba_smt_tests tests/mba_smt_tests.cpp)
    target_include_directories(chernobog_mba_smt_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_include_directories(chernobog_mba_smt_tests SYSTEM PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    target_link_libraries(chernobog_mba_smt_tests PRIVATE chernobog_mba_smt_core)
    target_compile_features(chernobog_mba_smt_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.mba_smt COMMAND chernobog_mba_smt_tests)

    add_executable(chernobog_mba_generated_tests tests/mba_generated_tests.cpp)
    target_include_directories(chernobog_mba_generated_tests
                               PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_include_directories(chernobog_mba_generated_tests SYSTEM
                               PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    target_link_libraries(chernobog_mba_generated_tests PRIVATE chernobog_mba_smt_core)
    target_compile_features(chernobog_mba_generated_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.mba_generated COMMAND chernobog_mba_generated_tests)

    add_executable(chernobog_mba_smt_context_tests tests/mba_smt_context_tests.cpp)
    target_include_directories(chernobog_mba_smt_context_tests
                               PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_include_directories(chernobog_mba_smt_context_tests SYSTEM
                               PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    target_link_libraries(chernobog_mba_smt_context_tests PRIVATE chernobog_mba_smt_core)
    target_compile_features(chernobog_mba_smt_context_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.mba_smt_context COMMAND chernobog_mba_smt_context_tests)

    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    set(_cobra_fixture_header "${CMAKE_CURRENT_BINARY_DIR}/mba_cobra_fixtures.hpp")
    add_custom_command(
        OUTPUT "${_cobra_fixture_header}"
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/mba_cobra_manifest.py"
                --header "${_cobra_fixture_header}"
        DEPENDS tests/mba_cobra_manifest.py tests/fixtures/mba_cobra_positive_manifest.json
                tests/fixtures/mba_cobra_positive_manifest.sha256
        VERBATIM)
    add_executable(chernobog_mba_cobra_tests tests/mba_cobra_tests.cpp "${_cobra_fixture_header}")
    target_include_directories(chernobog_mba_cobra_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
                                                                 "${CMAKE_CURRENT_BINARY_DIR}")
    target_include_directories(chernobog_mba_cobra_tests SYSTEM
                               PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    target_link_libraries(chernobog_mba_cobra_tests PRIVATE chernobog_mba_smt_core)
    target_compile_features(chernobog_mba_cobra_tests PRIVATE cxx_std_17)
    add_test(NAME chernobog.mba_cobra_candidates COMMAND chernobog_mba_cobra_tests)
    set_tests_properties(chernobog.mba_cobra_candidates PROPERTIES TIMEOUT 1800)
    add_test(NAME chernobog.mba_cobra_provenance
             COMMAND "${Python3_EXECUTABLE}"
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cobra_provenance.py")
    add_test(NAME chernobog.mba_cobra_manifest
             COMMAND "${Python3_EXECUTABLE}"
                     "${CMAKE_CURRENT_SOURCE_DIR}/tests/mba_cobra_manifest.py")
    add_library(chernobog_mba_cobra_header_tests OBJECT tests/mba_cobra_header_tests.cpp)
    target_include_directories(chernobog_mba_cobra_header_tests
                               PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    set_target_properties(
        chernobog_mba_cobra_header_tests
        PROPERTIES CXX_STANDARD 17
                   CXX_STANDARD_REQUIRED YES
                   CXX_EXTENSIONS NO)
    if(CHERNOBOG_WITH_COBRA)
        add_executable(chernobog_mba_cobra_budget_tests tests/mba_cobra_budget_tests.cpp)
        target_link_libraries(chernobog_mba_cobra_budget_tests PRIVATE cobra-core)
        target_compile_features(chernobog_mba_cobra_budget_tests PRIVATE cxx_std_23)
        add_test(NAME chernobog.mba_cobra_budget COMMAND chernobog_mba_cobra_budget_tests)
        add_executable(chernobog_mba_cobra_fault_tests tests/mba_cobra_fault_tests.cpp
                                                       "${_cobra_fixture_header}")
        target_include_directories(chernobog_mba_cobra_fault_tests
                                   PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
        target_include_directories(chernobog_mba_cobra_fault_tests SYSTEM
                                   PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
        target_link_libraries(chernobog_mba_cobra_fault_tests PRIVATE chernobog_mba_smt_core
                                                                      cobra-core)
        target_compile_features(chernobog_mba_cobra_fault_tests PRIVATE cxx_std_23)
        add_test(NAME chernobog.mba_cobra_faults COMMAND chernobog_mba_cobra_fault_tests)
        add_library(
            chernobog_mba_cobra_sdk_bridge MODULE
            tests/ida_mba_cobra_sdk_bridge.cpp src/deobf/analysis/ast.cpp
            "${_cobra_fixture_header}")
        target_include_directories(
            chernobog_mba_cobra_sdk_bridge PRIVATE "${CMAKE_CURRENT_BINARY_DIR}"
                                                   "${CMAKE_CURRENT_BINARY_DIR}/include")
        target_include_directories(chernobog_mba_cobra_sdk_bridge SYSTEM
                                   PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
        target_link_libraries(chernobog_mba_cobra_sdk_bridge PRIVATE chernobog_mba_sdk
                                                                     idasdk::plugin)
        target_compile_features(chernobog_mba_cobra_sdk_bridge PRIVATE cxx_std_17)
        set_target_properties(chernobog_mba_cobra_sdk_bridge PROPERTIES PREFIX "")
        add_library(chernobog_mba_d810_sdk_bridge MODULE tests/ida_mba_d810_sdk_bridge.cpp
                                                         src/deobf/analysis/ast.cpp)
        target_include_directories(chernobog_mba_d810_sdk_bridge
                                   PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/include")
        target_include_directories(chernobog_mba_d810_sdk_bridge SYSTEM
                                   PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
        target_link_libraries(chernobog_mba_d810_sdk_bridge PRIVATE chernobog_mba_sdk
                                                                    idasdk::plugin)
        target_compile_features(chernobog_mba_d810_sdk_bridge PRIVATE cxx_std_17)
        set_target_properties(chernobog_mba_d810_sdk_bridge PROPERTIES PREFIX "")
        add_executable(chernobog_mba_d810_runtime_fixture tests/mba_d810_runtime_fixture.c)
        set_target_properties(chernobog_mba_d810_runtime_fixture
                              PROPERTIES INTERPROCEDURAL_OPTIMIZATION FALSE)
        if(MSVC)
            target_compile_options(chernobog_mba_d810_runtime_fixture PRIVATE /Od)
        else()
            target_compile_options(chernobog_mba_d810_runtime_fixture PRIVATE -O0)
        endif()
        add_test(NAME chernobog.mba_d810_runtime_fixture COMMAND chernobog_mba_d810_runtime_fixture)
        add_executable(chernobog_mba_cobra_runtime_fixture tests/mba_cobra_runtime_fixture.c)
        # Preserve the MBA expressions for installed-plugin acceptance. The independent oracle
        # compiles captured output separately with UBSan.
        set_target_properties(chernobog_mba_cobra_runtime_fixture
                              PROPERTIES INTERPROCEDURAL_OPTIMIZATION FALSE)
        if(MSVC)
            target_compile_options(chernobog_mba_cobra_runtime_fixture PRIVATE /Od)
        else()
            target_compile_options(chernobog_mba_cobra_runtime_fixture PRIVATE -O0)
        endif()

    endif()

    add_executable(chernobog_symbolic_executor_tests tests/symbolic_executor_tests.cpp
                                                     src/deobf/analysis/z3_solver.cpp)
    target_include_directories(chernobog_symbolic_executor_tests
                               PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_include_directories(chernobog_symbolic_executor_tests SYSTEM
                               PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    target_link_libraries(chernobog_symbolic_executor_tests PRIVATE libz3 idasdk::plugin)
    target_compile_features(chernobog_symbolic_executor_tests PRIVATE cxx_std_17)
    set(CHERNOBOG_EXECUTOR_PRELUDE "${CMAKE_CURRENT_SOURCE_DIR}/tests/symbolic_executor_hexdsp.h")
    if(MSVC)
        target_compile_options(chernobog_symbolic_executor_tests
                               PRIVATE /W4 "/FI${CHERNOBOG_EXECUTOR_PRELUDE}")
    else()
        target_compile_options(
            chernobog_symbolic_executor_tests PRIVATE -Wall -Wextra -Wpedantic -include
                                                      "${CHERNOBOG_EXECUTOR_PRELUDE}")
    endif()
    add_test(NAME chernobog.symbolic_executor COMMAND chernobog_symbolic_executor_tests)

    # The rules of src/symbolic/ida for micro instructions and x86 instructions. The test has its
    # own small part of Hex-Rays, too.
    add_executable(
        chernobog_symbolic_rule_tests
        tests/symbolic_rule_tests.cpp src/symbolic/ida/instructions.cpp
        src/symbolic/ida/registers.cpp src/symbolic/ida/x86_rules.cpp)
    target_include_directories(chernobog_symbolic_rule_tests
                               PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(chernobog_symbolic_rule_tests PRIVATE chernobog::symbolic idasdk::plugin)
    target_compile_features(chernobog_symbolic_rule_tests PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(chernobog_symbolic_rule_tests
                               PRIVATE /W4 "/FI${CHERNOBOG_EXECUTOR_PRELUDE}")
    else()
        target_compile_options(
            chernobog_symbolic_rule_tests PRIVATE -Wall -Wextra -Wpedantic -include
                                                  "${CHERNOBOG_EXECUTOR_PRELUDE}")
    endif()
    add_test(NAME chernobog.symbolic_rules COMMAND chernobog_symbolic_rule_tests)
    foreach(_test chernobog.symbolic_executor chernobog.symbolic_rules)
        if(APPLE)
            set_tests_properties(${_test} PROPERTIES ENVIRONMENT "DYLD_LIBRARY_PATH=${IDA_LIB_DIR}")
        elseif(UNIX)
            set_tests_properties(${_test} PROPERTIES ENVIRONMENT "LD_LIBRARY_PATH=${IDA_LIB_DIR}")
        endif()
    endforeach()

    add_executable(chernobog_mba_diagnostics_tests tests/mba_diagnostics_tests.cpp
                                                   src/deobf/analysis/mba_diagnostics.cpp)
    target_include_directories(chernobog_mba_diagnostics_tests
                               PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(chernobog_mba_diagnostics_tests PRIVATE cxx_std_17)
    target_link_libraries(chernobog_mba_diagnostics_tests PRIVATE ${_chernobog_thread_libraries})
    add_test(NAME chernobog.mba_diagnostics COMMAND chernobog_mba_diagnostics_tests)

    # Compile and execute the exact statically-registered MBA catalog through its fail-closed Z3
    # verifier. Only the catalog's IDA-independent runtime is linked, avoiding unrelated plugin
    # initializers in the SDK stub test.
    add_executable(
        chernobog_catalog_tests
        tests/catalog_tests.cpp
        src/deobf/analysis/ast.cpp
        src/deobf/analysis/ast_builder.cpp
        src/deobf/analysis/match_capture.cpp
        src/deobf/analysis/mba_diagnostics.cpp
        src/deobf/analysis/pattern_storage.cpp
        src/deobf/rules/pattern_rule.cpp
        src/deobf/rules/rule_verifier.cpp
        src/deobf/rules/rule_registry.cpp
        src/deobf/rules/rules_add.cpp
        src/deobf/rules/rules_sub.cpp
        src/deobf/rules/rules_xor.cpp
        src/deobf/rules/rules_and.cpp
        src/deobf/rules/rules_or.cpp
        src/deobf/rules/rules_misc.cpp)
    target_include_directories(chernobog_catalog_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_include_directories(chernobog_catalog_tests SYSTEM PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    target_link_libraries(chernobog_catalog_tests PRIVATE libz3 idasdk::plugin)
    target_compile_definitions(chernobog_catalog_tests PRIVATE CHERNOBOG_CATALOG_TEST=1)

    # This executable has no IDA kernel, so the Hex-Rays dispatcher behind HEXDSP does not exist and
    # calling it jumps to an arbitrary address. Force-include the replacement into every translation
    # unit rather than editing individual headers: the SDK expands HEXDSP inside inline functions,
    # so a partial opt-in would give this target two definitions of the same inline function.
    set(CHERNOBOG_CATALOG_PRELUDE "${CMAKE_CURRENT_SOURCE_DIR}/tests/catalog_hexdsp.h")
    if(MSVC)
        target_compile_options(chernobog_catalog_tests PRIVATE "/FI${CHERNOBOG_CATALOG_PRELUDE}")
    else()
        target_compile_options(chernobog_catalog_tests
                               PRIVATE "SHELL:-include ${CHERNOBOG_CATALOG_PRELUDE}")
    endif()
    set_property(
        TARGET chernobog_catalog_tests
        APPEND
        PROPERTY LINK_DEPENDS "${CHERNOBOG_CATALOG_PRELUDE}")
    target_compile_features(chernobog_catalog_tests PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(chernobog_catalog_tests PRIVATE /W4)
    else()
        target_compile_options(
            chernobog_catalog_tests
            PRIVATE -Wall -Wextra -Wpedantic -Wshadow
                    "SHELL:-Wno-unused-parameter -Wno-unused-function -Wno-sign-compare")
    endif()
    add_test(NAME chernobog.mba_catalog COMMAND chernobog_catalog_tests)
    add_test(
        NAME chernobog.mba_match_replay
        COMMAND
            ${Python3_EXECUTABLE} -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/mba_match_replay_tests.py"
            $<TARGET_FILE:chernobog_catalog_tests>)
    if(APPLE)
        set_tests_properties(chernobog.mba_catalog chernobog.mba_match_replay
                             PROPERTIES ENVIRONMENT "DYLD_LIBRARY_PATH=${IDA_LIB_DIR}")
    elseif(UNIX)
        set_tests_properties(chernobog.mba_catalog chernobog.mba_match_replay
                             PROPERTIES ENVIRONMENT "LD_LIBRARY_PATH=${IDA_LIB_DIR}")
    endif()
endif()

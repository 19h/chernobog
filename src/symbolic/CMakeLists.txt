# Formulas that describe a whole function. The library needs neither IDA nor its SDK.
add_library(
    chernobog_symbolic_core STATIC
    code/builder.cpp
    code/code.cpp
    code/fixed.cpp
    code/helpers.cpp
    code/machine.cpp
    code/number.cpp
    code/text.cpp)
add_library(chernobog::symbolic ALIAS chernobog_symbolic_core)
target_include_directories(chernobog_symbolic_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/..")

# What functions calculate, as terms, and questions about them for Z3.
add_library(
    chernobog_symbolic_terms STATIC
    explore/cases.cpp
    explore/describe.cpp
    explore/explorer.cpp
    explore/graph.cpp
    explore/insert.cpp
    explore/model.cpp
    explore/model_machine.cpp
    explore/split.cpp
    explore/ways.cpp
    explore/witness.cpp
    memory/changes.cpp
    memory/regions.cpp
    memory/resolve.cpp
    memory/rules.cpp
    print/assumed.cpp
    print/expression.cpp
    print/find.cpp
    print/formulas.cpp
    print/names.cpp
    print/outline.cpp
    print/paths.cpp
    print/solver_text.cpp
    print/structure.cpp
    print/tidy.cpp
    print/variables.cpp
    print/view.cpp
    print/writer.cpp
    prove/question.cpp
    prove/search.cpp
    recordings/results.cpp
    simplify/conditions.cpp
    simplify/shorten.cpp
    simplify/sums.cpp
    terms/deadline.cpp
    terms/evaluate.cpp
    terms/ranges.cpp
    terms/rules.cpp
    terms/state.cpp
    terms/terms.cpp
    work/label_job.cpp
    work/thread.cpp
    work/view_job.cpp)
target_link_libraries(
    chernobog_symbolic_terms
    PUBLIC chernobog_symbolic_core
    PRIVATE libz3 chernobog_mba_smt_core ${_chernobog_thread_libraries})
target_include_directories(chernobog_symbolic_terms SYSTEM PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})

# The comparison with execution recordings.
add_library(
    chernobog_symbolic_recordings STATIC
    recordings/function_check.cpp
    recordings/labels.cpp
    recordings/recorded_calls.cpp
    recordings/recorded_registers.cpp
    recordings/recorded_ways.cpp
    recordings/translation_check.cpp
    recordings/view_labels.cpp)
target_link_libraries(chernobog_symbolic_recordings PUBLIC chernobog_symbolic_terms
                                                           chernobog::trace)

foreach(_library IN ITEMS chernobog_symbolic_core chernobog_symbolic_terms
                          chernobog_symbolic_recordings)
    target_compile_features(${_library} PUBLIC cxx_std_17)
    # They become a part of the plugin, too.
    set_target_properties(
        ${_library}
        PROPERTIES CXX_VISIBILITY_PRESET hidden
                   VISIBILITY_INLINES_HIDDEN ON
                   POSITION_INDEPENDENT_CODE ON)
    if(MSVC)
        target_compile_options(${_library} PRIVATE /W4)
    else()
        target_compile_options(${_library} PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
    endif()
endforeach()

if(BUILD_TESTING)
    get_filename_component(_symbolic_tests "${CMAKE_CURRENT_SOURCE_DIR}/../../tests" ABSOLUTE)
    add_executable(chernobog_symbolic_code_tests "${_symbolic_tests}/symbolic_code_tests.cpp")
    target_link_libraries(chernobog_symbolic_code_tests PRIVATE chernobog::symbolic)
    add_test(NAME chernobog.symbolic_code COMMAND chernobog_symbolic_code_tests)
    add_executable(chernobog_symbolic_helper_tests "${_symbolic_tests}/symbolic_helper_tests.cpp")
    target_link_libraries(chernobog_symbolic_helper_tests PRIVATE chernobog::symbolic)
    add_test(NAME chernobog.symbolic_helpers COMMAND chernobog_symbolic_helper_tests)
    find_package(Threads REQUIRED)
    add_executable(chernobog_symbolic_expected_tests
                   "${_symbolic_tests}/symbolic_expected_tests.cpp")
    target_link_libraries(chernobog_symbolic_expected_tests PRIVATE chernobog_symbolic_terms
                                                                    Threads::Threads)
    add_test(NAME chernobog.symbolic_expected COMMAND chernobog_symbolic_expected_tests
                                                      "${_symbolic_tests}/fixtures/symbolic")
    add_executable(chernobog_symbolic_explore_tests "${_symbolic_tests}/symbolic_explore_tests.cpp")
    target_link_libraries(chernobog_symbolic_explore_tests PRIVATE chernobog_symbolic_terms libz3
                                                                   Threads::Threads)
    target_include_directories(chernobog_symbolic_explore_tests SYSTEM
                               PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    add_test(NAME chernobog.symbolic_explore COMMAND chernobog_symbolic_explore_tests)
    add_executable(chernobog_symbolic_fixed_tests "${_symbolic_tests}/symbolic_fixed_tests.cpp")
    target_link_libraries(chernobog_symbolic_fixed_tests PRIVATE chernobog_symbolic_recordings)
    add_test(NAME chernobog.symbolic_fixed
             COMMAND chernobog_symbolic_fixed_tests "${_symbolic_tests}/fixtures/symbolic"
                     "${_symbolic_tests}/fixtures/trace")
    add_executable(chernobog_symbolic_function_tests
                   "${_symbolic_tests}/symbolic_function_tests.cpp")
    target_link_libraries(chernobog_symbolic_function_tests PRIVATE chernobog_symbolic_recordings)
    add_test(NAME chernobog.symbolic_functions
             COMMAND chernobog_symbolic_function_tests "${_symbolic_tests}/fixtures/symbolic/pair"
                     "${_symbolic_tests}/fixtures/trace")
    add_executable(chernobog_symbolic_job_tests "${_symbolic_tests}/symbolic_job_tests.cpp")
    target_link_libraries(chernobog_symbolic_job_tests PRIVATE chernobog_symbolic_terms
                                                               Threads::Threads)
    add_test(NAME chernobog.symbolic_jobs COMMAND chernobog_symbolic_job_tests
                                                  "${_symbolic_tests}/fixtures/symbolic")
    add_executable(chernobog_symbolic_memory_tests "${_symbolic_tests}/symbolic_memory_tests.cpp")
    target_link_libraries(chernobog_symbolic_memory_tests PRIVATE chernobog_symbolic_terms
                                                                  Threads::Threads)
    add_test(NAME chernobog.symbolic_memory COMMAND chernobog_symbolic_memory_tests)
    add_executable(chernobog_symbolic_print_tests "${_symbolic_tests}/symbolic_print_tests.cpp")
    target_link_libraries(chernobog_symbolic_print_tests PRIVATE chernobog_symbolic_terms)
    add_test(NAME chernobog.symbolic_print COMMAND chernobog_symbolic_print_tests)
    add_executable(chernobog_symbolic_profile_tests "${_symbolic_tests}/symbolic_profile_tests.cpp")
    target_link_libraries(chernobog_symbolic_profile_tests PRIVATE chernobog_symbolic_recordings)
    add_test(NAME chernobog.symbolic_profiles
             COMMAND chernobog_symbolic_profile_tests "${_symbolic_tests}/fixtures/symbolic/pair"
                     "${_symbolic_tests}/fixtures/trace" "${_symbolic_tests}/fixtures/symbolic/x87")
    add_executable(chernobog_symbolic_sample_tests "${_symbolic_tests}/symbolic_sample_tests.cpp")
    target_link_libraries(chernobog_symbolic_sample_tests PRIVATE chernobog_symbolic_recordings)
    add_test(NAME chernobog.symbolic_samples COMMAND chernobog_symbolic_sample_tests
                                                     "${_symbolic_tests}/fixtures/symbolic/samples")
    add_executable(chernobog_symbolic_simplify_tests
                   "${_symbolic_tests}/symbolic_simplify_tests.cpp")
    target_link_libraries(chernobog_symbolic_simplify_tests PRIVATE chernobog_symbolic_terms)
    add_test(NAME chernobog.symbolic_simplify COMMAND chernobog_symbolic_simplify_tests)
    add_executable(chernobog_symbolic_solver_text_tests
                   "${_symbolic_tests}/symbolic_solver_text_tests.cpp")
    target_link_libraries(chernobog_symbolic_solver_text_tests PRIVATE chernobog_symbolic_terms
                                                                       libz3 Threads::Threads)
    target_include_directories(chernobog_symbolic_solver_text_tests SYSTEM
                               PRIVATE ${CHERNOBOG_Z3_INCLUDE_DIRS})
    add_test(NAME chernobog.symbolic_solver_text COMMAND chernobog_symbolic_solver_text_tests)
    add_executable(chernobog_symbolic_term_tests "${_symbolic_tests}/symbolic_term_tests.cpp")
    target_link_libraries(chernobog_symbolic_term_tests PRIVATE chernobog_symbolic_terms
                                                                Threads::Threads)
    add_test(NAME chernobog.symbolic_terms COMMAND chernobog_symbolic_term_tests)
    add_executable(chernobog_symbolic_translation_tests
                   "${_symbolic_tests}/symbolic_translation_tests.cpp")
    target_link_libraries(chernobog_symbolic_translation_tests
                          PRIVATE chernobog_symbolic_recordings)
    add_test(
        NAME chernobog.symbolic_translation
        COMMAND chernobog_symbolic_translation_tests "${_symbolic_tests}/fixtures/symbolic/pair"
                "${_symbolic_tests}/fixtures/trace")

    # Compares the code of functions, which IDA wrote, with recordings; see
    # tests/symbolic_corpus.py.
    add_executable(chernobog_symbolic_check "${_symbolic_tests}/symbolic_check.cpp")
    target_link_libraries(chernobog_symbolic_check PRIVATE chernobog_symbolic_recordings)

    # One target for the programs of all tests above, and one label for the tests. A system that
    # does not build everything needs no list of them, in which one could be missing.
    get_property(
        _programs
        DIRECTORY
        PROPERTY BUILDSYSTEM_TARGETS)
    list(FILTER _programs INCLUDE REGEX "_tests$")
    add_custom_target(chernobog_symbolic_tests DEPENDS ${_programs})
    get_property(
        _tests
        DIRECTORY
        PROPERTY TESTS)
    set_property(
        TEST ${_tests}
        APPEND
        PROPERTY LABELS formulas)
endif()

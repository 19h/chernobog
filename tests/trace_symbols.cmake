# Fails when the bundled zstd decoder exports a name without the private prefix, or needs a name of
# zstd that it does not contain. Such a name could be bound to another copy in the same process.
execute_process(
    COMMAND "${NM}" -g "${OBJECT}"
    OUTPUT_VARIABLE symbols
    RESULT_VARIABLE result)
if(NOT result EQUAL 0)
    message(FATAL_ERROR "Cannot list the symbols of ${OBJECT}")
endif()
string(REGEX MATCHALL "[^\n]+" lines "${symbols}")
set(private 0)
foreach(line IN LISTS lines)
    # Undefined names have no address. They must come from the C library.
    if(line MATCHES "^ +U _?((ZSTD|HUF|FSE|HIST|XXH|ERR)_.*)$")
        message(SEND_ERROR "zstd name that is not defined: ${CMAKE_MATCH_1}")
    endif()
    if(NOT line MATCHES "^[0-9a-fA-F]+ [A-Za-z] _?(.+)$")
        continue()
    endif()
    set(name "${CMAKE_MATCH_1}")
    if(NOT name MATCHES "^chernobog_trace_")
        message(SEND_ERROR "zstd name without a prefix: ${name}")
    endif()
    math(EXPR private "${private} + 1")
endforeach()
if(private LESS 50)
    message(FATAL_ERROR "Found only ${private} symbols")
endif()

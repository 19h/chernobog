# Runs chernobog-trace and compares its output and exit status: -DTOOL, -DFIXTURES and -DWORK, a
# directory that can be overwritten. TOOL can be a list that starts with an emulator.
file(REMOVE_RECURSE "${WORK}")
file(MAKE_DIRECTORY "${WORK}")
# The cache of the user must not take part.
set(ENV{CHERNOBOG_TRACE_CACHE} "${WORK}/cache")

# expect(STATUS OUTPUT ARGUMENTS...) compares the whole standard output. An output that starts with
# "~" is a regular expression that has to match a part of the standard output or the messages.
function(expect status expected)
    execute_process(
        COMMAND ${TOOL} ${ARGN}
        RESULT_VARIABLE result
        OUTPUT_VARIABLE output
        ERROR_VARIABLE messages)
    list(JOIN ARGN " " command)
    if(NOT result EQUAL status)
        message(SEND_ERROR "${command}: status ${result} instead of ${status}\n${messages}")
    endif()
    if(expected MATCHES "^~(.*)$")
        set(pattern "${CMAKE_MATCH_1}")
        if(NOT "${output}${messages}" MATCHES "${pattern}")
            message(SEND_ERROR "${command}: no \"${pattern}\" in\n${output}${messages}")
        endif()
    elseif(NOT output STREQUAL expected)
        message(SEND_ERROR "${command}: got\n${output}instead of\n${expected}")
    endif()
endfunction()

string(CONCAT trace "INS 0x0000000000001000  x86_64   90\n"
              "INS 0x0000000000001001  x86_64   eb fd\n" "INS 0x0000000000001000  x86_64   90\n"
              "a damaged line\n" "INS 0x0000000000002000  x86_64   c3\n")
file(WRITE "${WORK}/user.txt" "${trace}")
string(CONCAT trace "INS 0x0000000000001000   50       | rsp = 0xfff8\n"
              "INS 0x0000000000001001   90       | \n" "INS 0x0000000000001002   0f 28 c1 | \n"
              "\tXMM0 := 0000000000000001_0000000000000002\n")
file(WRITE "${WORK}/machine.txt" "${trace}")
file(WRITE "${WORK}/other.txt" "This is not a trace.\n")

# Events
expect(
    0
    "event  lane  window  address  mode  bytes  flow        after_gap  before
0      0     0       0x1000   64    90     sequential  -
1      0     0       0x1001   64    ebfd   jump        -
2      0     0       0x1000   64    90     sequential  -
3      0     0       0x2000   64    c3     return      yes        kind=gap instructions=-
"
    events
    "${WORK}/user.txt")
string(CONCAT columns
              "event,lane,process,space,context,window,privilege,address,module,offset,mode,"
              "bytes,flow,target,taken,outcome,after_gap,registers,accesses,before,after\n")
expect(
    0
    "${columns}0,0,,,,0,,0x1000,,,64,90,sequential,,,,,,,,
2,0,,,,0,,0x1000,,,64,90,sequential,,,,,,,,
"
    events
    "${WORK}/user.txt"
    --address
    0x1000
    --format=csv)
string(
    CONCAT
        first
        "{\"event\":0,\"lane\":0,\"process\":null,\"space\":null,\"context\":null,\"window\":0,"
        "\"privilege\":null,\"address\":\"0x1000\",\"module\":null,\"offset\":null,\"mode\":null,"
        "\"bytes\":\"50\",\"flow\":\"sequential\",\"target\":null,\"taken\":null,"
        "\"outcome\":null,\"after_gap\":null,\"registers\":{\"rsp\":\"0xfff8\"},"
        "\"accesses\":null,\"before\":[],\"after\":[]}")
expect(
    0
    "{\"schema\":1,\"rows\":[${first}],\"next\":1}\n"
    events
    "${WORK}/machine.txt"
    --limit
    1
    --format
    json)
expect(
    0
    "${first}\n"
    events
    "${WORK}/machine.txt"
    --limit
    1
    --format
    jsonl)
expect(0 "~xmm0=0x00000000000000010000000000000002\n$" events "${WORK}/machine.txt" --from 2)
expect(0 "~there is more. continue with --from 2\n$" events "${WORK}/user.txt" --limit 2)
expect(
    0
    "2\n"
    events
    "${WORK}/user.txt"
    --count
    --events
    1:3)
expect(
    0
    "2\n"
    events
    "${WORK}/user.txt"
    --count
    --events
    :2)
expect(2 "~--events: .3:3. is not a range of events" events "${WORK}/user.txt" --events 3:3)
expect(
    0
    "{\"schema\":1,\"count\":3}\n"
    events
    "${WORK}/user.txt"
    --count
    --address
    0x1000:0x1001
    --address
    4097:8193
    --format
    json
    --from
    1)
expect(0 "~^event  lane  process  space  [^\n]*  before  after\nchernobog-trace: " events
       "${WORK}/user.txt" --address 0x3000)

# Coverage and contexts
expect(
    0
    "address,size,executions,retired,versions
0x1000,1,2,,1
0x1001,2,1,,1
0x2000,1,1,,1
"
    coverage
    "${WORK}/user.txt"
    --format
    csv)
expect(
    0
    "begin   end     instructions  executions
0x1000  0x1003  2             3
0x2000  0x2001  1             1
"
    coverage
    "${WORK}/user.txt"
    --ranges)
expect(
    0
    "~\"address\":\"0x1001\".*\"next\":\"0x2000\""
    coverage
    "${WORK}/user.txt"
    --from
    0x1001
    --limit
    1
    --format
    json)
expect(
    0
    "lane  name            instructions  first  last\n0     unknown thread  4             0      3\n"
    contexts
    "${WORK}/user.txt")
expect(0 "window,lane,instructions,first,last\n0,0,4,0,3\n" windows "${WORK}/user.txt" --format csv)

# Processes, address spaces and images
set(programs "${FIXTURES}/programs.rxt")
set(machine "${FIXTURES}/machine.rxt")
expect(
    0
    "space,lane,process,program,path,translation,root,upper,tag,copy,instructions,first,last,end,status
0,0,100,0,/usr/bin/first,,,,,no,20,0,22,,
1,0,100,3,/usr/bin/second,,,,,no,2,23,24,exited,3
2,1,102,4,/usr/bin/first,,,,,yes,3,13,15,killed,4
"
    spaces
    "${programs}"
    --format
    csv)
expect(
    0
    "space  translation  root        upper       tag  instructions  first  last
0      no           -           -           -    3             0      14
1      yes          0x42000000  0x41000000  0    1             1      1
2      yes          0x43000000  0x41000000  1    4             3      6
3      yes          0x44000000  0x41000000  2    7             7      13
"
    spaces
    "${machine}")
# None is something else than not knowing them.
expect(4 "~does not tell which address spaces were used" spaces "${FIXTURES}/contexts.rxt")
execute_process(COMMAND ${TOOL} modules "${programs}" --format csv OUTPUT_VARIABLE modules)
# The third one was loaded again at another address.
if(NOT
   modules
   MATCHES
   "\n1,0,0,100,0x7f0000000000,0x3000,0x10000,no,elf,aabb,,/usr/lib/[^,]*,no,0,4\n2,0,0,100,0x7f0000100000,0x3000,0x10000,no,elf,aabb,,/usr/lib/[^,]*,no,7,22\n3,0,1,100,0x400000,0x2000,0x400000,yes,elf,,(22)+,/usr/bin/second,no,23,24\n4,1,2,102,0x558123400000,.*,yes,13,15\n"
)
    message(SEND_ERROR "modules: got\n${modules}")
endif()
expect(
    0
    "~\"module\":0,\"lane\":0,\"space\":null,\"process\":null,\"base\":\"0xffff800080000000\".*does not tell which other modules were loaded"
    modules
    "${machine}"
    --format
    json)
expect(4 "~does not tell which modules were loaded" modules "${FIXTURES}/contexts.rxt")
expect(
    0
    "lane  name         process  context  instructions  first  last  end     status
0     process 100  100      0        11            0      10    -       -
0     process 100  100      100      10            12     24    -       -
0     process 100  100      101      1             11     11    exited  0
1     process 102  102      102      3             13     15    -       -
"
    contexts
    "${programs}")
expect(
    0
    "~^${columns}2,0,100,0,0,0,,0x7f0000000500,1,0x500,64,90,sequential,,,retired,no,,,[^\n]*
7,0,100,0,0,0,,0x7f0000100500,2,0x500,64,90,sequential,,,retired,no,,,[^\n]*
14,1,102,2,102,0,,0x7f0000100500,5,0x500,64,90,sequential,,,retired,no,,,,
$"
    events
    "${programs}"
    --module
    1
    --module
    2
    --module
    5
    --address
    0x500
    --format
    csv)
expect(
    0
    "offset,size,executions,retired,versions\n0x500,1,3,3,1\n0x501,1,2,2,1\n"
    coverage
    "${programs}"
    --module
    1
    --module
    2
    --module
    5
    --format
    csv)
expect(
    0
    "begin_offset  end_offset  instructions  executions  retired
0x1000        0x1003      2             2           2
"
    coverage
    "${programs}"
    --module
    3
    --ranges)
expect(
    0
    "4\n"
    events
    "${machine}"
    --space
    2
    --count)
expect(
    0
    "1\n"
    events
    "${machine}"
    --space
    2
    --space
    3
    --module
    0
    --address
    0x2480
    --count)
expect(
    0
    "~\"space\":0,\"context\":1,\"window\":0,\"privilege\":1,\"address\":\"0x40200000\",\"module\":null,\"offset\":null"
    events
    "${machine}"
    --from
    2
    --limit
    1
    --format
    json)
expect(2 "~there is no such module" events "${programs}" --module 6)
expect(2 "~there is no such address space" events "${programs}" --space 3)
expect(4 "~does not tell which modules were loaded" events "${WORK}/user.txt" --module 0)
expect(4 "~does not tell which address spaces were used" events "${WORK}/user.txt" --space 0)
expect(4 "~does not tell which address spaces were used" spaces "${WORK}/user.txt")
expect(2 "~--module: there is no such number" events "${programs}" --module 4294967296)
expect(2 "~--module does not fit spaces" spaces "${programs}" --module 0)

# Types, and what happened between instructions
string(
    CONCAT rows
           "3,0,100,0,0,0,,0x7f0000000501,1,0x501,64,c3,return,0x558123401001,,retired,no,,,,\n"
           "8,0,100,0,0,0,,0x7f0000100501,2,0x501,64,c3,return,0x558123401001,,retired,no,,,,\n"
           "15,1,102,2,102,0,,0x558123401004,4,0x1004,64,0f0b,sequential,,,faulted,no,,,,"
           "kind=process-ended process=102 end=killed status=4\n"
           "17,0,100,0,100,0,,0x558123401006,0,0x1006,64,8a00,sequential,,,faulted,no,,,"
           "\"kind=system-call context=100 number=10 name=mprotect "
           "arguments=0x558123401000,0x1000,0x7; kind=protected address=0x558123401000 size=0x1000 "
           "access=rwx shared=no; kind=system-return context=100 number=10 value=0x0 failed=no\",\n"
)
expect(
    0
    "${columns}${rows}"
    events
    "${programs}"
    --type
    return
    --type
    faulted
    --format
    csv)
expect(
    0
    "~\"target\":\"0x558123401001\",\"taken\":null,.*\"before\":[[][]],\"after\":[[][]]"
    events
    "${programs}"
    --from
    3
    --limit
    1
    --format
    json)
expect(
    0
    "address         size  executions  retired  versions
0x7f0000000501  1     1           1        1
0x7f0000100501  1     1           1        1
"
    coverage
    "${programs}"
    --type
    return)
expect(
    0
    "offset  size  executions  retired  first  versions
0x1000  1     1           1        0      1
0x1001  2     8           8        1      1
0x1003  1     5           5        5      1
0x1006  2     2           1        17     1
"
    coverage
    "${programs}"
    --module
    0
    --first)
expect(
    0
    "1\n"
    events
    "${WORK}/user.txt"
    --type
    gap
    --count)
expect(2 "~\"ret\" is not one of call, .*, rewound\n" events "${programs}" --type ret)
expect(4 "~does not tell about \"privilege\"" events "${programs}" --type privilege)
expect(4 "~does not tell what kinds of instructions ran" events "${FIXTURES}/partial.rxt" --type
       call)
expect(
    0
    "3\n"
    events
    "${programs}"
    --process
    102
    --count)
expect(
    2
    "~the process never had one of these address spaces"
    events
    "${programs}"
    --process
    100
    --space
    2)
expect(2 "~there is no process 7" events "${programs}" --process 7)
expect(4 "~does not tell which processes ran" events "${machine}" --process 7)

# Ends of calls
expect(0 "~^event [^\n]*\nchernobog-trace: not found: the recording does not have the call\n$"
       events "${programs}" --call-of 3)
expect(
    0
    "{\"schema\":1,\"rows\":[],\"next\":null,\"certain\":null,\"reason\":\"the recording does not have the call\"}\n"
    events
    "${programs}"
    --call-of
    3
    --format
    json)
expect(2 "~event 3 is not a completed call" events "${programs}" --return-of 3)
expect(2 "~there is no event 25" events "${programs}" --call-of 25)
expect(4 "~does not tell which instructions follow each other" events "${WORK}/user.txt" --call-of
       3)
expect(
    2
    "~do not fit other options for events"
    events
    "${programs}"
    --call-of
    3
    --lane
    0)

# Paging backwards
expect(
    0
    "~^[^\n]*\n1 .*\n2 .*there is more. continue with --before 1\n$"
    events
    "${WORK}/user.txt"
    --before
    3
    --limit
    2)
expect(
    0
    "~\"rows\":.{\"event\":0,.*\"next\":null"
    events
    "${WORK}/user.txt"
    --before
    1
    --format
    json)

# Effects
expect(
    0
    "1\n"
    events
    "${WORK}/machine.txt"
    --count
    --changes
    xmm0)
expect(
    0
    "2\n"
    events
    "${WORK}/machine.txt"
    --count
    --changes
    rsp
    --changes
    xmm0)
expect(
    0
    "0\n"
    events
    "${WORK}/machine.txt"
    --count
    --changes
    rsp
    --address
    0x1001)
expect(4 "~does not have every change of rflags" events "${WORK}/machine.txt" --changes rflags)
expect(4 "~does not have the memory reads" events "${WORK}/user.txt" --reads 0x1000)
expect(4 "~does not have the memory writes" coverage "${FIXTURES}/x86_64.rxt" --writes
       0x1000:0x2000)
expect(
    0
    "event  lane  context  window  address   mode  bytes             flow        registers  accesses
2      0     0        0       0x401048  64    6b6bb561796f51c7  sequential             read 0x1079[4]=0x3020303; read 0x1091[4]=0x1000303; read 0x10a9[4]=0x2010103; read 0x10c1[4]=0x2000003; read 0x10d9[4]=0x2010102
"
    events
    "${FIXTURES}/x86_64.rxt"
    --reads
    0x10dc
    --events
    0:6)

# Registers and memory at an event
expect(
    0
    "address  size  bytes     source  missing   from  certain
0x1079   4     43434243  read    -         92    no
0x107d   20    -         -       left-out  72    -
0x1091   4     43434041  read    -         92    no
"
    memory
    "${FIXTURES}/x86_64.rxt"
    --event
    100
    --address
    0x1079:0x1095)
expect(
    0
    "{\"schema\":1,\"event\":100,\"moment\":\"after\",\"address\":\"0x107c\",\"size\":16,\
\"mapped\":null,\"rows\":[{\"address\":\"0x107c\",\"size\":1,\"bytes\":\"43\",\"source\":\"read\",\
\"missing\":null,\"from\":92,\"certain\":false},{\"address\":\"0x107d\",\"size\":15,\
\"bytes\":null,\"source\":null,\"missing\":\"left-out\",\"from\":72,\"certain\":null}],\
\"next\":null}
"
    memory
    "${FIXTURES}/x86_64.rxt"
    --event
    100
    --after
    --address
    0x107c
    --format
    json)
expect(
    0
    "~\nrbx,scalar,0x1079,0x1079,no\n"
    registers
    "${FIXTURES}/x86_64.rxt"
    --event
    100
    --format
    csv)
expect(
    0
    "~{\"register\":\"ebx\",\"before\":\"0x1079\",\"after\":\"0x1079\"},{\
\"register\":\"bx\",\"before\":\"0x1079\",\"after\":\"0x1079\"},{\
\"register\":\"bl\",\"before\":\"0x79\",\"after\":\"0x79\"},{\
\"register\":\"bh\",\"before\":\"0x10\",\"after\":\"0x10\"}"
    registers
    "${FIXTURES}/x86_64.rxt"
    --event
    100
    --parts
    --format
    json)
expect(0 "~not have everything that changes registers" registers "${FIXTURES}/x86_64.rxt" --event 5)
expect(
    0
    "event  kind   context  instruction  address  physical_address  size  bytes
299    write  0        0x10c        0x13c6   0x53c6            16    b49d1e9c5d7fe9122802b007fbf43781
"
    memory
    "${FIXTURES}/paged.rxt"
    --event
    300
    --address
    0x13d4:0x13d6
    --uses
    write
    --before
    300
    --limit
    1)
expect(
    2
    "~is not one of read, write, change, gap, all"
    memory
    "${FIXTURES}/paged.rxt"
    --event
    300
    --address
    0x13d4
    --uses
    reads)
expect(
    2
    "~need --uses"
    memory
    "${FIXTURES}/paged.rxt"
    --event
    300
    --address
    0x13d4
    --limit
    1)
expect(
    2
    "~--after does not fit --uses"
    memory
    "${FIXTURES}/paged.rxt"
    --event
    300
    --address
    0x13d4
    --uses
    all
    --after)
expect(2 "~registers needs --event" registers "${FIXTURES}/x86_64.rxt")
expect(2 "~there is no event 3600" registers "${FIXTURES}/x86_64.rxt" --event 3600)
expect(
    2
    "~--address does not fit registers"
    registers
    "${FIXTURES}/x86_64.rxt"
    --event
    1
    --address
    1)
# Physical memory of a machine
expect(
    0
    "address  physical_address  size  bytes  source  missing  from  certain
0x13d4   0x53d4            2     3781   write   -        299   yes
0x13d6   0x53d6            2     -      -       changed  297   -
"
    memory
    "${FIXTURES}/paged.rxt"
    --event
    300
    --address
    0x13d4:0x13d8)
expect(
    0
    "{\"schema\":1,\"event\":300,\"moment\":\"before\",\"physical_address\":\"0x53d4\",\"size\":4,\
\"mapped\":null,\"rows\":[{\"physical_address\":\"0x53d4\",\"size\":2,\"bytes\":\"3781\",\
\"source\":\"write\",\"missing\":null,\"from\":299,\"certain\":true},{\
\"physical_address\":\"0x53d6\",\"size\":2,\"bytes\":null,\"source\":null,\
\"missing\":\"changed\",\"from\":297,\"certain\":null}],\"next\":null}
"
    memory
    "${FIXTURES}/paged.rxt"
    --event
    300
    --physical-address
    0x53d4:0x53d8
    --format
    json)
expect(
    0
    "address,physical_address,size,bytes,source,missing,from,certain\n0x2000,,16,,,no-page,,\n"
    memory
    "${FIXTURES}/paged.rxt"
    --event
    300
    --address
    0x2000
    --format
    csv)
expect(
    0
    "160\n"
    events
    "${FIXTURES}/paged.rxt"
    --type
    page
    --count)
expect(
    0
    "220\n"
    events
    "${FIXTURES}/paged.rxt"
    --type
    stored
    --count)
expect(
    0
    "~{\"kind\":\"stored\",\"physical_address\":\"0x5d8\",\"size\":\"0x8\",\"known\":true},\
{\"kind\":\"page\",\"address\":\"0x0\",\"tables\":\"root\",\"physical_address\":\"0x6000\",\
\"device\":false}"
    events
    "${FIXTURES}/paged.rxt"
    --limit
    1
    --format
    json)
expect(
    4
    "~does not tell about physical memory"
    memory
    "${FIXTURES}/memory.rxt"
    --event
    3
    --physical-address
    0)
expect(
    2
    "~memory needs one --address or --physical-address"
    memory
    "${FIXTURES}/paged.rxt"
    --event
    3
    --address
    0
    --physical-address
    0)
expect(4 "~page" events "${FIXTURES}/memory.rxt" --type page)
expect(2 "~memory needs one --address" memory "${FIXTURES}/x86_64.rxt" --event 1)
expect(
    2
    "~at most 65536 bytes"
    memory
    "${FIXTURES}/x86_64.rxt"
    --event
    1
    --address
    0:0x10001)
# Checkpoints
expect(
    0
    "physical_address  size  bytes                             source    from  certain
0x40              16    93be3bc92af6d74442681434c845914a  contents  1     yes
"
    memory
    "${FIXTURES}/checkpoints.rxt"
    --event
    20
    --physical-address
    0x40)
expect(
    0
    "physical_address,size,bytes,source,missing,from,certain
0x7ff0,16,57b1043a9281f6f9f875251f8d28dc47,later-contents,,1,yes
"
    memory
    "${FIXTURES}/checkpoints.rxt"
    --event
    0
    --physical-address
    0x7ff0
    --format
    csv)
expect(
    0
    "~{\"kind\":\"system-registers\",\"context\":0,\"registers\":{\"root\":\"0x0\"}},\
{\"kind\":\"contents\",\"physical_address\":\"0x0\",\"size\":\"0x8000\"}"
    events
    "${FIXTURES}/checkpoints.rxt"
    --type
    system-registers
    --limit
    1
    --format
    json)
expect(
    0
    "~{\"kind\":\"contents\",\"address\":\"0x3003b\",\"size\":\"0x200000000\"}"
    events
    "${FIXTURES}/contents.rxt"
    --type
    contents
    --limit
    2
    --format
    json)
expect(4 "~has no registers" registers "${FIXTURES}/contexts.rxt" --event 1)
expect(
    4
    "~has no memory accesses"
    memory
    "${FIXTURES}/contexts.rxt"
    --event
    1
    --address
    1)

# Values
set(values values "${FIXTURES}/checkpoints.rxt" --address 0x104 --of)
expect(
    0
    "known: 51
unknown: 1
absent: 0
different: 0
distinct: 6
size: 8
lowest: 0x100
highest: 0x114
lowest_signed: 0x100
highest_signed: 0x114
first: 2
last: 292
value  count  percent  first
0x114  11     21.568   5
0x100  9      17.647   3
"
    ${values}
    next
    --limit
    2)
expect(
    0
    "value,offset,count,percent,first\n0x110,,6,11.764,24\n"
    ${values}
    next
    --from
    5
    --format
    csv)
expect(
    0
    "event,place,state,value,offset\n2,0,known,0x0,\n2,1,absent,,\n"
    ${values}
    x1
    --of
    write:1
    --history
    --limit
    1
    --format
    csv)
expect(
    0
    "~\"rows\":.{\"event\":3,\"place\":0,\"state\":\"known\",\"value\":\"0x0\",\"offset\":null}.,\"next\":3}"
    ${values}
    ra
    --history
    --before
    5
    --limit
    1
    --format
    json)
expect(
    4
    "~which instructions follow each other"
    values
    "${FIXTURES}/x86_64.rxt"
    --address
    0x4010c3
    --of
    next)
expect(2 "~\"x1:x\" is neither" ${values} x1:x)
expect(2 "~--before needs --history" ${values} x1 --before 5)
expect(2 "~values needs --of" values "${FIXTURES}/checkpoints.rxt" --address 0x104)
expect(2 "~the --address of one instruction" values "${FIXTURES}/checkpoints.rxt" --of x1)
expect(2 "~--history does not fit events" events "${FIXTURES}/checkpoints.rxt" --history)

# Calls
set(calls calls "${FIXTURES}/calls.rxt")
expect(0 "~\n1 +0 +start +unfinished +yes .* 24 +9 +5\n$" ${calls})
expect(0 "~\n5 .* 10 .* 0x7f0000001000 +1 +0x1000 .*\n6 .*name=fill arguments=.*\n7 .* left "
       ${calls} --by 4)
expect(0 "~\n5 .*\n4 .*\n1 [^\n]*\n$" ${calls} --at 13)
expect(
    0
    "~continue with --from 2"
    ${calls}
    --by
    1
    --limit
    2)
expect(
    0
    "~\n9 [^\n]*\n$"
    ${calls}
    --by
    1
    --from
    4)
expect(
    0
    "count  first  last  indirect  process  site            site_module  site_offset  address         module  offset
2      1      5     no        7        0x558123401001  0            0x1001       0x558123401100  0       0x1100
"
    ${calls}
    --count
    --module
    0
    --address
    0x1100)
expect(
    0
    "~\n1 [^\n]* 0x120b [^\n]*\n$"
    ${calls}
    --count
    --site-module
    0
    --site
    0x120b)
expect(
    0
    "~\n2 +call .*\n6 +call .*\n19 +jump "
    ${calls}
    --module
    0
    --address
    0x1100)
expect(
    0
    "~\n6 +call [^\n]*\n$"
    ${calls}
    --module
    0
    --address
    0x1100
    --events
    5:10)
expect(2 "~there is no event 24" ${calls} --at 24)
expect(2 "~there is no invocation 10" ${calls} --by 10)
expect(
    2
    "~--lane does not fit --at and --by"
    ${calls}
    --by
    1
    --lane
    0)
expect(
    2
    "~--at does not fit --by"
    ${calls}
    --at
    1
    --limit
    3)
expect(2 "~--space needs --address" ${calls} --space 0)
expect(2 "~--site and --site-module need --count" ${calls} --site 1)
expect(4 "~which instructions follow each other" calls "${FIXTURES}/x86_64.rxt")
# JSON also tells what is known about all rows.
expect(
    0
    "~^{\"schema\":1,\"count\":25,\"rows\":..\"count\":8,.*,\"next\":1}\n$"
    calls
    "${FIXTURES}/pair-a.rxt"
    --count
    --limit
    1
    --format
    json)

# Texts
set(strings strings "${FIXTURES}/strings.rxt")
expect(0 "4\n" ${strings} --count)
expect(0 "~\n3 +3 +7 +secret key +utf-8 .*\n9 .*\n14 .*\n17 +17 +17 +HOME=/root [^\n]*\n$"
       ${strings})
# A row with characters of two bytes has the same width as the others.
expect(0 "~\n9      9      11    Grüne Tinte  utf-16le  0x7f0000100010 " ${strings} --encoding
       utf-16le)
expect(0 "~\n3 +3 +7 +secret key [^\n]* 13 +write\n$" ${strings} --text KEY --lifetime)
expect(
    0
    "~\n6 +3 +7 +secret key [^\n]*\n$"
    ${strings}
    --module
    0
    --address
    0x1200)
expect(0 "~\n3 [^\n]* 2\n$" ${strings} --within 2)
expect(0 "~\n6 [^\n]* 3\n$" ${strings} --within 3)
expect(0 "2\n" ${strings} --memory 0x558123402009:0x558123402100 --count)
expect(0 "0\n" ${strings} --memory 0x55812340200b --count)
expect(0 "~\n9 [^\n]*\n14 [^\n]*\n$" ${strings} --complete --least 11)
expect(
    0
    "~continue with --from 3"
    ${strings}
    --from
    2
    --limit
    1)
expect(0 "~\"text\":\"HOME=/root\"[^\n]*\"complete\":false,\"cut\":false,\"begin\":\"unknown\""
       ${strings} --format jsonl)
expect(
    0
    "~^{\"schema\":1,\"count\":4,\"limited\":false,\"rows\":..*,\"next\":1}\n$"
    ${strings}
    --limit
    1
    --format
    json)
expect(2 "~there is no invocation 6" ${strings} --within 6)
expect(2 "~utf-7" ${strings} --encoding utf-7)
expect(2 "~--text does not fit events" events "${FIXTURES}/strings.rxt" --text key)
expect(4 "~no memory accesses" strings "${FIXTURES}/programs.rxt")

# Allocations. The program is heap.c, and image 1 is a process that it forked.
set(heap allocations "${FIXTURES}/heap.rxt")
set(names --allocator malloc=0x201160 --allocator free=0x2011c0)
set(all ${names} --allocator calloc=0x2011f0 --allocator realloc=0x201230)
expect(0 "11\n" ${heap} ${all} --count)
expect(0 "~\n0x202610 +24 +released +27 +52 +malloc +8 +0x2012bd +0 +0x12bd +3 +free +0x2012a3 +0 "
       ${heap} ${all})
expect(0 "~\n0x2026d0 +- +released-again +- +1038 [^\n]*\n$" ${heap} ${all})
expect(0 "~\n0x2026d0 +300 [^\n]* yes +1 [^\n]*\n0x2026d0 +290 [^\n]* no +1 [^\n]*\n0x202610 +16 "
       ${heap} ${all})
expect(
    0
    "8\n"
    ${heap}
    --allocator
    malloc=0+0x1160
    --allocator
    free=0+0x11c0
    --allocator
    calloc=0+0x11f0
    --allocator
    realloc=0+0x1230
    --count)
expect(
    0
    "3\n"
    ${heap}
    ${all}
    --at
    900
    --count)
expect(0 "~\n0x202610 +16 [^\n]*\n0x202810 +32 [^\n]*\n$" ${heap} ${all} --at 950)
expect(
    0
    "~\n0x202610 +24 +released [^\n]* yes +23\n$"
    ${heap}
    ${all}
    --at
    52
    --owner-of
    0x202627)
expect(
    0
    "~\n0x202610 +24 +released [^\n]* no +23\n$"
    ${heap}
    ${all}
    --at
    53
    --owner-of
    0x202627)
expect(
    0
    "3\n"
    ${heap}
    ${all}
    --state
    allocated
    --memory
    0x202600:0x202900
    --count)
expect(
    0
    "2\n"
    ${heap}
    ${all}
    --module
    0
    --address
    0x12fc
    --lane
    0
    --state
    released
    --count)
expect(
    0
    "3\n"
    ${heap}
    ${all}
    --least
    290
    --count)
expect(
    0
    "~continue with --from 3"
    ${heap}
    ${all}
    --from
    2
    --limit
    1)
expect(0 "~\"size\":null,\"state\":\"released-again\",\"from\":null,\"until\":1038," ${heap} ${all}
       --format jsonl)
expect(0 "~see --allocator" ${heap})
expect(2 "~mallox" ${heap} --allocator mallox=0x201160)
expect(2 "~--allocator" ${heap} --allocator malloc)
expect(2 "~no such module" ${heap} --allocator malloc=9+0x1160)
expect(2 "~lost" ${heap} ${all} --state lost)
expect(2 "~--owner-of" ${heap} ${all} --owner-of 0x202627)
expect(
    2
    "~--limit"
    ${heap}
    ${all}
    --at
    52
    --owner-of
    0x202627
    --limit
    1)
expect(2 "~there is no event 1054" ${heap} ${all} --at 1054)
expect(2 "~--state does not fit events" events "${FIXTURES}/heap.rxt" --state released)
expect(4 "~no registers" allocations "${FIXTURES}/programs.rxt" ${names})
expect(4 "~no registers" allocations "${FIXTURES}/programs.rxt")

# Code that the program makes or changes. The program is unpack.c.
set(code code "${FIXTURES}/unpack.rxt")
expect(0 "9\n" ${code} --count)
expect(0 "4\n" ${code} --changed --count)
expect(0 "5\n" ${code} --regions --count)
expect(0 "~\n0x201320 +0 +0x1320 +64 +b806000000 +2 +1 +189 +189 +instruction +185 +0x201314 +0 "
       ${code})
expect(0 "~\n0x7ffff7ffd000 +- +- +4 +2 +0x7ffff7ffd000 [^\n]* +2 +6 +49 +66 +instruction +36 "
       ${code} --regions)
expect(0 "~\"bytes\":\"c3\"[^\n]*\"written_by\":\"system\",\"written\":94,\"site\":null," ${code}
       --format jsonl)
expect(
    0
    "3\n"
    ${code}
    --unchanged
    --module
    0
    --address
    0x1320:0x1326
    --count)
# The instructions that wrote it.
expect(
    0
    "2\n"
    ${code}
    --unchanged
    --writes
    0x7ffff7ffd000:0x7ffff7ffd004
    --count)
expect(
    0
    "~continue with --from 3"
    ${code}
    --from
    2
    --limit
    1)
expect(2 "~--changed does not fit --unchanged" ${code} --changed --unchanged)
expect(2 "~--regions does not fit events" events "${FIXTURES}/unpack.rxt" --regions)

# Differences between two executions of pair.c, which only had other arguments.
set(pair compare "${FIXTURES}/pair-a.rxt" "${FIXTURES}/pair-b.rxt")
expect(0 "~\na: parts=1 instructions=619 complete=yes\nb: parts=1 instructions=728 complete=yes\n"
       ${pair})
expect(0 "~\ncode: same=22 varies=0 more=91 less=16 only_a=2 only_b=0 other=0\n" ${pair})
expect(0 "~\nbranches: same=3 varies=0 more=3 less=4 only_a=0 only_b=0 other=0\n" ${pair})
expect(0 "~\nfunctions: same=0 varies=0 more=4 less=2 only_a=0 only_b=0 other=1\n" ${pair})
expect(0
       "~\npath: pairs=1 [^\n]* same=452 differences=7 [^\n]*divergence=pair=0 kind=added image=0 "
       ${pair})
# Nothing differs from itself.
expect(
    0
    "~\ncode: same=131 varies=0 more=0 less=0 only_a=0 only_b=0 other=0\n.* same=619 differences=0 unmatched=0 interruptions=0 limited=no divergence=-\n$"
    compare
    "${FIXTURES}/pair-a.rxt"
    "${FIXTURES}/pair-a.rxt")
expect(0 "~\n0 +pair +/tmp/fixture/pair +digest +yes +yes +yes\n$" ${pair} --show images)
# The odd characters of "first text" and "abc", and those of "abc", "de" and "fgh".
expect(0 "~^[^\n]*\n0 +pair +0x11d0 +less +yes +5 +10 +16155.089 +0 +4 [^\n]* 4 +8 +10989.011 "
       ${pair} --show functions)
expect(0 "~\n0 +pair +0x1340 +other +yes +1 +47 " ${pair} --show functions)
# count > 10 is only true for the first argument of the second execution.
expect(0 "~\n0 +pair +0x1283 +more +yes +3 +0 +3 +0.000 [^\n]* 4 +1 +3 +0.250 " ${pair} --show
       branches)
expect(
    0
    "~^[^\n]*\n0 +pair +0x1287 [^\n]*\n0 +pair +0x1283 "
    ${pair}
    --show
    branches
    --ranked
    --address
    0x1280:0x1290)
expect(0 "~\n0 +pair +0x124c +0 +pair +0x11d8 +yes +less +yes +8 +0.615 [^\n]* 4 +0.500 " ${pair}
       --show calls)
expect(
    0
    "2\n"
    ${pair}
    --show
    calls
    --count
    --address
    0x124c)
# The first argument is longer by two characters. Then the longer one is not processed.
expect(
    0
    "~^[^\n]*\n0 +added +0 +pair +0x11f9 [^\n]* 64 +65 +0x2011fb +0 +4 [^\n]* 64 +65 +0x2011f0 +8 +4\n0 +added +0 +pair +0x1283 [^\n]* 69 +70 +0x201285 +165 [^\n]* 77 +78 +0x201298 +0 "
    ${pair}
    --show
    path)
expect(
    0
    "~^{\"schema\":1,\"rows\":.\"?.*\"kind\":\"same\",\"image\":null,.*\"next\":1,\"count\":15,\"a\":{\"parts\":1,\"instructions\":619,\"complete\":true},"
    ${pair}
    --show
    path
    --all
    --limit
    1
    --format
    json)
expect(
    0
    "~^[^\n]*\n0 +pair +0x1296 +2 +1 +only-a +yes +1 [^\n]* 0 +0.000\n$"
    ${pair}
    --show
    code
    --ranges
    --address
    0x1296:0x1298)
# inspect() returned 0 and 1, and then 0, 1 and 2.
expect(
    0
    "~\n0 +pair +0x1270 +result +- +rax +more +yes +3 +0 +2 +0x0 +0x1 +0x0 +239 +4 +0 +3 +0x0 +0x2 +0x1 +82 +value=0x0 a=2 a_event=458 b=1 b_event=313; value=0x2 a=0 a_event=- b=1 b_event=82; value=0x1 a=1 a_event=239 b=2 b_event=473\n"
    ${pair}
    --show
    values)
# measure() has only one argument. The registers of the others have what was there before.
expect(
    0
    "~\n0 +pair +0x11e0 +argument +2 +rsi +shares [^\n]* value=pair.0x23b0 image=0 offset=0x23b0 a=2 "
    ${pair}
    --show
    values)
# results[2] was only counted in the second execution. Nothing is printed about the first one.
expect(
    0
    "~^[^\n]*\n0 +pair +0x23a8 +4 +only-b +yes +0 +0 +0 +0 +1 +1 +0 +2 +0x0 +0x1 +0x1 +80 "
    ${pair}
    --show
    memory
    --address
    0x23a8)
expect(0 "~\nutf-8 +10 +only-a +yes +1 +58 +0x7fffffffefe3 +0 +- +- +first text\n" ${pair} --show
       strings)
expect(0 "~\n0 +pair +0x1283 +branch +- +- +variable +2 +0 +1 +1 +passed\n" ${pair} --show
       consensus)
expect(
    0
    "~\n0 +pair +0x1270 +argument +2 +rsi +consensus +3 +0 +3 +0 +0x0; pair.0x23b0\n"
    ${pair}
    --a
    "${FIXTURES}/pair-a.rxt"
    --show
    consensus
    --all)
expect(
    0
    "~\nvalues: same=11 varies=0 more=3 less=1 only_a=0 only_b=0 other=15 shares=4\nmemory: same=10 [^\n]* outside_a=161 outside_b=175\nstrings: same=2 varies=0 more=0 less=0 only_a=3 only_b=4 other=0 limited=no\nconsensus: unknown=0 observed=0 consensus=28 variable=22\n"
    ${pair})
expect(
    2
    "~do not fit --show strings"
    ${pair}
    --show
    strings
    --image
    0)
# Both executions inspect "abc" in the same way.
expect(
    0
    "~\na: parts=1 instructions=99 complete=yes\n.* same=99 differences=0 "
    ${pair}
    --a-call
    17
    --b-call
    6)
expect(
    0
    "~\na: parts=1 instructions=99 complete=yes\n.* same=99 differences=0 "
    ${pair}
    --a-events
    360:459
    --b-events
    215:314)
# A group that has the first execution, too.
set(group compare "${FIXTURES}/pair-a.rxt" "${FIXTURES}/pair-a.rxt" --b "${FIXTURES}/pair-b.rxt")
expect(0 "~\nb: parts=2 instructions=1347 .* varies=6 .*\npath: unavailable=" ${group})
expect(0 "0\n" ${group} --show functions --count)
expect(
    0
    "~\"change\":\"varies\",\"certain\":true,\"a_calls\":5,.*\"b_calls\":9,\"b_parts\":2,\"b_least\":4,\"b_most\":5,"
    ${group}
    --show
    functions
    --all
    --format
    jsonl)
expect(4 "~cannot be aligned" ${group} --show path)
# A trace does not tell whether it has everything, and which instructions follow each other.
expect(0 "~a: parts=1 instructions=4 complete=no\n.*\ncalls: unavailable=" compare
       "${WORK}/user.txt" "${WORK}/user.txt")
expect(
    0
    "~side B does not have every instruction"
    compare
    "${WORK}/user.txt"
    "${WORK}/user.txt"
    --show
    code)
expect(
    4
    "~which instructions follow"
    compare
    "${WORK}/user.txt"
    "${WORK}/user.txt"
    --show
    branches)
# What a recording is expected to have.
set(baseline --baseline "${WORK}/pair.json")
set(regression regression "${FIXTURES}/pair-b.rxt" ${baseline})
expect(0 "" regression "${FIXTURES}/pair-a.rxt" -o "${WORK}/pair.json")
file(READ "${WORK}/pair.json" text)
expect(0 "${text}" regression "${FIXTURES}/pair-a.rxt" --format json)
expect(0 "~^{\"baseline_schema\":1,\"complete\":true,\"all_images\":true,\"calls\":true,"
       regression "${FIXTURES}/pair-a.rxt")
expect(
    0
    "~\nsame: [0-9]+\nmissing: 0\nnew: 0\nchanged: 0\nundecided: 0\ncount: 0\n$"
    regression
    "${FIXTURES}/pair-a.rxt"
    ${baseline}
    --exact
    --count)
expect(
    5
    "what  result   name  offset  end     instructions  expected              found
end   changed  -     -       -       -             exited 1; guest-exit  exited 4; guest-exit
code  missing  pair  0x1296  0x1298  1             1                     0
code  missing  pair  0x130e  0x1311  1             1                     0
"
    ${regression})
expect(5 "~\nmissing: 2\nnew: 0\nchanged: 1\nundecided: 0\ncount: 3\n$" ${regression} --count)
expect(
    5
    "~\ncode +changed +pair +0x11d0 +0x11d4 +2 +5 +4 +268\n.*continue with --from 2\n$"
    ${regression}
    --exact
    --from
    1
    --limit
    1)
expect(5 "~^{\"schema\":1,\"complete\":true,\"baseline_complete\":true,\"calls_compared\":true,"
       ${regression} --format json)
# A part has no end, but the same code.
expect(
    0
    ""
    regression
    "${FIXTURES}/pair-a.rxt"
    --program
    --events
    :300
    -o
    "${WORK}/part.json")
expect(
    0
    "what  result  name  offset  end  instructions  target_name  target_offset  expected  found  event\n"
    regression
    "${FIXTURES}/pair-a.rxt"
    --baseline
    "${WORK}/part.json"
    --events
    :300)
expect(5 "~\ncode +new +pair +0x130e +0x1311 +1 +0 +1 +597\n" regression "${FIXTURES}/pair-a.rxt"
       --baseline "${WORK}/part.json")
expect(2 "~--baseline: .*pair.c: JSON, character 1" regression "${FIXTURES}/pair-a.rxt" --baseline
       "${FIXTURES}/pair.c")
expect(2 "~--baseline: .*pair-claims.json: " regression "${FIXTURES}/pair-a.rxt" --baseline
       "${FIXTURES}/pair-claims.json")
expect(3 "~missing.json" regression "${FIXTURES}/pair-a.rxt" --baseline "${WORK}/missing.json")
expect(2 "~need --baseline" regression "${FIXTURES}/pair-a.rxt" --count)
expect(2 "~a baseline is always json" regression "${FIXTURES}/pair-a.rxt" --format csv)
expect(2 "~do not fit --baseline" ${regression} --program)
expect(2 "~do not fit --count" ${regression} --count --limit 3)
expect(
    2
    "~--program does not fit --module"
    regression
    "${FIXTURES}/pair-a.rxt"
    --program
    --module
    0)
expect(2 "~there is no such module" regression "${FIXTURES}/pair-a.rxt" --module 7)
expect(4 "~does not tell which image is the program" regression "${FIXTURES}/x86_64.rxt" --program)
expect(2 "~--baseline does not fit compare" compare "${FIXTURES}/pair-a.rxt"
       "${FIXTURES}/pair-b.rxt" ${baseline})

# Claims about the program.
set(claims --claims "${FIXTURES}/pair-claims.json")
set(consistency consistency "${FIXTURES}/pair-a.rxt" ${claims})
expect(5 "schema: 1\ncorroborated: 11\ndisagreed: 7\nincomplete: 3\nincomparable: 3\ncount: 24\n"
       ${consistency} --count)
expect(
    5
    "{\"schema\":1,\"corroborated\":1,\"disagreed\":2,\"incomplete\":0,\"incomparable\":1,\"count\":4}\n"
    ${consistency}
    --count
    --kind
    flow
    --kind
    text
    --address
    0x2012e0
    --address
    0x2023b0:0x2023b1
    --address
    0x300000
    --format
    json)
expect(5
       "~\n1 +flow +0x201283 .* corroborated +3 +0 +69 .*\n.* x=0xcf y=0x72 .*text first text 1.x0a"
       ${consistency})
expect(
    5
    "~\nchernobog-trace: there is more. continue with --from 3\n$"
    ${consistency}
    --result
    disagreed
    --from
    1
    --limit
    2)
# Nothing is refuted when the claims are about something that did not happen.
expect(
    0
    "~\"incomplete\":1,.*\"reason\":\"it did not run, which does not show that it never does\""
    ${consistency}
    --address
    0x201264
    --format
    json)
expect(
    0
    "~incomplete: 1\n"
    ${consistency}
    --address
    0x2012e0
    --window
    5
    --count)
expect(
    0
    "~corroborated: 1\n"
    ${consistency}
    --kind
    flow
    --address
    0x2012e0
    --events
    :270
    --count)
expect(4 "~the program was; choose an address .--module or --base." consistency
       "${FIXTURES}/x86_64.rxt" ${claims})
expect(5 "~corroborated: 11\n" ${consistency} --base 0x200000 --count)
expect(2 "~consistency needs --claims" consistency "${FIXTURES}/pair-a.rxt")
expect(2 "~pair.c: JSON, character 1" consistency "${FIXTURES}/pair-a.rxt" --claims
       "${FIXTURES}/pair.c")
expect(3 "~missing.json" consistency "${FIXTURES}/pair-a.rxt" --claims "${WORK}/missing.json")
expect(2 "~\"branch\" is no kind of claims" ${consistency} --kind branch)
expect(2 "~\"wrong\" is not corroborated, " ${consistency} --result wrong)
expect(2 "~do not fit --count" ${consistency} --count --limit 3)
expect(
    2
    "~--base does not fit --module"
    ${consistency}
    --base
    0
    --module
    0)
expect(2 "~there is no such lane" ${consistency} --lane 7)
expect(2 "~--claims does not fit events" events "${FIXTURES}/pair-a.rxt" ${claims})
expect(1 "~other.txt: " compare "${FIXTURES}/pair-a.rxt" "${WORK}/other.txt")
expect(2 "~a file is missing" compare "${FIXTURES}/pair-a.rxt")
expect(2 "~pair-b.rxt: there is no invocation 99" ${pair} --b-call 99)
expect(2 "~pair-a.rxt: there is no such lane" ${pair} --a-lane 3)
expect(2 "~\"other\" is no table" ${pair} --show other)
expect(2 "~need --show" ${pair} --limit 3)
expect(
    2
    "~do not fit --show path"
    ${pair}
    --show
    path
    --image
    0)
expect(
    2
    "~--a-call and --b-call do not fit"
    ${pair}
    --a-call
    3
    --a-lane
    0)
expect(2 "~--show does not fit events" events "${WORK}/user.txt" --show code)

# Statistics
string(
    CONCAT
        statistics
        "{\"schema\":1,\"instructions\":4,\"lanes\":1,\"contexts\":null,\"windows\":1,\"gaps\":null,"
        "\"outcomes\":null,\"code_addresses\":3,\"code_versions\":3,\"code_bytes\":4,"
        "\"pages_read\":null,\"pages_changed\":null,\"size\":{\"file\":[0-9]+,.*}"
        ",\"bits_per_instruction\":[0-9]+[.][0-9][0-9][0-9]}\n")
expect(0 "~^${statistics}" stats "${WORK}/user.txt" --format json)
expect(0 "~size: file=47148 execution=8875 code=3809 index=972 checkpoints=32844 other=648\n" stats
       "${FIXTURES}/checkpoints.rxt")

# Export: the same rows as `events`, in a file or on the standard output
execute_process(COMMAND ${TOOL} events "${WORK}/machine.txt" --format jsonl OUTPUT_VARIABLE rows)
expect(0 "${rows}" export "${WORK}/machine.txt")
execute_process(COMMAND ${TOOL} events "${FIXTURES}/x86_64.rxt" --format csv --limit 9999
                OUTPUT_VARIABLE rows)
expect(0 "${rows}" export "${FIXTURES}/x86_64.rxt" --format csv)
expect(
    0
    ""
    export
    "${FIXTURES}/x86_64.rxt"
    --format
    csv
    -o
    "${WORK}/events.csv")
file(READ "${WORK}/events.csv" written)
if(NOT written STREQUAL rows)
    message(SEND_ERROR "an exported file differs from the rows")
endif()
expect(
    4
    "~memory writes"
    export
    "${FIXTURES}/x86_64.rxt"
    --writes
    1
    -o
    "${WORK}/failed.csv")
if(EXISTS "${WORK}/failed.csv" OR EXISTS "${WORK}/failed.csv.partial")
    message(SEND_ERROR "a failed export leaves a file")
endif()

# Import: the result answers like the trace, and is the same every time.
expect(0 "schema: 1\nformat: user-text\ninstructions: 4\n" import "${WORK}/user.txt" -o
       "${WORK}/user.rxt")
expect(0 "~not imported: lines that are not understood .1, the first at 4" import
       "${WORK}/user.txt" --output "${WORK}/again.rxt")
file(SHA256 "${WORK}/user.rxt" first)
file(SHA256 "${WORK}/again.rxt" second)
if(NOT first STREQUAL second)
    message(SEND_ERROR "an import is not reproducible")
endif()
file(SHA256 "${WORK}/user.txt" source)
expect(0 "~format: rxt.*source-format=user-text source-sha256=${source}" inspect "${WORK}/user.rxt")
expect(0 "4\n" events "${WORK}/user.rxt" --count)
expect(0 "schema: 1\nvalid: yes\ncomplete: no\nclosed: yes\ninstructions: 4\n" verify
       "${WORK}/user.rxt")
if(EXISTS "${WORK}/user.rxt.partial")
    message(SEND_ERROR "an import leaves its temporary file")
endif()

# Recordings
expect(0 "~\"valid\":true,\"complete\":true,\"closed\":true" verify "${FIXTURES}/x86_64.rxt"
       --format json)
expect(0 "~\"architecture\":\"aarch64\"" inspect "${FIXTURES}/aarch64.rxt" --format json)

# Cache: the result is the same with and without it, and only `index` makes it.
if(EXISTS "${WORK}/cache")
    message(SEND_ERROR "a command that only reads has made a cache")
endif()
set(empty_cache "key,format,instructions,size,sources\n")
expect(0 "${empty_cache}" cache --format csv)
execute_process(COMMAND ${TOOL} inspect "${WORK}/user.txt" OUTPUT_VARIABLE without_cache)
execute_process(COMMAND ${TOOL} stats "${WORK}/user.txt" OUTPUT_VARIABLE statistics)
expect(0
       "schema: 1\nkey: ${source}\nformat: user-text\ninstructions: 4\nbuilt: recording; summary\n"
       index "${WORK}/user.txt")
expect(0 "~\"built\":[[]]}" index "${WORK}/user.txt" --format json)
expect(0 "${without_cache}" inspect "${WORK}/user.txt")
expect(0 "${statistics}" stats "${WORK}/user.txt")
expect(0 "${statistics}" stats "${WORK}/user.txt" --no-cache)
expect(0 "~^key,format,instructions,size,sources\n${source},user-text,4,[0-9]+,state=present path="
       cache --format csv)
expect(
    0
    "~\"key\":\"${source}\""
    cache
    --cache
    "${WORK}/cache"
    --format
    json)
expect(
    0
    "${empty_cache}"
    cache
    --cache
    "${WORK}/another"
    --format
    csv)
file(RENAME "${WORK}/user.txt" "${WORK}/moved.txt")
expect(0 "~user.txt: the file cannot be read; this is its converted copy" events "${WORK}/user.txt")
expect(3 "~user.txt" events "${WORK}/user.txt" --no-cache)
expect(0 "" cache --remove-stale)
expect(3 "~user.txt" events "${WORK}/user.txt")
file(RENAME "${WORK}/moved.txt" "${WORK}/user.txt")
expect(0 "~built: recording; summary" index "${WORK}/user.txt")
expect(0 "" cache --remove "${source}")
expect(2 "~no such entry" cache --remove "${source}")
expect(0 "~built: summary" index "${WORK}/user.rxt")
expect(0 "" cache --remove-all)
expect(0 "${empty_cache}" cache --format csv)
file(WRITE "${WORK}/another/cache.sqlite" "This is not a database, and nobody may delete it.")
expect(0 "~cache.sqlite is damaged.*\n" stats "${WORK}/user.txt" --cache "${WORK}/another")
expect(3 "~cache.sqlite is damaged" index "${WORK}/user.txt" --cache "${WORK}/another")
expect(3 "~cache.sqlite is damaged" cache --remove-all --cache "${WORK}/another")
if(NOT EXISTS "${WORK}/another/cache.sqlite" OR NOT EXISTS "${WORK}/user.txt")
    message(SEND_ERROR "a file that is not part of the cache was deleted")
endif()
expect(2 "~only one of the options" cache --remove-all --remove-stale)
expect(
    2
    "~--cache does not fit --no-cache"
    events
    "${WORK}/user.txt"
    --cache
    x
    --no-cache)
expect(2 "~--no-cache does not fit index" index "${WORK}/user.txt" --no-cache)
expect(2 "~is too much" cache "${WORK}/user.txt")

# Errors
expect(1 "~other.txt: not a recording or a trace of RAX" events "${WORK}/other.txt")
expect(1 "~not a trace of RAX" import "${WORK}/other.txt" -o "${WORK}/other.rxt")
expect(1 "~already a recording" import "${WORK}/user.rxt" -o "${WORK}/other.rxt")
if(EXISTS "${WORK}/other.rxt")
    message(SEND_ERROR "a failed import leaves a file")
endif()
expect(3 "~missing.rxt" inspect "${WORK}/missing.rxt")
expect(3 "~user.rxt" import "${WORK}/user.txt" -o "${WORK}/missing/user.rxt")
expect(2 "~would replace the trace" import "${WORK}/user.txt" -o "${WORK}/user.txt")
expect(2 "~a command is missing")
expect(2 "~a file is missing" events)
expect(2 "~unknown command \"list\"" list "${WORK}/user.txt")
expect(2 "~unknown option --lines" events "${WORK}/user.txt" --lines 3)
expect(2 "~--limit: \"0x\" is not a number" events "${WORK}/user.txt" --limit 0x)
expect(2 "~--from: \"18446744073709551616\" is not" events "${WORK}/user.txt" --from
       18446744073709551616)
expect(2 "~\"5:5\" is an empty range" events "${WORK}/user.txt" --address 5:5)
expect(2 "~--ranges does not fit" events "${WORK}/user.txt" --ranges)
expect(2 "~there is no such lane" events "${WORK}/user.txt" --lane 1)
expect(2 "~prints text or json" inspect "${WORK}/user.txt" --format csv)
expect(2 "~import needs -o" import "${WORK}/user.txt")
expect(2 "~export prints jsonl or csv" export "${WORK}/user.txt" --format text)
expect(
    2
    "~--before does not fit --from"
    events
    "${WORK}/user.txt"
    --from
    1
    --before
    2)
expect(2 "~--limit does not fit export" export "${WORK}/user.txt" --limit 1)
expect(2 "~--count has no value" events "${WORK}/user.txt" --count=1)
expect(2 "~there is no register \"foo\"" events "${WORK}/machine.txt" --changes foo)
execute_process(COMMAND ${TOOL} events "${WORK}/machine.txt" --changes rax OUTPUT_VARIABLE rows)
expect(0 "${rows}" events "${WORK}/machine.txt" --changes EAX)
expect(4 "~does not have the register \"r9\"" events "${WORK}/machine.txt" --changes r9)
expect(0 "~Usage: chernobog-trace COMMAND FILE" --help)
expect(0 "~recording format: 0.1\nresult schema: 1" --version)

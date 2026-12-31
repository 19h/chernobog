#include "arguments.hpp"
#include "trace/options.hpp"
#include <algorithm>
#include <initializer_list>
#include <iterator>
#include <tuple>

namespace chernobog::trace::cli
{
const char *const help_text =
    R"(chernobog-trace: read execution recordings of RAX

Usage: chernobog-trace COMMAND FILE [OPTIONS]
       chernobog-trace compare FILE_A FILE_B [OPTIONS]
       chernobog-trace cache [OPTIONS]

FILE is a recording (.rxt) or an older trace from `rax --trace`,
`rax-user --trace` or `rax-user --mem-trace`. An older trace is converted in
memory each time, unless `index` has put it into the cache.

Commands:
  inspect              What the recording contains and how it ended
  stats                How much code and memory was used, and the size
  verify               Check every digest and restore every instruction
  events               Executed instructions in their order
  registers            Registers before and after an event
  memory               Contents of memory at an event
  values               Values that a register or an access had at an instruction
  calls                Calls of functions: the tree of them, how execution came
                       to some code, or how often each call was made
  strings              Texts in memory that instructions read or wrote
  allocations          Memory that programs got from functions such as malloc,
                       and when they gave it back
  code                 Code that programs made or changed while they ran
  export [-o OUT]      All events, as lines of JSON or CSV
  coverage             Executed addresses and how often each ran
  compare              What differs between two recordings, or two parts of one
  consistency          Whether the recording has something that claims about its
                       program exclude
  regression           Whether the recording still does what an earlier one did
  contexts             Guest threads or CPUs
  spaces               Address spaces: programs that processes ran, or the
                       translation tables that the CPUs of a machine used
  modules              Loaded images, with one row for each time and address
  windows              Recording windows
  import -o OUT.rxt    Convert an older trace into a recording
  index                Put what other commands derive from the file into the
                       cache, so that they start faster
  cache                List what is in the cache, or remove it

Options for events, export, coverage, code, values and strings:
  --address A[:B]      Only instructions at A, or from A up to but not
                       including B
  --changes REGISTER   Only instructions that change this register
  --reads A[:B]        Only instructions that read this memory,
  --writes A[:B]       write it,
  --accesses A[:B]     or do one of both
  --module N           Only instructions in this image; `modules` lists them.
                       Addresses of instructions are then offsets from its
                       first byte, also in the results of coverage.
  --space N            Only this address space; `spaces` lists them
  --process N          Only this process of an emulated operating system
  --type TYPE          Only this type of instruction: call, jump, return,
                       conditional-jump, system, indirect-call or
                       indirect-jump, where call and jump include the indirect
                       ones. Or only instructions to which this happened:
                       faulted, partial, emulated or rewound. Or only those next
                       to which this happened: gap, window, switch, process,
                       translation, privilege, exception, resumed, system-call,
                       system-return, loaded, unloaded, mapped, unmapped,
                       protected, thread-started, thread-ended, process-ended,
                       cpu-started, cpu-stopped, cpu-reset, cpu-saved, page,
                       stored, memory, registers, contents or system-registers.
                       `before` and `after` in the results tell what it was.
  --lane N             Only this lane; `inspect` lists them
  --context N          Only this guest thread or CPU
  --window N           Only this recording window
  --events A:B         Only events from A up to but not including B. One of them
                       can be left out.
  --from N             Start at this event, at this address for coverage, or at
                       this position in the list of values or strings, counted
                       from 0
  --before N           The last events before this one (events, and values with
                       --history)
  --limit N            Print at most N rows (coverage: all, others: 100), or the
                       values of at most N events
  --count              Print only the number of events, texts, allocations or rows
                       (events, strings, allocations, code)
  --return-of N        The event with which execution went on after the call at
                       event N had returned (events). No filter fits this one
                       and the next one.
  --call-of N          The call from which the return at event N came (events)
  --ranges             Join adjacent instructions (coverage)
  --first              Print also the first event at each address (coverage)
The first nine can be repeated. One of several addresses, registers, accesses,
modules, spaces, processes or types is enough, but each kind of option has to
apply.

Options for registers and memory:
  --event N            The event. It must be given.
  --address A[:B]      Memory from A up to but not including B, or 16 bytes
                       (memory). This is an address that the event can use.
  --physical-address A[:B]
                       The same with a physical address of a machine (memory).
                       One of both must be given.
  --after              The memory after the event instead of that before it
                       (memory). What the system does between two events belongs
                       to the memory before the second one.
  --parts              Also parts of registers with their names, and the bits of
                       flags (registers)
  --uses KIND          What used this memory in the whole lane instead of what
                       it had (memory): read, write, change by something else
                       than an instruction, gap where instructions were left
                       out, or all. It can be repeated. --from, --before and
                       --limit choose a part of the list, which begins with the
                       first event otherwise. Uses at the same event stay
                       together, so there can be a few more.
A row of memory has bytes about which the same is known. `source` tells what has
shown them: a read or a write of the event `from`, a change by something else
before this event, or contents that the recorder has told before it, as for a
checkpoint. later-read and later-contents come after the wanted event, when
nothing has changed the memory until then. Without bytes, `missing` tells why:
the recording has nothing about them (unseen), execution was left out (left-out),
or something has changed them that did not tell the new contents (changed). In a
machine, the recording may also not tell where the page is (no-page), or something
else than memory answers there (device). Bytes are not `certain` when something
that the recording does not have can have changed them in the meantime. One
question can be about at most 65536 bytes.

Options for values:
  --address A          The instruction. It must be given.
  --of PLACE           What has the values. It must be given. The values of several
                       places are counted together. PLACE is one of these:
                         eax             a register, or a part of one, when the
                                         instruction starts
                         xmm0[8,4]       4 bytes of it that follow the first 8
                         eax:after       when it has completed
                         eax:returned    when a call has just returned to it
                         read, write     the only read or write of memory
                         read:1          the second one; they count from 0
                         read-address, write-address, read-address:1
                                         where that is
                         read[rbp-8,4]   the memory at an address, with its size,
                         write[rbp-8,4]  as far as the instruction uses it
                         next            the address of the next instruction
  --history            The values one after the other instead of how often each
                       occurred
Numbers above the rows tell how many executions had a known value. The value can
also be unknown, because the recording does not have it or because several ones
could be meant, or absent, because the instruction did nothing of this kind.
`lowest` and `highest` are those of unsigned numbers.

Options for calls:
  --at N               What event N was in, the innermost call first
  --by N               What the invocation with this number called, in its order
  --address A[:B]      How execution came to this code: with a call, with a jump
                       from other code, or because the recording begins there.
                       With --count, only calls of this code.
  --count              How often each instruction called each function, the most
                       frequent ones first
  --site A[:B]         Only calls that these instructions made,
  --site-module N      or those of this image; addresses of --site are then
                       offsets from its first byte (with --count)
Without --at, --by, --address, --module and --count, the rows are the calls whose
caller is not known: where threads began, or where the recording did. --module,
--space and --process fit --address. --lane, --context, --window and --events fit
--address and --count; the first two also fit rows without a caller. --from is a
position in the list, but an event for --address.

An invocation is a function from its call until execution came back behind it.
`end` tells how it was over: returned; left, when execution went on elsewhere and
never came back; left-out, when instructions are missing before it could; ended,
together with its thread or process; or unfinished, when the recording ended. It
is not `certain` when the recording allows something else, for the `reason` in the
row. `mixed` tells that something returned to a place in it from which nothing is
known to have been called. `call` is the event of the call, `first` and `last` are
those of its first and last instruction, and `next` is where the caller went on.
`own` counts its instructions without those of what it called, and `calls` what
it called itself. `reached` is where it jumped at once, as import stubs do.

Options for strings:
  --text PART          Only texts that contain this. Capital and small letters from
                       A to Z are the same.
  --memory A[:B]       Only texts of which some part is here
  --encoding NAME      Only texts in utf-8, utf-16le or utf-16be
  --least N            Only texts with at least N characters
  --complete           Only texts whose end the recording shows
  --within N           Only texts that the invocation with this number used, or
                       something that it called; `calls` lists them
  --lifetime           Also what became of the memory: `changed` is the event that
                       changed it after the last use, `changed_by` tells whether
                       that was a write, a change by something else, or a gap
                       where instructions were left out, and `mapped` is what a
                       program has mapped there
Only memory that instructions used counts. A text has at least 4 characters, or 8
when it does not end with a zero, and it looks like something that people write.
`first` is the first event that shows all of it, and `last` the last one that used
some of it. `event` is the first one, too. With options that choose instructions,
it is the first of these that used some of the text since then, or the last one
before, and texts that none of them used are left out. What something else wrote,
such as the operating system, belongs to the instruction that comes next. `site`,
`context` and `invocation` belong to this event. `begin` and `end` tell what is
next to it: zero; other, which is no character of a text; or unknown, when no
instruction used that. A text is `complete` when it ends with a zero, and `cut`
when only its first 4096 bytes are shown. `outside` tells that something else than
an instruction has written it. `versions` counts the different texts that began at
this address.

Options for allocations:
  --allocator NAME=A   The function at address A of the recording works like the
                       function NAME: malloc, calloc, realloc, free, operator new
                       or delete with its linker name, and similar ones of
                       common systems. NAME=N+A is for the address A from the
                       first byte of image N; `modules` lists them. It can be
                       repeated. A function that the emulator carried out itself
                       is found without this option.
  --address, --module, --space, --process, --lane, --context, --window, --events
                       As above, for the instruction that called the function
  --memory A[:B]       Only allocations that have some of this memory
  --at N               Only those that were there when event N ran
  --state STATE        Only those that are allocated, when the recording does not
                       show their end; released; resized; replaced, when
                       something else was allocated there without a release; or
                       released-again. It can be repeated.
  --least N            Only those with at least N bytes
  --owner-of A         Which allocation had this address when the event of --at
                       ran, or the last one before that had it. `there` tells
                       which of both. Only --allocator fits this one.
Rows are in the order of the calls. `from` and `until` are the first and the last
event that find the memory allocated, `call` is the event of the call, and `site`
its instruction. `end_function` and `end_site` tell what released it. Without
`from`, the recording has the release only. When one of the functions calls
another one, the outer call counts. The addresses follow from the arguments and
results of the calls: what a program does with memory in another way is not seen.

Options for code:
  --changed            Only instructions whose memory had another one, too
  --unchanged          Also code that the recording does not show to be made or
                       changed
  --regions            One row for code that lies close together and was made in
                       the same way. `entry` is what ran first in it.
Rows are instructions that ran, in the order of their addresses. `versions` counts
the different ones that the same memory had at this address. `written` is the event
that wrote some of the instruction last before it ran for the first time, and `site`
is what wrote it. `written_by` tells whether that was an instruction, or something
else, such as the operating system (system). Then `written` is the next event. It is
unknown when something must have written the code that the recording does not have:
through another address of shared memory, for example, or by another thread that ran
at the same time. It is no-page when a machine ran the code and the recording does
not tell where it was in the memory. It is empty when nothing has written it: the
code came with the program, or was there before the recording.

Options for compare:
  --show TABLE         What is printed: a summary (default), or one of these tables:
                       images     the images of both sides, and why copies in
                                  several recordings are taken for the same file
                       code       how often each instruction ran
                       branches   how often conditional jumps were taken
                       calls      which places each instruction called
                       functions  how often each function was called, and how many
                                  instructions it ran without those of others
                       values     arguments and results of the functions that both
                                  sides called: the first four, and one result
                       memory     what instructions found or left in the memory of
                                  images
                       strings    texts that instructions read or wrote
                       consensus  whether all recordings of both sides tell the
                                  same about branches, called places, arguments
                                  and results
                       path      where the executions differ: what corresponds is
                                  found with the calls and the sequence of
                                  instructions, never with the numbers of events
  --a FILE             A further recording for side A or B, which then stands for a
  --b FILE             group. It can be repeated.
  --a-events A:B, --a-window N, --a-lane N, --a-context N, and the same for b
                       Only this part of each recording of the side
  --a-call N           Only invocation N of side A or B, with what it called;
  --b-call N           `calls` lists them
  --by-name            Files with the same name are the same image, although neither
                       their contents nor their build IDs show that
  --all                Also rows that do not differ
  --ranked             The greatest differences first
  --count              How many rows there are
  --from N             Start at this position in the list
  --limit N            At most N rows, 100 by default
  --image N            Only code or memory in this image; `images` lists them
  --address A[:B]      Only what is at A, or from A up to but not including B, as
                       offsets from the first byte of its image
  --ranges             Neighbours that differ in the same way are one row (code)
`change` tells what B has against A: more, less, only-a, only-b, or other when only
something else than the number differs. In groups, a difference counts when the
numbers of all recordings of one side are above those of the other side; otherwise
it varies. `rate` is for a million instructions, and `share` for the jumps or calls
of one instruction. A difference is not `certain` when a recording has left out
instructions that it could depend on. Rows of path are added, when only one side ran
something; changed, when both did; unmatched, when nothing tells what corresponds;
interrupted by a signal or a device; or unpaired, for a thread without a counterpart.
`offset` is the last instruction that both ran before, and `last` its event. Code
outside of images is compared by its address.
For values and memory, more means that B has values that A lacks, less the opposite,
other both, and shares that the same values are not equally often. An address in an image
is image+offset, one in other memory just `memory`. With more than 64 different values,
only their range and whether all are the same is known. Consensus is no proof: another
execution can differ.

Options for consistency:
  --claims FILE        The claims, as the plugin writes them with the program that they
                       are about. It must be given.
  --address A[:B]      Only claims about these addresses of the program
  --kind KIND          Only this kind of claims: flow, where execution goes on after an
                       instruction; value, which values something has there; equal, how
                       a result is calculated; memory, what is read somewhere; text;
                       unreached, for code that never runs; or no-return, for a call.
                       It can be repeated.
  --result RESULT      Only claims with this result. It can be repeated.
                       corroborated   some observations agree, and none disagrees
                       disagreed      an observation is not what the claim says
                       incomplete     the recording does not decide it
                       incomparable   the recording is about something else, such as
                                      other code at the address, or it lacks this kind
                                      of data
  --lane, --context, --window, --events
                       Compare only this part of the recording
  --base A, --module N Where the first byte of the program was, or which image it is,
                       when the recording does not show that. The program is then taken
                       for the right one.
  --space N, --all-spaces
                       Compare only this address space, or all that ran the program
  --count              Only how many claims have each result
  --from, --limit      A part of the list; 100 claims by default
A row tells how many observations agree and disagree, and how many the recording does not
have (`unknown`), did nothing of this kind (`absent`) or were `other_code`. `event` is the
first one that disagrees, or otherwise the first one that agrees, and `observed` is what it
had. A claim is never proven by observations, however many agree; `standing` tells whether
it was proven without them.

Options for regression:
  --baseline FILE      What is expected: the code that ran, the calls that were made, and
                       how the threads and processes ended. Without it, the command prints
                       that of this recording, for later ones.
  -o, --output OUT     Write it to this file
  --program            Only the program itself, and none of its libraries,
  --module N           or only these images; `modules` lists them. It can be repeated.
                       Both choose what a baseline contains, and so what it is compared with.
  --exact              Everything must also have run equally often
  --by-name            Files with the same name are the same image, although they are other
                       versions of it. This only makes sense when their code is at the same
                       offsets.
  --lane, --context, --window, --events
                       Only this part of the recording. A baseline of a part does not tell how
                       threads ended.
  --count              Only how many instructions, calls, images and ends have each result
  --from, --limit      A part of the list; 100 rows by default
`what` tells what a row is about: code, for neighbours with the same difference; a call; an
image; or the end of the threads and processes. `result` is missing, when it was expected but
did not happen; new, when the baseline does not have it; changed, for another number, end or
version of a file; or undecided, when the recording that lacks something has left out
instructions. `event` is the first one that has it. The code of an image is only compared when
the recording has the same version of the file.

Cache:
  --cache DIR          Directory of the cache. The default is the environment
                       variable CHERNOBOG_TRACE_CACHE, or chernobog/trace in the
                       user's directory for caches.
  --no-cache           Do not use what is in the cache
  --remove KEY         Remove this entry (cache)
  --remove-stale       Remove entries whose files are missing or changed (cache)
  --remove-all         Remove everything (cache)
Only `index` and `cache` change the cache. No command changes or deletes a
recording or a trace.

Output:
  --format FORMAT      text (default), json, jsonl or csv. The last two are
                       for commands that print rows; `export` knows only
                       these, with jsonl as the default. In text, control
                       characters are shown in the form \x1b, and recorded
                       texts end after 100 characters.
  -h, --help           Print this help
  --version            Print the versions of the recording format and of the
                       results

Numbers are decimal, or hexadecimal after 0x. A value that the recording does
not have is null in JSON, empty in CSV and "-" in text, where columns without
any value are left out. Contents of memory are shown as little-endian numbers.

Exit status:
  0    Success. The recording can still be incomplete; see `inspect`.
  1    The file is damaged, or not a recording
  2    The command line is wrong
  3    A file or the cache cannot be read or written
  4    The recording does not have what the command or a filter needs
  5    The recording refutes a claim (consistency), or it does not do what is expected
       (regression)
  130  Interrupted
)";

namespace
{
uint64_t parse_number(const std::string &text, const std::string &option)
{
    if (const std::optional<uint64_t> number = trace::parse_number(text))
        return *number;
    throw UsageError(option + ": \"" + text + "\" is not a number");
}

// "A:B" without B.
std::pair<uint64_t, uint64_t> parse_range(const std::string &text, const std::string &option)
{
    const size_t colon = text.find(':');
    if (colon == std::string::npos)
        throw UsageError(option + ": \"" + text + "\" is not a range");
    const uint64_t begin = parse_number(text.substr(0, colon), option);
    const uint64_t end = parse_number(text.substr(colon + 1), option);
    if (begin >= end)
        throw UsageError(option + ": \"" + text + "\" is an empty range");
    return {begin, end};
}

AddressRange parse_address(const std::string &text, const std::string &option)
{
    if (text.find(':') == std::string::npos)
    {
        const uint64_t address = parse_number(text, option);
        return {address, address};
    }
    const std::pair<uint64_t, uint64_t> range = parse_range(text, option);
    return {range.first, range.second - 1};
}

// By `Command`.
constexpr const char *command_names[] = {
    "inspect",  "stats",   "verify",      "events",      "registers", "memory",
    "values",   "calls",   "strings",     "allocations", "code",      "export",
    "coverage", "compare", "consistency", "regression",  "contexts",  "spaces",
    "modules",  "windows", "import",      "index",       "cache"};
// The tables of `compare`, apart from the summary.
constexpr const char *comparisons[] = {"images", "code",   "branches", "calls",     "functions",
                                       "values", "memory", "strings",  "consensus", "path"};
// Bytes of memory when only the first address is named.
constexpr uint64_t default_memory = 16;

Command parse_command(const std::string &name)
{
    for (size_t index = 0; index < std::size(command_names); ++index)
        if (name == command_names[index])
            return Command(index);
    throw UsageError("unknown command \"" + name + "\"");
}

Format parse_format(const std::string &name)
{
    constexpr const char *names[] = {"text", "json", "jsonl", "csv"};
    for (size_t index = 0; index < std::size(names); ++index)
        if (name == names[index])
            return Format(index);
    throw UsageError("unknown format \"" + name + "\"");
}

// The number of a lane, an address space or a module.
uint32_t parse_index(const std::string &text, const std::string &option)
{
    const uint64_t index = parse_number(text, option);
    if (index > 0xffffffff)
        throw UsageError(option + ": there is no such number");
    return uint32_t(index);
}

AddressRange parse_memory(const std::string &text, const std::string &option)
{
    AddressRange range = parse_address(text, option);
    if (text.find(':') == std::string::npos)
        range.last += std::min(default_memory - 1, ~range.first);
    return range;
}

// "NAME=A" or "NAME=N+A".
AllocatorFunction parse_allocator(const std::string &text, const std::string &option)
{
    const size_t equals = text.find('=');
    if (equals == std::string::npos)
        throw UsageError(option + ": \"" + text + "\" has no \"=\"");
    AllocatorFunction function;
    function.name = text.substr(0, equals);
    const std::optional<AllocatorRule> rule = find_allocator(function.name);
    if (!rule)
        throw UsageError(option + ": \"" + function.name + "\" is no known function");
    function.rule = *rule;
    std::string place = text.substr(equals + 1);
    const size_t plus = place.find('+');
    if (plus != std::string::npos)
    {
        function.code.images.push_back(parse_index(place.substr(0, plus), option));
        place = place.substr(plus + 1);
    }
    const uint64_t address = parse_number(place, option);
    function.code.addresses.push_back({address, address});
    return function;
}

// Options about one side of a comparison, which come twice.
template <size_t side>
void set_side(Arguments &arguments, const std::string &value, const std::string &option)
{
    Arguments::Side &wanted = arguments.sides[side];
    const std::string name = option.substr(4);
    if (name == "events")
    {
        const std::optional<std::pair<uint64_t, uint64_t>> range = parse_events(value);
        if (!range)
            throw UsageError(option + ": \"" + value + "\" is not a range of events");
        std::tie(wanted.filter.begin, wanted.filter.end) = *range;
    }
    else if (name == "lane")
        wanted.filter.lane = parse_index(value, option);
    else if (name == "context")
        wanted.filter.context = parse_number(value, option);
    else if (name == "window")
        wanted.filter.window = parse_number(value, option);
    else
        wanted.call = parse_number(value, option);
}
template <size_t side>
void add_file(Arguments &arguments, const std::string &value, const std::string &)
{
    arguments.sides[side].files.push_back(value);
}

constexpr unsigned only(Command command) { return 1u << unsigned(command); }
constexpr unsigned selecting = only(Command::events) | only(Command::exports) |
                               only(Command::coverage) | only(Command::values) |
                               only(Command::strings) | only(Command::code);
// They have a filter for code and for parts of the recording.
constexpr unsigned placing = selecting | only(Command::calls) | only(Command::allocations);
// They can be about a part of the recording.
constexpr unsigned scoping = placing | only(Command::consistency);
constexpr unsigned dividing = scoping | only(Command::regression);
constexpr unsigned everywhere = ~0u;
constexpr unsigned caching = everywhere & ~only(Command::import);
constexpr unsigned reading = caching & ~only(Command::index) & ~only(Command::cache);

struct Option
{
    const char *name;
    // The commands that it fits. Others would ignore it, so that they refuse
    // it.
    unsigned commands;
    // Null for a flag.
    void (*set)(Arguments &arguments, const std::string &value, const std::string &option);
    bool Arguments::*flag = nullptr;
};

const Option options[] = {
    {"--show", only(Command::compare),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     {
         if (value != "summary" && std::find(std::begin(comparisons), std::end(comparisons),
                                             value) == std::end(comparisons))
             throw UsageError(option + ": \"" + value + "\" is no table");
         arguments.show = value == "summary" ? "" : value;
     }},
    {"--a", only(Command::compare), add_file<0>},
    {"--b", only(Command::compare), add_file<1>},
    {"--a-events", only(Command::compare), set_side<0>},
    {"--b-events", only(Command::compare), set_side<1>},
    {"--a-window", only(Command::compare), set_side<0>},
    {"--b-window", only(Command::compare), set_side<1>},
    {"--a-lane", only(Command::compare), set_side<0>},
    {"--b-lane", only(Command::compare), set_side<1>},
    {"--a-context", only(Command::compare), set_side<0>},
    {"--b-context", only(Command::compare), set_side<1>},
    {"--a-call", only(Command::compare), set_side<0>},
    {"--b-call", only(Command::compare), set_side<1>},
    {"--all", only(Command::compare), nullptr, &Arguments::has_same},
    {"--ranked", only(Command::compare), nullptr, &Arguments::is_ranked},
    {"--by-name", only(Command::compare) | only(Command::regression), nullptr, &Arguments::by_name},
    {"--baseline", only(Command::regression),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     {
         if (value.empty())
             throw UsageError(option + " needs a file");
         arguments.baseline = value;
     }},
    {"--exact", only(Command::regression), nullptr, &Arguments::is_exact},
    {"--program", only(Command::regression), nullptr, &Arguments::is_program},
    {"--image", only(Command::compare),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.image = parse_index(value, option); }},
    {"--claims", only(Command::consistency),
     [](Arguments &arguments, const std::string &value, const std::string &)
     { arguments.claims = value; }},
    {"--kind", only(Command::consistency),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     {
         const std::optional<Claim::Kind> kind = find_claim_kind(value);
         if (!kind)
             throw UsageError(option + ": \"" + value + "\" is no kind of claims");
         arguments.claim_choice.kinds.push_back(*kind);
     }},
    {"--result", only(Command::consistency),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     {
         const std::optional<Verdict> verdict = find_verdict(value);
         if (!verdict)
             throw UsageError(option + ": \"" + value +
                              "\" is not corroborated, disagreed, incomplete or incomparable");
         arguments.verdicts.push_back(*verdict);
     }},
    {"--base", only(Command::consistency),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.mapping.base = parse_number(value, option); }},
    {"--all-spaces", only(Command::consistency), nullptr, &Arguments::has_all_spaces},
    {"--address", scoping | only(Command::memory) | only(Command::compare),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     {
         arguments.filter.addresses.push_back(parse_address(value, option));
         arguments.memory.push_back(parse_memory(value, option));
     }},
    {"--physical-address", only(Command::memory),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     {
         arguments.memory.push_back(parse_memory(value, option));
         arguments.is_physical = true;
     }},
    {"--event", only(Command::registers) | only(Command::memory),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.event = parse_number(value, option); }},
    {"--after", only(Command::memory), nullptr, &Arguments::after},
    {"--uses", only(Command::memory),
     [](Arguments &arguments, const std::string &value, const std::string &)
     { arguments.uses.push_back(value); }},
    {"--parts", only(Command::registers), nullptr, &Arguments::parts},
    {"--changes", selecting, [](Arguments &arguments, const std::string &value, const std::string &)
     { arguments.names.registers.push_back(value); }},
    {"--reads", selecting,
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.filter.accesses.push_back({parse_address(value, option), true, false}); }},
    {"--writes", selecting,
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.filter.accesses.push_back({parse_address(value, option), false, true}); }},
    {"--accesses", selecting,
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.filter.accesses.push_back({parse_address(value, option), true, true}); }},
    {"--at", only(Command::calls) | only(Command::allocations),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.at = parse_number(value, option); }},
    {"--allocator", only(Command::allocations),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.allocators.push_back(parse_allocator(value, option)); }},
    {"--state", only(Command::allocations),
     [](Arguments &arguments, const std::string &value, const std::string &)
     { arguments.allocations.states.push_back(value); }},
    {"--owner-of", only(Command::allocations),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.owner_of = parse_number(value, option); }},
    {"--changed", only(Command::code), nullptr, &Arguments::is_changed},
    {"--unchanged", only(Command::code), nullptr, &Arguments::has_unchanged},
    {"--regions", only(Command::code), nullptr, &Arguments::has_regions},
    {"--by", only(Command::calls),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.by = parse_number(value, option); }},
    {"--site", only(Command::calls),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.sites.addresses.push_back(parse_address(value, option)); }},
    {"--site-module", only(Command::calls),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.sites.images.push_back(parse_index(value, option)); }},
    {"--text", only(Command::strings),
     [](Arguments &arguments, const std::string &value, const std::string &)
     { arguments.texts.part = value; }},
    {"--memory", only(Command::strings) | only(Command::allocations),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     {
         arguments.texts.memory.push_back(parse_address(value, option));
         arguments.allocations.memory = arguments.texts.memory;
     }},
    {"--encoding", only(Command::strings),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     {
         const std::optional<TextEncoding> encoding = find_encoding(value);
         if (!encoding)
             throw UsageError(option + ": \"" + value + "\" is not utf-8, utf-16le or utf-16be");
         arguments.texts.encodings.push_back(*encoding);
     }},
    {"--least", only(Command::strings) | only(Command::allocations),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.allocations.least = arguments.texts.least = parse_number(value, option); }},
    {"--complete", only(Command::strings), nullptr, &Arguments::is_complete},
    {"--within", only(Command::strings),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.within = parse_number(value, option); }},
    {"--lifetime", only(Command::strings), nullptr, &Arguments::has_lifetime},
    {"--module", dividing,
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.filter.images.push_back(parse_index(value, option)); }},
    {"--space", scoping,
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.filter.spaces.push_back(parse_index(value, option)); }},
    {"--process", placing,
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.names.processes.push_back(parse_number(value, option)); }},
    {"--type", selecting, [](Arguments &arguments, const std::string &value, const std::string &)
     { arguments.names.types.push_back(value); }},
    {"--lane", dividing,
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.filter.lane = parse_index(value, option); }},
    {"--context", dividing,
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.filter.context = parse_number(value, option); }},
    {"--window", dividing,
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.filter.window = parse_number(value, option); }},
    {"--events", dividing,
     [](Arguments &arguments, const std::string &value, const std::string &option)
     {
         const std::optional<std::pair<uint64_t, uint64_t>> range = parse_events(value);
         if (!range)
             throw UsageError(option + ": \"" + value + "\" is not a range of events");
         std::tie(arguments.filter.begin, arguments.filter.end) = *range;
     }},
    {"--from", dividing | only(Command::memory) | only(Command::compare),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.from = parse_number(value, option); }},
    {"--of", only(Command::values),
     [](Arguments &arguments, const std::string &value, const std::string &)
     { arguments.places.push_back(value); }},
    {"--history", only(Command::values), nullptr, &Arguments::history},
    {"--before", only(Command::events) | only(Command::values) | only(Command::memory),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.before = parse_number(value, option); }},
    {"--limit",
     only(Command::events) | only(Command::coverage) | only(Command::values) |
         only(Command::calls) | only(Command::strings) | only(Command::allocations) |
         only(Command::code) | only(Command::memory) | only(Command::compare) |
         only(Command::consistency) | only(Command::regression),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.limit = parse_number(value, option); }},
    {"--count",
     only(Command::events) | only(Command::calls) | only(Command::strings) |
         only(Command::allocations) | only(Command::code) | only(Command::compare) |
         only(Command::consistency) | only(Command::regression),
     nullptr, &Arguments::count},
    {"--return-of", only(Command::events),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.return_of = parse_number(value, option); }},
    {"--call-of", only(Command::events),
     [](Arguments &arguments, const std::string &value, const std::string &option)
     { arguments.call_of = parse_number(value, option); }},
    {"--ranges", only(Command::coverage) | only(Command::compare), nullptr, &Arguments::ranges},
    {"--first", only(Command::coverage), nullptr, &Arguments::first},
    {"--cache", caching, [](Arguments &arguments, const std::string &value, const std::string &)
     { arguments.cache = value; }},
    {"--no-cache", reading, nullptr, &Arguments::no_cache},
    {"--remove", only(Command::cache),
     [](Arguments &arguments, const std::string &value, const std::string &)
     { arguments.remove = value; }},
    {"--remove-stale", only(Command::cache), nullptr, &Arguments::remove_stale},
    {"--remove-all", only(Command::cache), nullptr, &Arguments::remove_all},
    {"--output", only(Command::import) | only(Command::exports) | only(Command::regression),
     [](Arguments &arguments, const std::string &value, const std::string &)
     { arguments.output = value; }},
    {"--format", everywhere, [](Arguments &arguments, const std::string &value, const std::string &)
     { arguments.format = parse_format(value); }},
    {"--help", everywhere, nullptr, &Arguments::help},
    {"--version", everywhere, nullptr, &Arguments::version},
};

const Option &find_option(std::string name)
{
    if (name == "-o")
        name = "--output";
    if (name == "-h")
        name = "--help";
    for (const Option &option : options)
        if (name == option.name)
            return option;
    throw UsageError("unknown option " + name);
}

void check_calls(const Arguments &arguments, const std::vector<const Option *> &used)
{
    const auto uses = [&](std::initializer_list<const char *> names)
    {
        for (const Option *option : used)
            for (const char *const name : names)
                if (std::string(option->name) == name)
                    return option->name;
        return static_cast<const char *>(nullptr);
    };
    if (arguments.at || arguments.by)
    {
        if (const char *const other =
                uses({"--address", "--module", "--space", "--process", "--lane", "--context",
                      "--window", "--events", "--count", "--site", "--site-module"}))
            throw UsageError(std::string(other) + " does not fit --at and --by");
        if (arguments.at && uses({"--by", "--from", "--limit"}))
            throw UsageError("--at does not fit --by, --from and --limit");
        return;
    }
    if (arguments.count)
        return;
    if (uses({"--site", "--site-module"}))
        throw UsageError("--site and --site-module need --count");
    if (!uses({"--address", "--module"}))
        if (const char *const other = uses({"--space", "--process", "--window", "--events"}))
            throw UsageError(std::string(other) + " needs --address, --module or --count");
}

void check_allocations(const Arguments &arguments, const std::vector<const Option *> &used)
{
    if (!arguments.owner_of)
        return;
    if (!arguments.at)
        throw UsageError("--owner-of needs --at");
    for (const Option *option : used)
    {
        const std::string name = option->name;
        // Every command has the others.
        if (!(option->commands & only(Command::inspect)) && name != "--owner-of" &&
            name != "--at" && name != "--allocator")
            throw UsageError(name + " does not fit --owner-of");
    }
}

void check_comparison(const Arguments &arguments)
{
    const bool has_rows = !arguments.show.empty();
    const bool has_place = arguments.image || !arguments.filter.addresses.empty();
    if (!has_rows && (arguments.has_same || arguments.is_ranked || has_place || arguments.count ||
                      arguments.from || arguments.limit))
        throw UsageError("options for rows need --show with a table");
    if (has_place &&
        (arguments.show == "path" || arguments.show == "images" || arguments.show == "strings"))
        throw UsageError("--image and --address do not fit --show " + arguments.show);
    if (arguments.show == "images" && (arguments.has_same || arguments.is_ranked ||
                                       arguments.count || arguments.from || arguments.limit))
        throw UsageError("--show images prints all images");
    if (arguments.ranges && arguments.show != "code")
        throw UsageError("--ranges needs --show code");
    if (arguments.count && (arguments.from || arguments.limit || arguments.is_ranked))
        throw UsageError("--from, --limit and --ranked do not fit --count");
    for (const Arguments::Side &side : arguments.sides)
        if (side.call && !(side.filter == Filter()))
            throw UsageError("--a-call and --b-call do not fit other options for the same side");
}

void check_regression(const Arguments &arguments, bool has_format)
{
    if (arguments.is_program && !arguments.filter.images.empty())
        throw UsageError("--program does not fit --module");
    if (arguments.baseline.empty())
    {
        if (arguments.is_exact || arguments.by_name || arguments.count || arguments.from ||
            arguments.limit)
            throw UsageError("--exact, --by-name, --count, --from and --limit need --baseline");
        if (has_format && arguments.format != Format::json)
            throw UsageError("a baseline is always json");
        return;
    }
    if (arguments.is_program || !arguments.filter.images.empty() || !arguments.output.empty())
        throw UsageError("--program, --module and -o do not fit --baseline");
    if (arguments.count && (arguments.from || arguments.limit))
        throw UsageError("--from and --limit do not fit --count");
}

void check_combination(const Arguments &arguments, const std::vector<const Option *> &used)
{
    const Command command = arguments.command;
    bool has_format = false;
    size_t event_options = 0;
    for (const Option *option : used)
    {
        if (!(option->commands & only(command)))
            throw UsageError(std::string(option->name) + " does not fit " +
                             command_names[size_t(command)]);
        has_format |= std::string(option->name) == "--format";
        // Every command has the others.
        event_options += !(option->commands & only(Command::inspect));
    }
    if ((arguments.return_of || arguments.call_of) && event_options > 1)
        throw UsageError("--return-of and --call-of do not fit other options for events");
    if (command == Command::import && arguments.output.empty())
        throw UsageError("import needs -o with the name of the recording");
    const bool is_state = command == Command::registers || command == Command::memory;
    if (is_state && !arguments.event)
        throw UsageError(std::string(command_names[size_t(command)]) + " needs --event");
    if (command == Command::memory && arguments.memory.size() != 1)
        throw UsageError("memory needs one --address or --physical-address");
    if (command == Command::memory)
    {
        if (arguments.uses.empty() && (arguments.from || arguments.before || arguments.limit))
            throw UsageError("--from, --before and --limit need --uses");
        if (!arguments.uses.empty() && arguments.after)
            throw UsageError("--after does not fit --uses");
    }
    if (command == Command::values)
    {
        const std::vector<AddressRange> &addresses = arguments.filter.addresses;
        if (addresses.size() != 1 || addresses.front().first != addresses.front().last)
            throw UsageError("values needs the --address of one instruction");
        if (arguments.places.empty())
            throw UsageError("values needs --of, which tells what has the values");
        if (arguments.before && !arguments.history)
            throw UsageError("--before needs --history");
    }
    if (command == Command::calls)
        check_calls(arguments, used);
    if (command == Command::allocations)
        check_allocations(arguments, used);
    if (command == Command::compare)
        check_comparison(arguments);
    if (command == Command::consistency)
    {
        if (arguments.claims.empty())
            throw UsageError("consistency needs --claims with the file that has them");
        if (arguments.count && (arguments.from || arguments.limit || !arguments.verdicts.empty()))
            throw UsageError("--from, --limit and --result do not fit --count");
        if (arguments.mapping.base && !arguments.filter.images.empty())
            throw UsageError("--base does not fit --module");
        if (arguments.has_all_spaces && !arguments.filter.spaces.empty())
            throw UsageError("--all-spaces does not fit --space");
    }
    if (command == Command::regression)
        check_regression(arguments, has_format);
    if (arguments.is_changed && arguments.has_unchanged)
        throw UsageError("--changed does not fit --unchanged");
    // Lists whose rows are counted with an option.
    const bool is_countable =
        command == Command::strings || command == Command::allocations || command == Command::code;
    if (is_countable && arguments.count &&
        (arguments.from || arguments.limit || arguments.has_lifetime))
        throw UsageError("--from, --limit and --lifetime do not fit --count");
    if (arguments.before && (arguments.count || arguments.from))
        throw UsageError("--before does not fit --from and --count");
    const int removals =
        int(!arguments.remove.empty()) + int(arguments.remove_stale) + int(arguments.remove_all);
    if (removals > 1)
        throw UsageError("only one of the options that remove something is possible");
    if (arguments.no_cache && !arguments.cache.empty())
        throw UsageError("--cache does not fit --no-cache");
    const bool is_lines = arguments.format == Format::csv || arguments.format == Format::jsonl;
    if (command == Command::exports && has_format && !is_lines)
        throw UsageError("export prints jsonl or csv");
    const bool has_rows =
        ((is_countable || command == Command::events) && !arguments.count) ||
        (command == Command::cache && !removals) || command == Command::exports ||
        command == Command::coverage || command == Command::contexts ||
        command == Command::spaces || command == Command::modules || command == Command::windows ||
        command == Command::values || command == Command::calls || is_state ||
        ((command == Command::consistency || !arguments.baseline.empty()) && !arguments.count) ||
        (!arguments.show.empty() && !arguments.count);
    if (!has_rows && is_lines)
        throw UsageError("this command prints text or json");
}
} // namespace

Arguments parse_arguments(const std::vector<std::string> &arguments)
{
    Arguments result;
    std::vector<std::string> positional;
    std::vector<const Option *> used;
    bool options_end = false;
    for (size_t at = 0; at < arguments.size(); ++at)
    {
        std::string name = arguments[at];
        if (options_end || name.size() < 2 || name[0] != '-')
        {
            positional.push_back(name);
            continue;
        }
        if (name == "--")
        {
            options_end = true;
            continue;
        }
        const size_t equals = name.compare(0, 2, "--") ? std::string::npos : name.find('=');
        const bool has_value = equals != std::string::npos;
        std::string value;
        if (has_value)
        {
            value = name.substr(equals + 1);
            name.resize(equals);
        }
        const Option &option = find_option(name);
        used.push_back(&option);
        if (option.flag)
        {
            if (has_value)
                throw UsageError(name + " has no value");
            result.*option.flag = true;
            continue;
        }
        if (!has_value)
        {
            if (at + 1 == arguments.size())
                throw UsageError(name + " needs a value");
            value = arguments[++at];
        }
        option.set(result, value, name);
    }
    if (result.help || result.version)
        return result;
    if (positional.empty())
        throw UsageError("a command is missing");
    result.command = parse_command(positional[0]);
    const size_t files = result.command == Command::cache     ? 0
                         : result.command == Command::compare ? 2
                                                              : 1;
    if (positional.size() != 1 + files)
        throw UsageError(positional.size() < 1 + files
                             ? "a file is missing"
                             : "\"" + positional[1 + files] + "\" is too much");
    if (files == 2)
        for (size_t side = 0; side < 2; ++side)
        {
            std::vector<std::string> &names = result.sides[side].files;
            names.insert(names.begin(), positional[1 + side]);
        }
    else if (files)
        result.file = positional[1];
    check_combination(result, used);
    if (result.command == Command::exports && result.format == Format::text)
        result.format = Format::jsonl;
    return result;
}
} // namespace chernobog::trace::cli

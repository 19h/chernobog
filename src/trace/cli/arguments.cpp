#include "arguments.hpp"
#include <tuple>

namespace chernobog::trace::cli
{
const char *const help_text =
    R"(chernobog-trace: read execution recordings of RAX

Usage: chernobog-trace COMMAND FILE [OPTIONS]

FILE is a recording (.rxt) or an older trace from `rax --trace`,
`rax-user --trace` or `rax-user --mem-trace`. An older trace is converted in
memory each time; `import` keeps the result.

Commands:
  inspect              What the recording contains and how it ended
  verify               Check every digest and restore every instruction
  events               Executed instructions in their order
  coverage             Executed addresses and how often each ran
  contexts             Guest threads or CPUs
  import -o OUT.rxt    Convert an older trace into a recording

Options for events and coverage:
  --address A[:B]      Only instructions at A, or from A up to but not
                       including B. Can be repeated.
  --lane N             Only this lane; `inspect` lists them
  --context N          Only this guest thread or CPU
  --window N           Only this recording window
  --events A:B         Only events from A up to but not including B
  --from N             Start at this event, or at this address for coverage
  --limit N            Print at most N rows (events: 100, coverage: all)
  --count              Print only the number of events (events)
  --ranges             Join adjacent instructions (coverage)

Output:
  --format FORMAT      text (default), json, jsonl or csv. The last two are
                       for events, coverage and contexts.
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
  3    A file cannot be read or written
  130  Interrupted
)";

namespace
{
uint64_t parse_number(const std::string &text, const std::string &option)
{
    const bool hexadecimal =
        text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X');
    const unsigned base = hexadecimal ? 16 : 10;
    uint64_t value = 0;
    bool valid = !text.empty();
    for (size_t at = hexadecimal ? 2 : 0; valid && at < text.size(); ++at)
    {
        const char character = text[at];
        const char lower = char(character | 0x20);
        unsigned digit = base;
        if (character >= '0' && character <= '9')
            digit = unsigned(character - '0');
        else if (lower >= 'a' && lower <= 'f')
            digit = unsigned(lower - 'a' + 10);
        valid = digit < base && value <= (~uint64_t(0) - digit) / base;
        value = value * base + digit;
    }
    if (!valid)
        throw UsageError(option + ": \"" + text + "\" is not a number");
    return value;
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

Command parse_command(const std::string &name)
{
    constexpr const char *names[] = {"inspect",  "verify",   "events",
                                     "coverage", "contexts", "import"};
    for (size_t index = 0; index < std::size(names); ++index)
        if (name == names[index])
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

// Options that a command would ignore are errors, so that nobody relies on
// them.
void check_options(const Arguments &arguments, const std::vector<std::string> &used)
{
    const Command command = arguments.command;
    const bool selects = command == Command::events || command == Command::coverage;
    for (const std::string &option : used)
    {
        bool fits = true;
        if (option == "--count")
            fits = command == Command::events;
        else if (option == "--ranges")
            fits = command == Command::coverage;
        else if (option == "-o")
            fits = command == Command::import;
        else if (option != "--format")
            fits = selects;
        if (!fits)
            throw UsageError(option + " does not fit this command");
    }
    if (command == Command::import && arguments.output.empty())
        throw UsageError("import needs -o with the name of the recording");
    const bool rows = (selects && !arguments.count) || command == Command::contexts;
    if (!rows && (arguments.format == Format::csv || arguments.format == Format::jsonl))
        throw UsageError("this command prints text or json");
}
} // namespace

Arguments parse_arguments(const std::vector<std::string> &arguments)
{
    Arguments result;
    std::vector<std::string> positional, used;
    bool options_end = false;
    for (size_t at = 0; at < arguments.size(); ++at)
    {
        std::string option = arguments[at];
        if (options_end || option.size() < 2 || option[0] != '-')
        {
            positional.push_back(option);
            continue;
        }
        if (option == "--")
        {
            options_end = true;
            continue;
        }
        if (option == "-h" || option == "--help")
            result.help = true;
        else if (option == "--version")
            result.version = true;
        else if (option == "--count")
            result.count = true;
        else if (option == "--ranges")
            result.ranges = true;
        else
        {
            std::string value;
            const size_t equals = option.find('=');
            if (option.compare(0, 2, "--") == 0 && equals != std::string::npos)
            {
                value = option.substr(equals + 1);
                option.resize(equals);
            }
            else if (at + 1 < arguments.size())
                value = arguments[++at];
            else
                throw UsageError(option + " needs a value");
            if (option == "--output")
                option = "-o";
            if (option == "--address")
                result.filter.addresses.push_back(parse_address(value, option));
            else if (option == "--lane")
            {
                const uint64_t lane = parse_number(value, option);
                if (lane > 0xffffffff)
                    throw UsageError("--lane: there is no such lane");
                result.filter.lane = uint32_t(lane);
            }
            else if (option == "--context")
                result.filter.context = parse_number(value, option);
            else if (option == "--window")
                result.filter.window = parse_number(value, option);
            else if (option == "--events")
                std::tie(result.filter.begin, result.filter.end) = parse_range(value, option);
            else if (option == "--from")
                result.from = parse_number(value, option);
            else if (option == "--limit")
                result.limit = parse_number(value, option);
            else if (option == "--format")
                result.format = parse_format(value);
            else if (option == "-o")
                result.output = value;
            else
                throw UsageError("unknown option " + option);
        }
        used.push_back(option);
    }
    if (result.help || result.version)
        return result;
    if (positional.empty())
        throw UsageError("a command is missing");
    result.command = parse_command(positional[0]);
    if (positional.size() != 2)
        throw UsageError(positional.size() < 2 ? "a file is missing" : "only one file is possible");
    result.file = positional[1];
    check_options(result, used);
    return result;
}
} // namespace chernobog::trace::cli

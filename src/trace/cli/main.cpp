#include "output.hpp"
#include "trace/file.hpp"
#include "trace/sha256.hpp"

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <system_error>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

using namespace chernobog::trace;
using namespace chernobog::trace::cli;

namespace
{
enum Status
{
    success = 0,
    damaged = 1,
    usage = 2,
    system_failure = 3,
    unavailable = 4,
    interrupted = 130
};
constexpr uint64_t default_events = 100;
// Rows are collected before they are printed.
constexpr uint64_t max_rows = 1000000;

Progress progress;

void interrupt(int)
{
    progress.cancel();
    // The next signal ends the program without waiting.
    std::signal(SIGINT, SIG_DFL);
}

[[noreturn]] void fail_system(const std::string &what)
{
    throw std::system_error(errno ? errno : EIO, std::generic_category(), what);
}

void print(const std::string &text)
{
    errno = 0;
    if (std::fwrite(text.data(), 1, text.size(), stdout) != text.size() || std::fflush(stdout))
        fail_system("standard output");
}

void warn(const std::string &text)
{
    std::fprintf(stderr, "chernobog-trace: %s\n", Value::text(text).plain().c_str());
}

// Parts of an older trace that did not become part of the recording.
void warn_about(const ImportReport &report)
{
    for (const Omission &omission : report.omissions)
        warn("not imported: " + omission.what + " (" + std::to_string(omission.count) +
             ", the first at " + std::to_string(omission.first) + ")");
}

void print_table(const Table &table, const Arguments &arguments)
{
    print(render(table, arguments.format));
    if (!table.next.is_missing() && arguments.format != Format::json)
        warn(std::string("there is more; continue with ") +
             (arguments.before ? "--before " : "--from ") + table.next.plain());
}

int run_events(const OpenTrace &trace, const Arguments &arguments)
{
    const size_t limit = size_t(std::min(arguments.limit.value_or(default_events), max_rows));
    if (arguments.before)
    {
        print_table(describe_events_before(*trace.store, arguments.filter, *arguments.before, limit,
                                           &progress),
                    arguments);
        return success;
    }
    if (!arguments.count)
    {
        print_table(
            describe_events(*trace.store, arguments.filter, arguments.from, limit, &progress),
            arguments);
        return success;
    }
    Filter filter = arguments.filter;
    filter.begin = std::max(filter.begin, arguments.from);
    const uint64_t count = Query(*trace.store, filter, &progress).count(&progress);
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("count", Value::number(count));
    print(arguments.format == Format::json ? result.json() + '\n' : std::to_string(count) + '\n');
    return success;
}

// Rows are written while they are made, so that their number is not limited.
int run_export(const OpenTrace &trace, const Arguments &arguments)
{
    constexpr size_t block = size_t(1) << 20;
    std::optional<NewFile> file;
    std::optional<StatusLine> status;
    if (!arguments.output.empty())
    {
        file.emplace(std::filesystem::u8path(arguments.output));
        status.emplace(progress);
    }
    const auto write = [&](std::string &text)
    {
        if (file)
            file->write({text.data(), text.size()});
        else
            print(text);
        text.clear();
    };
    std::string text = render_header(event_columns(), arguments.format);
    visit_events(
        *trace.store, arguments.filter, arguments.from,
        [&](const Value &row)
        {
            append_row(event_columns(), row, arguments.format, text);
            if (text.size() >= block)
                write(text);
        },
        &progress);
    write(text);
    if (file)
        file->commit();
    return success;
}

int run_verify(const OpenTrace &trace, const Arguments &arguments)
{
    const rxt::Recording &recording = trace.store->recording();
    {
        const StatusLine status(progress);
        trace.store->verify(&progress);
    }
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("valid", Value::boolean(true));
    result.set("complete", Value::boolean(recording.is_complete()));
    result.set("closed", Value::boolean(recording.directory().finished));
    result.set("instructions", Value::number(trace.store->events()));
    print(render(result, arguments.format));
    return success;
}

int run_import(const Arguments &arguments)
{
    const std::filesystem::path target = std::filesystem::u8path(arguments.output);
    const std::shared_ptr<const MappedFile> source =
        MappedFile::open(std::filesystem::u8path(arguments.file));
    const std::optional<SourceFormat> format = detect_format(source->bytes());
    if (!format || *format == SourceFormat::rxt)
        throw FormatError(FormatError::Kind::invalid,
                          format ? "already a recording" : "not a trace of RAX");
    std::error_code ignored;
    if (std::filesystem::equivalent(std::filesystem::u8path(arguments.file), target, ignored))
        throw UsageError("-o: the recording would replace the trace");
    Sha256 hash;
    hash.update(source->bytes());
    const Digest digest = hash.finish();
    ImportReport report;
    {
        const StatusLine status(progress);
        NewFile file(target);
        report = import_trace(
            source->bytes(), *format, {{"source-sha256", to_hex({digest.data(), digest.size()})}},
            [&](Bytes bytes) { file.write(bytes); }, &progress);
        file.commit();
    }
    warn_about(report);
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("format", Value::text(name_of(report.format)));
    result.set("instructions", Value::number(report.instructions));
    print(render(result, arguments.format));
    return success;
}

// Checks what the command line says about the recording.
void complete(Arguments &arguments, const Store &store)
{
    const rxt::Recording &recording = store.recording();
    const Filter &filter = arguments.filter;
    if (filter.lane && *filter.lane >= recording.lanes().size())
        throw UsageError("--lane: there is no such lane");
    const auto check = [](const std::vector<uint32_t> &numbers, size_t count, const char *error)
    {
        for (const uint32_t number : numbers)
            if (number >= count)
                throw UsageError(error);
    };
    if (!filter.images.empty())
        check(filter.images, store.history(&progress).images().size(),
              "--module: there is no such module");
    if (!filter.spaces.empty())
        check(filter.spaces, store.history(&progress).spaces().size(),
              "--space: there is no such address space");
    const std::vector<rxt::Register> &registers = recording.config().architecture.registers;
    for (const std::string &name : arguments.registers)
    {
        const auto found =
            std::find_if(registers.begin(), registers.end(),
                         [&](const rxt::Register &entry) { return entry.name == name; });
        if (found == registers.end())
        {
            std::string names;
            for (const rxt::Register &entry : registers)
                names += (names.empty() ? "" : ", ") + entry.name;
            throw UsageError("--changes: \"" + name + "\" is not one of " +
                             (names.empty() ? "the registers, of which there are none" : names));
        }
        arguments.filter.registers.push_back(size_t(found - registers.begin()));
    }
}

std::filesystem::path cache_root(const Arguments &arguments)
{
    return arguments.cache.empty() ? Cache::default_root()
                                   : std::filesystem::u8path(arguments.cache);
}

int run_index(const Arguments &arguments)
{
    Cache::Added added;
    {
        const StatusLine status(progress);
        added = Cache::create(cache_root(arguments))
                    ->add(std::filesystem::u8path(arguments.file), &progress);
    }
    warn_about(added.trace.report);
    print(render(describe_added(added), arguments.format));
    return success;
}

int run_cache(const Arguments &arguments)
{
    const std::filesystem::path root = cache_root(arguments);
    if (arguments.remove_all)
    {
        Cache::remove_all(root);
        return success;
    }
    const bool removes = arguments.remove_stale || !arguments.remove.empty();
    // Listing must also be possible where nothing can be written.
    const bool exists = std::filesystem::exists(root);
    const std::unique_ptr<Cache> cache =
        removes && exists ? Cache::create(root) : Cache::open(root);
    if (!arguments.remove.empty() && !(cache && cache->remove(arguments.remove)))
        throw UsageError("--remove: the cache has no such entry");
    if (arguments.remove_stale && cache)
        cache->remove_stale();
    if (!removes)
        print_table(describe_cache(cache ? cache->entries() : std::vector<Cache::Entry>()),
                    arguments);
    return success;
}

// The cache only makes it faster, so that the file is read without it when it
// cannot be used.
OpenTrace open_file(const Arguments &arguments)
{
    const std::filesystem::path path = std::filesystem::u8path(arguments.file);
    const StatusLine status(progress);
    try
    {
        std::unique_ptr<Cache> cache;
        if (!arguments.no_cache)
            cache = Cache::open(cache_root(arguments));
        if (cache)
            return cache->open_trace(path, &progress);
    }
    catch (const CacheError &error)
    {
        warn(error.what());
    }
    return open_trace(path, &progress);
}

int run(Arguments arguments)
{
    if (arguments.command == Command::import)
        return run_import(arguments);
    if (arguments.command == Command::index)
        return run_index(arguments);
    if (arguments.command == Command::cache)
        return run_cache(arguments);
    const OpenTrace trace = open_file(arguments);
    if (!trace.warning.empty())
        warn(arguments.file + ": " + trace.warning);
    if (arguments.command != Command::inspect)
        warn_about(trace.report);
    const Store &store = *trace.store;
    complete(arguments, store);
    const auto find_summary = [&]
    { return trace.summary ? *trace.summary : summarize(store, &progress); };
    switch (arguments.command)
    {
    case Command::stats:
        print(render(describe_statistics(store, find_summary(), &progress), arguments.format));
        return success;
    case Command::verify:
        return run_verify(trace, arguments);
    case Command::events:
        return run_events(trace, arguments);
    case Command::exports:
        return run_export(trace, arguments);
    case Command::coverage:
        print_table(describe_coverage(store, arguments.filter, arguments.ranges, arguments.from,
                                      size_t(arguments.limit.value_or(~size_t(0) >> 1)), &progress),
                    arguments);
        return success;
    case Command::contexts:
        print_table(describe_contexts(store, find_summary(), &progress), arguments);
        return success;
    case Command::spaces:
        print_table(describe_spaces(store, &progress), arguments);
        return success;
    case Command::modules:
        print_table(describe_modules(store, &progress), arguments);
        if (!store.recording().config().has(rxt::Capability::modules))
            warn("the recording does not tell which other modules were loaded");
        return success;
    case Command::windows:
        print_table(describe_windows(find_summary()), arguments);
        return success;
    default:
        print(render(describe_recording(trace), arguments.format));
        return success;
    }
}
// Returns the exit status. Text is UTF-8 on every system.
int run_program(const std::vector<std::string> &command_line)
{
    Arguments arguments;
    try
    {
        arguments = parse_arguments(command_line);
        if (arguments.help || arguments.version)
        {
            print(arguments.help ? help_text
                                 : "chernobog-trace\nrecording format: " + rxt::format_version() +
                                       "\nresult schema: " + std::to_string(report_schema) + '\n');
            return success;
        }
        std::signal(SIGINT, interrupt);
        return run(arguments);
    }
    catch (const UsageError &error)
    {
        warn(error.what());
        std::fputs("Try chernobog-trace --help.\n", stderr);
        return usage;
    }
    catch (const Cancelled &)
    {
        warn("interrupted");
        return interrupted;
    }
    catch (const UnavailableError &error)
    {
        warn(arguments.file + ": " + error.what());
        return unavailable;
    }
    catch (const FormatError &error)
    {
        warn(arguments.file + ": " + error.what());
        return damaged;
    }
    catch (const std::system_error &error)
    {
        warn(error.what());
        return system_failure;
    }
    catch (const std::exception &error)
    {
        warn(error.what());
        return system_failure;
    }
}
} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t **argv)
{
    // Lines end the same way on every system.
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
    std::vector<std::string> command_line;
    for (int index = 1; index < argc; ++index)
        command_line.push_back(std::filesystem::path(argv[index]).u8string());
    return run_program(command_line);
}
#else
int main(int argc, char **argv)
{
    return run_program(std::vector<std::string>(argv + std::min(argc, 1), argv + argc));
}
#endif

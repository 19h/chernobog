#include "output.hpp"
#include "trace/file.hpp"
#include "trace/sha256.hpp"

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <fstream>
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
        warn("there is more; continue with --from " + table.next.plain());
}

int run_events(const OpenTrace &trace, const Arguments &arguments)
{
    const uint64_t limit = std::min(arguments.limit.value_or(default_events), max_rows);
    if (!arguments.count)
    {
        print_table(describe_events(*trace.store, arguments.filter, arguments.from, size_t(limit),
                                    &progress),
                    arguments);
        return success;
    }
    Filter filter = arguments.filter;
    filter.begin = std::max(filter.begin, arguments.from);
    const uint64_t count = Query(*trace.store, filter).count(&progress);
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("count", Value::number(count));
    print(arguments.format == Format::json ? result.json() + '\n' : std::to_string(count) + '\n');
    return success;
}

int run_verify(const OpenTrace &trace, const Arguments &arguments)
{
    const rxt::Recording &recording = trace.store->recording();
    progress.start(trace.store->events());
    const bool finished = recording.verify(
        [](uint64_t instructions)
        {
            progress.advance(instructions - progress.done());
            return !progress.is_cancelled();
        });
    if (!finished)
        throw Cancelled();
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("valid", Value::boolean(true));
    result.set("complete", Value::boolean(recording.is_complete()));
    result.set("closed", Value::boolean(recording.directory().finished));
    result.set("instructions", Value::number(trace.store->events()));
    print(render(result, arguments.format));
    return success;
}

// Writes next to the target and renames at the end, so that a failure leaves
// nothing behind that looks like a recording.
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
    // The file is closed before it is removed.
    struct Partial
    {
        std::filesystem::path path;
        bool exists = false;
        ~Partial()
        {
            std::error_code ignored;
            if (exists)
                std::filesystem::remove(path, ignored);
        }
    } partial;
    partial.path = target;
    partial.path += ".partial";
    errno = 0;
    std::ofstream file(partial.path, std::ios::binary | std::ios::trunc);
    if (!file)
        fail_system(arguments.output);
    partial.exists = true;
    const auto sink = [&](Bytes bytes)
    {
        file.write(reinterpret_cast<const char *>(bytes.data), std::streamsize(bytes.size));
        if (!file)
            fail_system(arguments.output);
    };
    const ImportReport report =
        import_trace(source->bytes(), *format,
                     {{"source-sha256", to_hex({digest.data(), digest.size()})}}, sink, &progress);
    file.close();
    if (!file)
        fail_system(arguments.output);
    std::filesystem::rename(partial.path, target);
    partial.exists = false;
    warn_about(report);
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("format", Value::text(name_of(report.format)));
    result.set("instructions", Value::number(report.instructions));
    print(render(result, arguments.format));
    return success;
}

int run(const Arguments &arguments)
{
    if (arguments.command == Command::import)
        return run_import(arguments);
    const OpenTrace trace = open_trace(std::filesystem::u8path(arguments.file), &progress);
    if (arguments.command != Command::inspect)
        warn_about(trace.report);
    if (arguments.filter.lane && *arguments.filter.lane >= trace.store->recording().lanes().size())
        throw UsageError("--lane: there is no such lane");
    switch (arguments.command)
    {
    case Command::verify:
        return run_verify(trace, arguments);
    case Command::events:
        return run_events(trace, arguments);
    case Command::coverage:
        print_table(describe_coverage(*trace.store, arguments.filter, arguments.ranges,
                                      arguments.from,
                                      size_t(arguments.limit.value_or(~size_t(0) >> 1)), &progress),
                    arguments);
        return success;
    case Command::contexts:
        print_table(describe_contexts(*trace.store, &progress), arguments);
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

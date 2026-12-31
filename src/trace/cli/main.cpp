#include "output.hpp"
#include "trace/baseline.hpp"
#include "trace/claim_report.hpp"
#include "trace/code_report.hpp"
#include "trace/comparison_report.hpp"
#include "trace/file.hpp"
#include "trace/invocation_report.hpp"
#include "trace/options.hpp"
#include "trace/sha256.hpp"
#include "trace/state_report.hpp"
#include "trace/value_report.hpp"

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
    refuted = 5,
    interrupted = 130
};

Progress progress;
// The one that is read, or empty when several ones are.
std::string current_file;

std::string about_file(const std::string &problem)
{
    return current_file.empty() ? problem : current_file + ": " + problem;
}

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

// Only JSON has a place for what is known about all rows.
void print_table(const StateReport &report, const Arguments &arguments)
{
    if (arguments.format == Format::json)
        print(report.value().json() + '\n');
    else
        print_table(report.table, arguments);
}

void print_count(uint64_t count, const Arguments &arguments)
{
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("count", Value::number(count));
    print(arguments.format == Format::json ? result.json() + '\n' : std::to_string(count) + '\n');
}

// Prints a table, or only what is known about all of its rows.
void print_report(const StateReport &report, const Arguments &arguments)
{
    if (!arguments.count)
    {
        print_table(report, arguments);
        return;
    }
    Value facts = Value::object();
    facts.set("schema", Value::number(report_schema));
    for (const auto &[name, fact] : *report.facts.members())
        facts.set(name, fact);
    print(render(facts, arguments.format));
}

// Prints rows, or only how many there are. `set_facts` adds what is known about all of them.
template <class SetFacts>
void print_rows(const Table &table, uint64_t count, const Arguments &arguments, SetFacts set_facts)
{
    if (arguments.count)
    {
        print_count(count, arguments);
        return;
    }
    StateReport report{Value::object(), table};
    set_facts(report.facts);
    print_table(report, arguments);
}

// Prints the other end of a call.
int run_call_end(const Store &store, const Arguments &arguments)
{
    CallEnd end;
    try
    {
        check_event(store, arguments.return_of ? *arguments.return_of : *arguments.call_of);
        end = arguments.return_of ? find_return(store, *arguments.return_of, &progress)
                                  : find_call(store, *arguments.call_of, &progress);
    }
    catch (const std::invalid_argument &error)
    {
        throw UsageError(error.what());
    }
    const Table table = describe_call_end(store, end, &progress);
    if (arguments.format == Format::json)
    {
        Value result = table.value();
        set_call_end(result, end);
        print(result.json() + '\n');
        return success;
    }
    print(render(table, arguments.format));
    if (!end.reason.empty())
        warn((end.event ? "not certain: " : "not found: ") + end.reason);
    return success;
}

int run_events(const OpenTrace &trace, const Arguments &arguments)
{
    if (arguments.return_of || arguments.call_of)
        return run_call_end(*trace.store, arguments);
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
    print_count(Query(*trace.store, filter, &progress).count(&progress), arguments);
    return success;
}

StateReport describe_state(const Store &store, const Arguments &arguments)
{
    const uint64_t event = *arguments.event;
    if (arguments.command == Command::registers)
        return describe_registers(store, event, arguments.parts);
    const AddressRange &range = arguments.memory.front();
    if (arguments.uses.empty())
        return describe_memory(store, event, arguments.after ? Moment::after : Moment::before,
                               range, arguments.is_physical, &progress);
    MemoryUseOrder order;
    choose_uses(order, arguments.uses);
    order.is_backwards = arguments.before.has_value();
    order.event = arguments.before.value_or(arguments.from);
    order.limit = size_t(std::min<uint64_t>(arguments.limit.value_or(default_uses), max_rows));
    return describe_memory_uses(store, event, range, arguments.is_physical, order, &progress);
}

// Prints the registers or the memory at an event.
int run_state(const Store &store, const Arguments &arguments)
{
    StateReport report;
    try
    {
        report = describe_state(store, arguments);
    }
    catch (const std::invalid_argument &error)
    {
        throw UsageError(error.what());
    }
    if (arguments.format == Format::json)
    {
        print(report.value().json() + '\n');
        return success;
    }
    print(render(report.table, arguments.format));
    const Value *certain = report.facts.find("certain");
    if (certain && !*certain->get_boolean())
        warn("the recording does not have everything that changes registers");
    const Value *complete = report.facts.find("complete");
    if (complete && !*complete->get_boolean())
        warn("the recording does not have everything that uses this memory");
    return success;
}

StateReport describe_calls(const Store &store, const Arguments &arguments)
{
    const size_t limit =
        size_t(std::min<uint64_t>(arguments.limit.value_or(default_calls), max_rows));
    StateReport report;
    report.facts = Value::object();
    const Filter &filter = arguments.filter;
    if (arguments.count)
    {
        CallChoice choice;
        choice.filter = choice.targets = filter;
        choice.sites = arguments.sites;
        check_filter(store, choice.sites, &progress);
        const std::vector<CallEdge> edges = count_calls(store, choice, &progress);
        uint64_t count = 0;
        for (const CallEdge &edge : edges)
            count += edge.count;
        report.facts.set("count", Value::number(count));
        report.table = describe_call_counts(store, edges, arguments.from, limit, &progress);
        return report;
    }
    const bool has_code = !filter.addresses.empty() || !filter.images.empty();
    report.table =
        (arguments.at   ? describe_calls_around(store, *arguments.at, &progress)
         : arguments.by ? describe_calls_by(store, *arguments.by, arguments.from, limit, &progress)
         : has_code     ? describe_calls_of(store, filter, arguments.from, limit, &progress)
                        : describe_first_calls(store, filter, arguments.from, limit, &progress))
            .table;
    return report;
}

int run_calls(const Store &store, const Arguments &arguments)
{
    try
    {
        print_table(describe_calls(store, arguments), arguments);
    }
    catch (const std::invalid_argument &error)
    {
        throw UsageError(error.what());
    }
    return success;
}

int run_strings(const Store &store, const Arguments &arguments)
{
    TextOrder order = arguments.texts;
    order.uses.filter = arguments.filter;
    order.is_complete = arguments.is_complete;
    order.has_lifetime = arguments.has_lifetime;
    order.from = arguments.from;
    order.limit =
        arguments.count
            ? 0
            : size_t(std::min<uint64_t>(arguments.limit.value_or(default_texts), max_rows));
    if (arguments.within)
    {
        const Invocations &invocations = store.invocations(&progress);
        if (!*arguments.within || *arguments.within > invocations.size())
            throw UsageError("--within: there is no invocation " +
                             std::to_string(*arguments.within));
        order.uses.parts.emplace().add(invocations.get(*arguments.within));
    }
    const TextRows rows = describe_texts(store, order, &progress);
    print_rows(rows.table, rows.count, arguments, [&](Value &facts) { set_facts(facts, rows); });
    if (rows.is_limited)
        warn("there are more texts than fit into memory");
    return success;
}

int run_allocations(const Store &store, const Arguments &arguments)
{
    std::shared_ptr<const Allocations> all;
    AllocationRows rows;
    try
    {
        for (const AllocatorFunction &function : arguments.allocators)
            check_filter(store, function.code, &progress);
        all = store.allocations(arguments.allocators, &progress);
        if (arguments.owner_of)
            rows =
                describe_allocation_at(store, *all, *arguments.at, *arguments.owner_of, &progress);
        else
        {
            AllocationOrder order = arguments.allocations;
            order.calls = arguments.filter;
            order.event = arguments.at;
            order.from = arguments.from;
            order.limit = arguments.count
                              ? 0
                              : size_t(std::min<uint64_t>(
                                    arguments.limit.value_or(default_allocations), max_rows));
            rows = describe_allocations(store, *all, order, &progress);
        }
    }
    catch (const std::invalid_argument &error)
    {
        throw UsageError(error.what());
    }
    print_rows(rows.table, rows.count, arguments,
               [&](Value &facts) { set_facts(facts, *all, rows); });
    if (all->functions().empty())
        warn("no function that allocates memory is known; see --allocator");
    if (all->unplaced_calls())
        warn("the recording does not have the addresses of " +
             std::to_string(all->unplaced_calls()) + " calls");
    if (all->is_limited())
        warn("there are more calls than fit into memory");
    return success;
}

int run_code(const Store &store, const Arguments &arguments)
{
    CodeOrder order;
    order.is_changed = arguments.is_changed;
    order.has_unchanged = arguments.has_unchanged;
    order.has_regions = arguments.has_regions;
    order.from = arguments.from;
    order.limit =
        arguments.count
            ? 0
            : size_t(std::min<uint64_t>(arguments.limit.value_or(default_code), max_rows));
    const CodeRows rows =
        describe_code(store, find_versions(store, arguments.filter, &progress), order, &progress);
    print_rows(rows.table, rows.count, arguments, [&](Value &facts) { set_facts(facts, rows); });
    if (!rows.has_writes)
        warn("the recording does not have the memory writes, so only changes between two "
             "executions of an address are known");
    else if (!rows.has_changes)
        warn("the recording does not have what something else than an instruction wrote, such as "
             "the operating system, so code from there can be missing");
    if (rows.unplaced)
        warn("what wrote " + std::to_string(rows.unplaced) +
             " instructions is not known, because the recording does not tell where they are "
             "in the memory of the machine");
    return success;
}

// Prints the values that something had at an instruction.
int run_values(const Store &store, const Arguments &arguments)
{
    const rxt::Config &config = store.recording().config();
    std::vector<ValuePlace> places;
    try
    {
        for (const std::string &place : arguments.places)
            places.push_back(parse_place(config.architecture, place));
    }
    catch (const std::invalid_argument &error)
    {
        throw UsageError(error.what());
    }
    check_places(config, places);
    Filter filter = arguments.filter;
    std::vector<Probe> probes;
    for (const ValuePlace &place : places)
        probes.push_back({filter.addresses.front().first, place});
    filter.addresses.clear();
    const bool has_images = !filter.images.empty();
    if (arguments.history)
    {
        const size_t limit = size_t(std::min(arguments.limit.value_or(default_events), max_rows));
        const ValueList list =
            arguments.before
                ? list_values_before(store, filter, probes, *arguments.before, limit, &progress)
                : list_values(store, filter, probes, arguments.from, limit, &progress);
        print_table(describe_values(list, has_images), arguments);
        return success;
    }
    const ValueStatistics statistics =
        count_values(store, filter, probes, 1, usual_values, &progress).front();
    const StateReport report =
        describe_values(statistics, has_images, arguments.from,
                        size_t(std::min(arguments.limit.value_or(default_values), max_rows)));
    if (arguments.format == Format::json)
    {
        print(report.value().json() + '\n');
        return success;
    }
    if (arguments.format == Format::text)
        print(render(report.facts, arguments.format));
    if (!statistics.values)
        warn("there are more than " + std::to_string(usual_values) +
             " different values, which are not listed");
    print_table(report.table, arguments);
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
    try
    {
        complete_filter(store, arguments.names, arguments.filter, &progress);
    }
    catch (const std::invalid_argument &error)
    {
        throw UsageError(error.what());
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
OpenTrace read_file(const Arguments &arguments)
{
    const std::filesystem::path path = std::filesystem::u8path(current_file);
    const StatusLine status(progress);
    try
    {
        std::unique_ptr<Cache> cache;
        if (!arguments.no_cache)
            cache = Cache::open(cache_root(arguments));
        if (cache)
            return cache->open_trace(path, &progress);
    }
    catch (const StorageError &error)
    {
        warn(error.what());
    }
    return open_trace(path, &progress);
}

OpenTrace open_file(const Arguments &arguments, const std::string &file)
{
    current_file = file;
    OpenTrace trace = read_file(arguments);
    if (!trace.warning.empty())
        warn(file + ": " + trace.warning);
    if (arguments.command != Command::inspect)
        warn_about(trace.report);
    return trace;
}

// The part of a recording that a side of a comparison has.
Filter find_part(const Store &store, const Arguments::Side &side)
{
    if (!side.call)
    {
        check_filter(store, side.filter, &progress);
        return side.filter;
    }
    const Invocations &invocations = store.invocations(&progress);
    if (!*side.call || *side.call > invocations.size())
        throw std::invalid_argument("there is no invocation " + std::to_string(*side.call));
    return find_part(invocations.get(*side.call));
}

ComparisonRows describe_differences(const Comparison &comparison, const Arguments &arguments)
{
    ComparisonOrder order;
    order.has_same = arguments.has_same;
    order.is_ranked = arguments.is_ranked;
    order.has_ranges = arguments.ranges;
    order.image = arguments.image;
    order.addresses = arguments.filter.addresses;
    order.from = arguments.from;
    order.limit =
        arguments.count
            ? 0
            : size_t(std::min<uint64_t>(arguments.limit.value_or(default_differences), max_rows));
    // People see a few of them at a glance.
    if (arguments.format == Format::text)
        order.values = 4;
    const std::string &table = arguments.show;
    return table == "code"        ? describe_code(comparison, order, &progress)
           : table == "branches"  ? describe_branches(comparison, order, &progress)
           : table == "calls"     ? describe_calls(comparison, order, &progress)
           : table == "functions" ? describe_functions(comparison, order, &progress)
           : table == "values"    ? describe_arguments(comparison, order, &progress)
           : table == "memory"    ? describe_used_memory(comparison, order, &progress)
           : table == "strings"   ? describe_used_texts(comparison, order, &progress)
           : table == "consensus" ? describe_consensus(comparison, order, &progress)
                                  : describe_path(comparison, order, &progress);
}

int run_compare(const Arguments &arguments)
{
    std::vector<OpenTrace> traces;
    std::vector<std::string> files;
    std::vector<ComparedRecording> recordings;
    Comparison::Sides sides;
    for (size_t side = 0; side < 2; ++side)
        for (const std::string &file : arguments.sides[side].files)
        {
            // Two parts of a recording can be compared, too.
            const auto known = std::find_if(files.begin(), files.end(),
                                            [&](const std::string &other)
                                            {
                                                std::error_code ignored;
                                                return std::filesystem::equivalent(
                                                    std::filesystem::u8path(file),
                                                    std::filesystem::u8path(other), ignored);
                                            });
            const size_t number = size_t(known - files.begin());
            if (known == files.end())
            {
                traces.push_back(open_file(arguments, file));
                files.push_back(file);
                recordings.push_back({traces.back().store.get(), nullptr});
            }
            current_file = file;
            try
            {
                sides[side].push_back(
                    {number, find_part(*recordings[number].store, arguments.sides[side])});
            }
            catch (const std::invalid_argument &error)
            {
                throw UsageError(file + ": " + error.what());
            }
        }
    // What is wrong now can be about any of them.
    current_file.clear();
    const StatusLine status(progress);
    const Comparison comparison(std::move(recordings), std::move(sides), arguments.by_name,
                                &progress);
    if (arguments.show == "images")
    {
        StateReport report{Value::object(), describe_images(comparison)};
        set_sides(report.facts, comparison, &progress);
        print_table(report, arguments);
        return success;
    }
    if (arguments.show.empty())
    {
        // Without a database, nobody knows the arguments of a function.
        print(render(describe_comparison(comparison, {}, &progress), arguments.format));
        return success;
    }
    const ComparisonRows rows = describe_differences(comparison, arguments);
    if (arguments.format == Format::json)
    {
        Value result = arguments.count ? Value::object() : rows.table.value();
        if (arguments.count)
            result.set("schema", Value::number(report_schema));
        result.set("count", Value::number(rows.count));
        set_sides(result, comparison, &progress);
        print(result.json() + '\n');
    }
    else if (arguments.count)
        print_count(rows.count, arguments);
    else
        print_table(rows.table, arguments);
    const std::array<bool, 2> &is_complete = comparison.is_complete(&progress);
    for (size_t side = 0; side < 2; ++side)
        if (!is_complete[side])
            warn(std::string("side ") + (side ? "B" : "A") +
                 " does not have every instruction that ran, so what is missing there can have "
                 "happened");
    return success;
}

// Reads a file with JSON that was given with `option`.
template <class Read> auto read_json(const std::string &path, const std::string &option, Read read)
{
    const std::shared_ptr<const MappedFile> file = MappedFile::open(std::filesystem::u8path(path));
    try
    {
        return read(file->bytes().text());
    }
    catch (const std::invalid_argument &error)
    {
        throw UsageError(option + ": " + path + ": " + error.what());
    }
}

// The images that a baseline is about, or nothing for all of them.
std::optional<std::vector<uint32_t>> choose_images(const Store &store, const Arguments &arguments)
{
    std::vector<uint32_t> images = arguments.filter.images;
    if (arguments.is_program)
    {
        const std::vector<LoadedImage> &all = store.history(&progress).images();
        for (uint32_t image = 0; image < all.size(); ++image)
            if (all[image].module.is_program)
                images.push_back(image);
        if (images.empty())
            throw UnavailableError("the recording does not tell which image is the program "
                                   "(--module)");
    }
    return images.empty() ? std::nullopt : std::optional(std::move(images));
}

int print_baseline(const Baseline &baseline, const Arguments &arguments)
{
    const std::string text = write_baseline(baseline);
    if (arguments.output.empty())
        print(text);
    else
    {
        NewFile file(std::filesystem::u8path(arguments.output));
        file.write({text.data(), text.size()});
        file.commit();
    }
    if (!baseline.is_complete)
        warn("the recording does not have every instruction that ran, so new code stays undecided "
             "with this baseline");
    return success;
}

// Compares a recording with what is expected, or prints what others are expected to do.
int run_regression(const Arguments &arguments)
{
    std::optional<Baseline> expected;
    if (!arguments.baseline.empty())
        expected = read_json(arguments.baseline, "--baseline", read_baseline);
    const OpenTrace trace = open_file(arguments, arguments.file);
    Baseline found;
    {
        const StatusLine status(progress);
        try
        {
            check_filter(*trace.store, arguments.filter, &progress);
        }
        catch (const std::invalid_argument &error)
        {
            throw UsageError(error.what());
        }
        Filter scope = arguments.filter;
        scope.images.clear();
        found =
            find_baseline(*trace.store, scope, choose_images(*trace.store, arguments), &progress);
    }
    if (!expected)
        return print_baseline(found, arguments);

    BaselineOrder order;
    order.compares_counts = arguments.is_exact;
    order.by_name = arguments.by_name;
    order.from = arguments.from;
    order.limit =
        size_t(std::min<uint64_t>(arguments.limit.value_or(default_differences), max_rows));
    const StateReport report = check_baseline(*expected, found, order);
    print_report(report, arguments);
    if (!expected->is_complete || !found.is_complete)
        warn(std::string(found.is_complete ? "the baseline" : "the recording") +
             " does not have every instruction that ran, so what is missing there is undecided");
    if (!*report.facts.find("calls_compared")->get_boolean())
        warn("calls are not compared, because the recording or that of the baseline does not show "
             "where execution went on");
    return is_different(report) ? refuted : success;
}

// Finds the program of the claims in the recording.
Mapping map_program(const Store &store, const DatabaseImage &program, const Arguments &arguments)
{
    MappingChoice choice = arguments.mapping;
    choice.images = arguments.filter.images;
    choice.spaces = arguments.filter.spaces;
    choice.wants_all = arguments.has_all_spaces;
    try
    {
        return Mapping(store, program, std::move(choice), &progress);
    }
    catch (const std::invalid_argument &error)
    {
        throw UsageError(error.what());
    }
}

int run_consistency(const Arguments &arguments)
{
    ClaimFile file = read_json(arguments.claims, "--claims", read_claim_file);
    OpenTrace trace = open_file(arguments, arguments.file);
    const std::shared_ptr<const Store> store = trace.store;
    Filter scope;
    scope.lane = arguments.filter.lane;
    scope.context = arguments.filter.context;
    scope.window = arguments.filter.window;
    scope.begin = arguments.filter.begin;
    scope.end = arguments.filter.end;
    try
    {
        check_filter(*store, scope, &progress);
    }
    catch (const std::invalid_argument &error)
    {
        throw UsageError(error.what());
    }
    Mapping mapping = map_program(*store, file.program, arguments);
    if (mapping.state() == MappingState::ambiguous)
        throw UnavailableError(mapping.problem() + " (--space or --all-spaces)");
    if (!mapping.is_usable())
        throw UnavailableError(mapping.problem() + " (--module or --base)");

    ClaimChoice choice = arguments.claim_choice;
    choice.addresses = arguments.filter.addresses;
    const ChosenClaims claims = choose_claims(std::move(file.claims), choice);
    ClaimOrder order;
    order.verdicts = arguments.verdicts;
    for (const Claim &claim : claims.claims)
        order.texts.push_back(describe(claim));
    order.from = arguments.from;
    order.limit = size_t(std::min<uint64_t>(arguments.limit.value_or(default_claims), max_rows));
    StateReport report;
    {
        const StatusLine status(progress);
        RecordedChecks checks;
        checks.recording = std::make_shared<const LoadedRecording>(
            LoadedRecording{"", std::move(trace), std::nullopt, std::move(mapping)});
        checks.checks = check_claims(*checks.recording, scope, claims.claims, &progress);
        report = describe_checks(claims, {std::move(checks)}, order, &progress);
    }
    // For scripts that only want to know whether something is wrong.
    const bool is_refuted = *report.facts.find(name_of(Verdict::disagreed))->get_number() != 0;
    // People see the most important ones at a glance.
    if (arguments.format == Format::text)
        report.table.columns = {"claim",    "kind",        "database_address",
                                "says",     "source",      "result",
                                "agreeing", "disagreeing", "event",
                                "context",  "observed",    "database_observed",
                                "expected", "inputs",      "reason"};
    print_report(report, arguments);
    return is_refuted ? refuted : success;
}

int run(Arguments arguments)
{
    current_file = arguments.file;
    if (arguments.command == Command::import)
        return run_import(arguments);
    if (arguments.command == Command::index)
        return run_index(arguments);
    if (arguments.command == Command::cache)
        return run_cache(arguments);
    if (arguments.command == Command::compare)
        return run_compare(arguments);
    if (arguments.command == Command::consistency)
        return run_consistency(arguments);
    if (arguments.command == Command::regression)
        return run_regression(arguments);
    const OpenTrace trace = open_file(arguments, arguments.file);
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
    case Command::registers:
    case Command::memory:
        return run_state(store, arguments);
    case Command::values:
        return run_values(store, arguments);
    case Command::calls:
        return run_calls(store, arguments);
    case Command::strings:
        return run_strings(store, arguments);
    case Command::allocations:
        return run_allocations(store, arguments);
    case Command::code:
        return run_code(store, arguments);
    case Command::exports:
        return run_export(trace, arguments);
    case Command::coverage:
    {
        CoverageView view;
        view.ranges = arguments.ranges;
        view.shows_first = arguments.first;
        view.from = arguments.from;
        view.limit = size_t(arguments.limit.value_or(~size_t(0) >> 1));
        print_table(describe_coverage(store, arguments.filter, view, &progress), arguments);
        return success;
    }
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
        warn(about_file(error.what()));
        return unavailable;
    }
    catch (const FormatError &error)
    {
        warn(about_file(error.what()));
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

#include "coverage_request.hpp"
#include "observation.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
// Options about what only one recording has.
constexpr const char *own_options[] = {"recorded", "recorded_address", "module", "space", "process",
                                       "window",   "context",          "lane",   "events"};

void check_usable(const Attachment &attachment)
{
    const Mapping &mapping = attachment.loaded->mapping;
    if (!mapping.is_usable())
        throw RequestError(name_of(mapping.state()), "recording " +
                                                         std::to_string(attachment.number) + ": " +
                                                         mapping.problem());
}

// Adds the numbers in the order in which they are given.
void add_numbers(std::vector<uint32_t> &found, const std::vector<uint64_t> &numbers,
                 const Session &session)
{
    for (const uint64_t number : numbers)
    {
        const Attachment &attachment = find_loaded(session, number);
        check_usable(attachment);
        if (std::find(found.begin(), found.end(), attachment.number) == found.end())
            found.push_back(attachment.number);
    }
}

void add_part(CoverageOrder &order, const Attachment &attachment, Options &options)
{
    order.parts.push_back(
        {attachment.number, attachment.loaded, read_filter(options, attachment.scope)});
}

void read_single(CoverageOrder &order, const Context &context, Options &options)
{
    add_part(order, find_loaded(context), options);
    order.wanted = 1;
    const bool is_recorded = options.flag("recorded");
    FilterOrder &filter = order.parts.front().filter;
    if (is_recorded && filter.is_program)
        throw std::invalid_argument("\"recorded\" does not fit \"address\" and \"program\"");
    // The addresses of the answer are those of the database, unless the question
    // is about others.
    filter.is_program = !is_recorded && filter.filter.addresses.empty() &&
                        filter.filter.images.empty() && filter.filter.spaces.empty();
}

void read_several(CoverageOrder &order, const Context &context, Options &options, bool wants_all)
{
    const Session &session = context.session;
    const std::vector<uint64_t> named = options.numbers("recordings");
    for (const char *name : own_options)
        if (options.has(name))
            throw std::invalid_argument("\"" + std::string(name) +
                                        "\" does not fit several recordings. Each of them keeps "
                                        "the limits that it was selected with");
    if ((wants_all || !named.empty()) && context.question.recording)
        throw std::invalid_argument("the recording must be 0 with \"recordings\" and "
                                    "\"all_recordings\"");
    if (wants_all && !named.empty())
        throw std::invalid_argument("\"recordings\" does not fit \"all_recordings\"");
    if (options.has("recordings") && named.empty())
        throw std::invalid_argument("\"recordings\" has no recording");
    std::vector<uint32_t> wanted, others;
    add_numbers(others, options.numbers("without"), session);
    const auto is_other = [&](uint32_t number)
    { return std::find(others.begin(), others.end(), number) != others.end(); };
    if (wants_all)
    {
        for (const std::unique_ptr<Attachment> &attachment : session.attachments())
            try
            {
                if (is_other(attachment->number))
                    continue;
                check_usable(find_loaded(session, attachment->number));
                wanted.push_back(attachment->number);
            }
            catch (const RequestError &error)
            {
                order.omissions.push_back({attachment->number, error.code, error.what()});
            }
        if (wanted.empty())
            throw RequestError("no-recording", "none of the recordings can be used");
    }
    else
        add_numbers(wanted,
                    named.empty() ? std::vector<uint64_t>{context.question.recording} : named,
                    session);
    order.wanted = wanted.size();
    for (const uint32_t number : wanted)
        if (is_other(number))
            throw std::invalid_argument("recording " + std::to_string(number) +
                                        " cannot be wanted and also be in \"without\"");
    if (order.has_first && wanted.size() > 1)
        throw std::invalid_argument("\"first\" is only possible with one wanted recording, because "
                                    "the events of several ones have no order");
    wanted.insert(wanted.end(), others.begin(), others.end());
    for (const uint32_t number : wanted)
    {
        add_part(order, *session.find(number), options);
        order.parts.back().filter.is_program = true;
    }
}

// Tells for each row whether the database shows what ran.
void add_code(Table &table, const std::vector<CoveredCode> &code, DatabaseReader &database)
{
    CodeComparer comparer(database);
    auto entry = code.begin();
    for (Value &row : table.rows)
    {
        const uint64_t address = *parse_number(*row.find("address")->get_text());
        entry = std::lower_bound(entry, code.end(), address,
                                 [](const CoveredCode &item, uint64_t wanted)
                                 { return item.address < wanted; });
        AddressMatch match;
        for (; entry != code.end() && entry->address == address; ++entry)
            match.add(comparer.compare(address, *entry->form), entry->executions);
        row.set("code", Value::text(name_of(match.best)));
        row.set("matching", Value::number(match.matching));
    }
}

// Counts instead of rows. The code is that of the program unless `database` is
// null.
Value count_coverage(const ProgramCoverage &coverage, DatabaseReader *database)
{
    uint64_t addresses = 0, executions = 0, failures = 0, matching = 0;
    std::map<CodeMatch, uint64_t> matches;
    std::optional<CodeComparer> comparer;
    if (database)
        comparer.emplace(*database);
    for (auto entry = coverage.code.begin(); entry != coverage.code.end();)
    {
        AddressMatch match;
        const uint64_t address = entry->address;
        for (; entry != coverage.code.end() && entry->address == address; ++entry)
        {
            executions += entry->executions;
            failures += entry->failures;
            if (comparer)
                match.add(comparer->compare(address, *entry->form), entry->executions);
        }
        ++addresses;
        ++matches[match.best];
        matching += match.matching;
    }
    Value counts;
    if (database)
    {
        counts = Value::object();
        for (const CodeMatch match :
             {CodeMatch::same, CodeMatch::relocated, CodeMatch::different, CodeMatch::unknown})
            counts.set(name_of(match), Value::number(matches[match]));
    }
    Value result = Value::object();
    result.set("addresses", Value::number(addresses));
    result.set("executions", Value::number(executions));
    result.set("retired", coverage.has_failures ? Value::number(executions - failures) : Value());
    result.set("matching", database ? Value::number(matching) : Value());
    result.set("code", std::move(counts));
    return result;
}

} // namespace

void describe_parts(Value &result, const Session &session, const CoverageOrder &order,
                    const ProgramCoverage &coverage)
{
    Value recordings = Value::list(), omissions = Value::list();
    for (size_t part = 0; part < order.parts.size(); ++part)
    {
        Value row = Value::object();
        // It can have been detached meanwhile.
        if (const Attachment *attachment = session.find(order.parts[part].number))
        {
            set_state(row, *attachment);
            row.set("name", Value::text(attachment->title()));
        }
        else
            row.set("recording", Value::number(order.parts[part].number));
        row.set("without", Value::boolean(part >= order.wanted));
        row.set("addresses", Value::number(coverage.counts[part].addresses));
        row.set("executions", Value::number(coverage.counts[part].executions));
        recordings.push(std::move(row));
    }
    for (const CoverageOrder::Omission &omission : order.omissions)
    {
        Value row = Value::object();
        row.set("recording", Value::number(omission.number));
        row.set("code", Value::text(omission.code));
        row.set("message", Value::text(omission.message));
        omissions.push(std::move(row));
    }
    result.set("recordings", std::move(recordings));
    // Of all recordings, those that could not be used.
    result.set("unusable", std::move(omissions));
}

CoverageOrder read_coverage(const Context &context, Options &options)
{
    CoverageOrder order;
    const bool wants_all = options.flag("all_recordings");
    order.is_shared = options.flag("shared");
    order.has_first = options.flag("first");
    order.is_combined = wants_all || options.has("recordings") || options.has("without");
    if (order.is_combined)
        read_several(order, context, options, wants_all);
    else if (order.is_shared)
        throw std::invalid_argument("\"shared\" needs \"recordings\" or \"all_recordings\"");
    else
        read_single(order, context, options);
    return order;
}

ProgramCoverage find_program_coverage(const CoverageOrder &order, Progress *progress)
{
    ProgramCoverage coverage;
    coverage.has_failures =
        std::all_of(order.parts.begin(), order.parts.begin() + ptrdiff_t(order.wanted),
                    [](const CoverageOrder::Part &part)
                    {
                        const rxt::Config &config = part.recording->store().recording().config();
                        return config.has(rxt::Capability::outcomes);
                    });
    std::vector<std::vector<CoveredCode>> parts;
    for (const CoverageOrder::Part &part : order.parts)
    {
        const bool is_wanted = parts.size() < order.wanted;
        const CoverageDetails details{is_wanted && coverage.has_failures,
                                      is_wanted && order.has_first};
        std::vector<CoveredCode> code;
        try
        {
            const Filter filter = make_filter(part.filter, *part.recording, progress);
            code = find_code(part.recording->store(), filter, details, progress);
        }
        catch (const UnavailableError &error)
        {
            if (!order.is_combined)
                throw;
            throw UnavailableError("recording " + std::to_string(part.number) + ": " +
                                   error.what());
        }
        ProgramCoverage::Count &count = coverage.counts.emplace_back();
        for (CoveredCode &entry : code)
        {
            if (part.filter.is_program)
                entry.address = part.recording->mapping.address_of(entry.address);
            count.addresses += &entry == code.data() || entry.address != (&entry)[-1].address;
            count.executions += entry.executions;
        }
        parts.push_back(std::move(code));
    }
    coverage.code = parts.size() == 1
                        ? std::move(parts.front())
                        : combine_code(std::move(parts), order.wanted, order.is_shared);
    return coverage;
}

Value ask_coverage(const Context &context, Options &options)
{
    constexpr uint64_t usual_limit = 10000;
    const CoverageOrder order = read_coverage(context, options);
    CoverageView view;
    view.from = options.number("from").value_or(0);
    view.ranges = options.flag("ranges");
    view.limit = read_limit(options, usual_limit);
    const bool counts = options.flag("count"), has_functions = options.flag("functions"),
               shows_unobserved = options.flag("unobserved");
    options.finish();
    const FilterOrder &filter = order.parts.front().filter;
    const bool is_program = filter.is_program;
    if (counts + view.ranges + has_functions > 1)
        throw std::invalid_argument(
            "only one of \"count\", \"ranges\" and \"functions\" is possible");
    if (has_functions && !is_program)
        throw std::invalid_argument("\"functions\" are those of the database, which is only "
                                    "about the program");
    if (shows_unobserved && !has_functions)
        throw std::invalid_argument("\"unobserved\" needs \"functions\"");
    const uint64_t base = context.session.program().base;
    Value start = order.is_combined ? Value() : start_answer(find_loaded(context));
    ProgramCoverage coverage;
    Table table;
    context.run(
        [&](Progress *progress)
        {
            coverage = find_program_coverage(order, progress);
            if (counts || has_functions)
                return;
            view.is_relative = !is_program && !filter.filter.images.empty();
            view.has_failures = coverage.has_failures;
            view.shows_first = order.has_first;
            view.shows_recordings = order.is_combined;
            table = describe_coverage(join_code(coverage.code), view);
        });
    if (order.is_combined)
    {
        start = Value::object();
        start.set("schema", Value::number(report_schema));
        describe_parts(start, context.session, order, coverage);
    }
    start.set("addresses", Value::text(is_program ? "database" : "recording"));
    if (counts)
    {
        start.set("coverage", count_coverage(coverage, is_program ? &context.database : nullptr));
        return start;
    }
    if (has_functions)
    {
        const std::vector<DatabaseFunction> functions = context.database.functions();
        CodeComparer comparer(context.database);
        FunctionView shown;
        shown.from = view.from;
        shown.limit = view.limit;
        shown.shows_unobserved = shows_unobserved;
        shown.shows_first = order.has_first;
        shown.has_failures = coverage.has_failures;
        start.set("functions", Value::number(functions.size()));
        return finish_answer(std::move(start),
                             describe_functions(ObservedCode(coverage.code, base), functions, base,
                                                comparer, shown));
    }
    if (is_program && !view.ranges)
        add_code(table, coverage.code, context.database);
    return finish_answer(std::move(start), std::move(table));
}
} // namespace chernobog::trace

#include "priority_request.hpp"
#include "priorities.hpp"
#include <algorithm>
#include <set>

namespace chernobog::trace
{
namespace
{
constexpr uint64_t default_checks = 100;

void change_settings(Options &options, Priorities &priorities)
{
    PrioritySettings settings = priorities.settings();
    const std::optional<std::string> name = options.text("mode");
    if (name)
    {
        const std::optional<PriorityMode> mode = find_priority_mode(*name);
        if (!mode)
            throw std::invalid_argument("\"" + *name + "\" is not off, observed or disagreements");
        settings.mode = *mode;
    }
    const bool changes_order = options.has("deterministic");
    if (changes_order)
        settings.is_deterministic = options.flag("deterministic");
    // The other options must be right, too, before something is changed.
    options.finish();
    if (name || changes_order)
        priorities.choose(settings);
}

Value describe_check(uint64_t function, uint64_t order, const SiteCheck &check,
                     DatabaseReader &database)
{
    const PriorityCause &cause = check.cause;
    const bool is_usual = cause.reason == PriorityReason::usual;
    Value row = Value::object();
    row.set("function", Value::address(function));
    row.set("name", describe_text(database.name(function)));
    row.set("order", Value::number(order));
    row.set("database_address", Value::address(check.address));
    row.set("reason", Value::text(name_of(cause.reason)));
    row.set("recording", is_usual ? Value() : Value::number(cause.recording));
    row.set("event", is_usual ? Value() : Value::number(cause.event));
    row.set("cause_address", is_usual ? Value() : Value::address(cause.address));
    row.set("says", describe_text(cause.claim));
    row.set("times", Value::number(check.times));
    row.set("result", Value::text(name_of(check.result)));
    row.set("elapsed_us", Value::number(check.elapsed_ns / 1000));
    return row;
}

// What an analysis did with the schedules that are wanted.
struct Totals
{
    uint64_t functions = 0, checks = 0, prioritized = 0, completed = 0, unresolved = 0,
             elapsed_ns = 0;
    bool is_complete = true;
    std::set<uint32_t> recordings;
    std::set<std::string> omitted;

    void add(const Schedule &schedule)
    {
        ++functions;
        is_complete &= schedule.is_complete();
        omitted.insert(schedule.omitted().begin(), schedule.omitted().end());
        for (const SiteCheck &check : schedule.checks())
        {
            ++checks;
            if (check.cause.reason != PriorityReason::usual)
            {
                ++prioritized;
                recordings.insert(check.cause.recording);
            }
            ++(check.result == CheckResult::unresolved ? unresolved : completed);
            elapsed_ns += check.elapsed_ns;
        }
    }

    void describe(const Session &session, Value &result) const
    {
        result.set("functions", Value::number(functions));
        result.set("checks", Value::number(checks));
        result.set("prioritized", Value::number(prioritized));
        result.set("completed", Value::number(completed));
        result.set("unresolved", Value::number(unresolved));
        result.set("elapsed_us", Value::number(elapsed_ns / 1000));
        result.set("complete", Value::boolean(is_complete));
        Value list = Value::list();
        for (const uint32_t number : recordings)
        {
            // It can have been detached since then.
            const Attachment *const attachment = session.find(number);
            Value entry = Value::object();
            entry.set("recording", Value::number(number));
            entry.set("name", describe_text(attachment ? attachment->title() : ""));
            entry.set("key", describe_text(attachment ? attachment->key : ""));
            list.push(std::move(entry));
        }
        result.set("recordings", std::move(list));
        result.set("omitted", list_texts({omitted.begin(), omitted.end()}));
    }
};
} // namespace

Value ask_priority(const Context &context, Options &options)
{
    Priorities *const priorities = context.database.priorities();
    if (!priorities)
        throw UnavailableError("no analysis of this database has an order of its own");
    const std::vector<uint64_t> functions = options.numbers("function");
    const uint64_t from = options.number("from").value_or(0);
    const size_t limit = read_limit(options, default_checks);
    change_settings(options, *priorities);

    const PrioritySettings settings = priorities->settings();
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("mode", Value::text(name_of(settings.mode)));
    result.set("deterministic", Value::boolean(settings.is_deterministic));
    Totals totals;
    Table table;
    uint64_t position = 0;
    for (const auto &[function, schedule] : priorities->schedules())
    {
        if (!functions.empty() &&
            std::find(functions.begin(), functions.end(), function) == functions.end())
            continue;
        totals.add(*schedule);
        for (size_t at = 0; at < schedule->checks().size(); ++at, ++position)
            if (position >= from && table.rows.size() < limit)
                table.rows.push_back(
                    describe_check(function, at, schedule->checks()[at], context.database));
            else if (position == from + limit)
                table.next = Value::number(position);
    }
    totals.describe(context.session, result);
    return finish_answer(std::move(result), std::move(table));
}
} // namespace chernobog::trace

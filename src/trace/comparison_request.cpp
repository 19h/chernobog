#include "comparison_request.hpp"
#include "comparison_report.hpp"
#include "comparisons.hpp"
#include "value_text.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
using Describe = ComparisonRows (*)(const Comparison &, const ComparisonOrder &, Progress *);
struct TableKind
{
    const char *name;
    Describe describe;
    // Whether it can be about some addresses only.
    bool has_places;
    // Whether arguments of functions are in it.
    bool has_arguments;
};
constexpr TableKind tables[] = {
    {"code", describe_code, true, false},           {"branches", describe_branches, true, false},
    {"calls", describe_calls, true, false},         {"functions", describe_functions, true, false},
    {"values", describe_arguments, true, true},     {"memory", describe_used_memory, true, false},
    {"strings", describe_used_texts, false, false}, {"consensus", describe_consensus, true, true},
    {"path", describe_path, false, false},
};

// The prototypes of all functions of the program that were called.
Prototypes find_prototypes(const Comparison &comparison, DatabaseReader &database)
{
    Prototypes prototypes;
    const CommonImages &images = comparison.places().images();
    for (const ComparedFunction &function : comparison.functions())
        if (const std::optional<uint64_t> address =
                images.database_address(function.address.image, function.address.address))
            if (std::optional<Prototype> found = database.prototype(*address))
                prototypes.emplace(function.address, std::move(*found));
    return prototypes;
}

// Restricts rows to addresses of the database.
void set_addresses(ComparisonOrder &order, const std::vector<AddressRange> &addresses,
                   const Comparison &comparison)
{
    const CommonImages &images = comparison.places().images();
    if (!images.program())
    {
        const Mapping &mapping = *comparison.places().recordings().front().mapping;
        throw RequestError(mapping.is_usable() ? "unmapped" : name_of(mapping.state()),
                           mapping.problem());
    }
    order.image = images.program();
    const uint64_t base = images.database_base();
    for (const AddressRange &range : addresses)
    {
        if (range.first < base)
            throw RequestError("unmapped", "the program does not have this address");
        order.addresses.push_back({range.first - base, range.last - base});
    }
}

// Adds "text" to the values of an argument, as people read its type.
Value describe_values(const Value &row, const Parameter &parameter, DatabaseReader &database)
{
    Value result = Value::object();
    for (const auto &[name, member] : *row.members())
    {
        if (name != "values")
        {
            result.set(name, member);
            continue;
        }
        Value list = Value::list();
        for (const Value &entry : *member.items())
        {
            Value described = Value::object();
            for (const auto &[inner, content] : *entry.members())
                described.set(inner, content);
            const std::string &text = *entry.find("value")->get_text();
            const Value *const pointer = entry.find("database_address");
            const std::optional<uint64_t> place =
                pointer && pointer->get_text() ? parse_number(*pointer->get_text()) : std::nullopt;
            const std::optional<uint64_t> number = place ? place : parse_number(text);
            ObservedValue value;
            for (size_t at = 0; number && at < parameter.size; ++at)
                value.bytes.push_back(uint8_t(at < 8 ? *number >> (8 * at) : 0));
            described.set("text",
                          Value::text(place    ? address_text(value, place, database)
                                      : number ? value_text(value, place, parameter.look, database)
                                               : text));
            list.push(std::move(described));
        }
        result.set(name, std::move(list));
    }
    return result;
}

// Adds what the database knows about the arguments.
void add_parameters(Table &table, const Prototypes &prototypes, DatabaseReader &database)
{
    for (Value &row : table.rows)
    {
        const Value *const offset = row.find("offset"), *const image = row.find("image");
        const std::string &what = *row.find("what")->get_text();
        const Parameter *parameter = nullptr;
        if (image->get_number() && (what == "argument" || what == "result"))
        {
            const auto known = prototypes.find(
                CommonAddress{uint32_t(*image->get_number()), *parse_number(*offset->get_text())});
            if (known != prototypes.end())
                parameter = what == "result"
                                ? &*known->second.result
                                : &known->second.arguments[*row.find("number")->get_number() - 1];
        }
        if (parameter && row.find("a_known"))
            row = describe_values(row, *parameter, database);
        row.set("parameter", parameter ? describe_text(parameter->name) : Value());
        row.set("type", parameter ? describe_text(parameter->type) : Value());
    }
}
} // namespace

Value ask_compare(const Context &context, Options &options)
{
    const SidesOrder sides = read_sides(context.session, context.question.recording, options);
    const std::string show = options.text("show").value_or("summary");
    ComparisonOrder order;
    order.has_same = options.flag("all");
    order.is_ranked = options.flag("ranked");
    order.has_ranges = options.flag("ranges");
    if (const std::optional<uint64_t> image = options.number("image"))
        order.image = uint32_t(std::min<uint64_t>(*image, CommonPlace::outside));
    order.addresses = options.addresses("offset");
    const std::vector<AddressRange> addresses = options.addresses("address");
    order.from = options.number("from").value_or(0);
    order.limit = read_limit(options, default_differences);
    options.finish();

    const TableKind *const table =
        std::find_if(std::begin(tables), std::end(tables),
                     [&](const TableKind &kind) { return show == kind.name; });
    const bool is_table = table != std::end(tables);
    if (!is_table && show != "summary" && show != "images")
        throw std::invalid_argument("there is no table \"" + show + '"');
    const bool has_place = order.image || !order.addresses.empty() || !addresses.empty();
    if (has_place && !(is_table && table->has_places))
        throw std::invalid_argument("\"address\", \"image\" and \"offset\" do not fit \"" + show +
                                    '"');
    if (!addresses.empty() && (order.image || !order.addresses.empty()))
        throw std::invalid_argument("\"address\" does not fit \"image\" and \"offset\"");
    if (order.has_ranges && show != "code")
        throw std::invalid_argument("\"ranges\" needs the table \"code\"");

    // Others can ask while something is searched, and detach the recordings.
    Value start = start_answer(find_loaded(context));
    start.set("a_recordings", list_recordings(sides.sides[0]));
    start.set("b_recordings", list_recordings(sides.sides[1]));
    start.set("show", Value::text(show));
    Comparisons &comparisons = context.session.comparisons();
    std::shared_ptr<const Comparison> comparison;
    const bool needs_functions = show == "summary" || (is_table && table->has_arguments);
    bool has_functions = false;
    context.run(
        [&](Progress *progress)
        {
            comparison = comparisons.get(sides, progress);
            if (!needs_functions)
                return;
            try
            {
                comparison->functions(progress);
                has_functions = true;
            }
            catch (const UnavailableError &)
            {
                // The answer tells why.
            }
        });
    if (has_functions)
        order.prototypes = find_prototypes(*comparison, context.database);
    if (!addresses.empty())
        set_addresses(order, addresses, *comparison);

    Value summary;
    ComparisonRows rows;
    context.run(
        [&](Progress *progress)
        {
            set_sides(start, *comparison, progress);
            if (show == "summary")
                summary = describe_comparison(*comparison, order.prototypes, progress);
            else if (is_table)
                rows = table->describe(*comparison, order, progress);
            else
                rows.table = describe_images(*comparison);
        });
    if (show == "summary")
    {
        for (const auto &[name, member] : *summary.members())
            if (!start.find(name))
                start.set(name, member);
        return start;
    }
    if (is_table && table->has_arguments)
        add_parameters(rows.table, order.prototypes, context.database);
    if (is_table)
        start.set("count", Value::number(rows.count));
    return finish_answer(std::move(start), std::move(rows.table));
}
} // namespace chernobog::trace

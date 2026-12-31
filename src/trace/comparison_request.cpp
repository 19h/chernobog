#include "comparison_request.hpp"
#include "comparison_report.hpp"
#include "value_text.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
// How many comparisons are kept.
constexpr size_t most_comparisons = 4;

// ---- What is compared ----

// Which recordings a side has, and which part of each of them.
struct SideOrder
{
    std::vector<const Attachment *> attachments;
    Scope scope;
    std::optional<uint64_t> call;
};

// The recordings with a tag. When there are none, the one with a name.
std::vector<uint32_t> find_named(const Session &session, const std::string &text)
{
    std::vector<uint32_t> tagged, named;
    for (const std::unique_ptr<Attachment> &attachment : session.attachments())
    {
        const std::vector<std::string> &tags = attachment->labels.tags;
        if (std::find(tags.begin(), tags.end(), text) != tags.end())
            tagged.push_back(attachment->number);
        if (attachment->title() == text)
            named.push_back(attachment->number);
    }
    if (tagged.empty() && named.size() > 1)
        throw std::invalid_argument("several recordings have the name \"" + text +
                                    "\". Use the number of one");
    return tagged.empty() ? named : tagged;
}

// `wanted` is a tag, a name or a number.
void add_recordings(const Session &session, const Value &wanted,
                    std::vector<const Attachment *> &attachments)
{
    const std::string *const text = wanted.get_text();
    std::vector<uint32_t> numbers;
    if (text)
        numbers = find_named(session, *text);
    if (numbers.empty())
    {
        const std::optional<uint64_t> number = text ? parse_number(*text) : std::nullopt;
        if (!number && !wanted.get_number())
        {
            if (text)
                throw RequestError("no-recording",
                                   "no recording has the tag or name \"" + *text + '"');
            throw std::invalid_argument("a recording is a number, a tag or a name");
        }
        numbers.push_back(find_attachment(session, number ? *number : *wanted.get_number()).number);
    }
    for (const uint32_t number : numbers)
    {
        const Attachment &attachment = find_loaded(session, number);
        if (std::find(attachments.begin(), attachments.end(), &attachment) == attachments.end())
            attachments.push_back(&attachment);
    }
}

std::array<SideOrder, 2> read_sides(const Context &context, Options &options)
{
    std::array<SideOrder, 2> sides;
    sides[0].attachments.push_back(&find_loaded(context));
    for (const Value &wanted : options.items("with"))
        add_recordings(context.session, wanted, sides[0].attachments);
    for (const Value &wanted : options.items("against"))
        add_recordings(context.session, wanted, sides[1].attachments);
    if (sides[1].attachments.empty())
        throw std::invalid_argument("\"against\" is missing, which names the other recordings");
    for (size_t side = 0; side < 2; ++side)
    {
        const std::string prefix = side ? "b_" : "a_";
        sides[side].scope = read_scope(options, prefix);
        sides[side].call = options.number(prefix + "call");
        if (sides[side].call &&
            (sides[side].attachments.size() > 1 || !sides[side].scope.is_everything()))
            throw std::invalid_argument('"' + prefix +
                                        "call\" fits one recording without other choices");
    }
    return sides;
}

// Finds the part that an invocation is, which can take long.
Filter find_part(const Store &store, uint64_t number, Progress *progress)
{
    const Invocations &invocations = store.invocations(progress);
    if (!number || number > invocations.size())
        throw std::invalid_argument("there is no invocation " + std::to_string(number));
    return trace::find_part(invocations.get(number));
}

Comparisons::Order make_order(const std::array<SideOrder, 2> &sides, bool by_name,
                              bool wants_everything, const Runner &run)
{
    Comparisons::Order order;
    order.by_name = by_name;
    for (size_t side = 0; side < 2; ++side)
        for (const Attachment *const attachment : sides[side].attachments)
        {
            const auto known =
                std::find(order.recordings.begin(), order.recordings.end(), attachment->loaded);
            ComparedPart part;
            part.recording = size_t(known - order.recordings.begin());
            if (known == order.recordings.end())
                order.recordings.push_back(attachment->loaded);
            sides[side].scope.apply(part.filter);
            if (!sides[side].call && !wants_everything)
                attachment->scope.apply(part.filter);
            order.sides[side].push_back(std::move(part));
        }
    run(
        [&](Progress *progress)
        {
            for (size_t side = 0; side < 2; ++side)
                for (ComparedPart &part : order.sides[side])
                {
                    const Store &store = order.recordings[part.recording]->store();
                    if (sides[side].call)
                        part.filter = find_part(store, *sides[side].call, progress);
                    else
                        check_filter(store, part.filter, progress);
                }
        });
    return order;
}

// ---- What is told ----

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
                   const Comparison &comparison, const Mapping &mapping)
{
    const CommonImages &images = comparison.places().images();
    if (!images.program())
        throw RequestError(mapping.is_usable() ? "unmapped" : name_of(mapping.state()),
                           mapping.problem());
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

Value list_recordings(const std::vector<const Attachment *> &attachments)
{
    Value list = Value::list();
    for (const Attachment *const attachment : attachments)
        list.push(Value::number(attachment->number));
    return list;
}
} // namespace

std::shared_ptr<Comparisons::Entry> Comparisons::get(Order order)
{
    const auto known = std::find_if(entries_.begin(), entries_.end(),
                                    [&](const auto &entry) { return entry->order == order; });
    std::shared_ptr<Entry> entry;
    if (known != entries_.end())
    {
        entry = *known;
        entries_.erase(known);
    }
    else
    {
        entry = std::make_shared<Entry>();
        entry->order = std::move(order);
    }
    entries_.push_front(entry);
    if (entries_.size() > most_comparisons)
        entries_.pop_back();
    return entry;
}

void Comparisons::clean(const Session &session)
{
    const auto is_attached = [&](const std::shared_ptr<const LoadedRecording> &recording)
    {
        return std::any_of(session.attachments().begin(), session.attachments().end(),
                           [&](const std::unique_ptr<Attachment> &attachment)
                           { return attachment->loaded == recording; });
    };
    entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                                  [&](const std::shared_ptr<Entry> &entry)
                                  {
                                      const auto &recordings = entry->order.recordings;
                                      return !std::all_of(recordings.begin(), recordings.end(),
                                                          is_attached);
                                  }),
                   entries_.end());
}

Value ask_compare(const Context &context, Options &options)
{
    const std::array<SideOrder, 2> sides = read_sides(context, options);
    const bool by_name = options.flag("by_name"), wants_everything = options.flag("everything");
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
    Value start = start_answer(*sides[0].attachments.front());
    start.set("a_recordings", list_recordings(sides[0].attachments));
    start.set("b_recordings", list_recordings(sides[1].attachments));
    start.set("show", Value::text(show));
    const std::shared_ptr<Comparisons::Entry> entry = context.session.comparisons().get(
        make_order(sides, by_name, wants_everything, context.run));
    std::shared_ptr<Comparison> comparison = entry->comparison;
    const bool needs_functions = show == "summary" || (is_table && table->has_arguments);
    bool has_functions = false;
    context.run(
        [&](Progress *progress)
        {
            if (!comparison)
            {
                std::vector<ComparedRecording> recordings;
                for (const std::shared_ptr<const LoadedRecording> &loaded : entry->order.recordings)
                    recordings.push_back({&loaded->store(), &loaded->mapping});
                comparison = std::make_shared<Comparison>(std::move(recordings), entry->order.sides,
                                                          by_name, progress);
            }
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
    entry->comparison = comparison;
    if (has_functions)
        order.prototypes = find_prototypes(*comparison, context.database);
    if (!addresses.empty())
        set_addresses(order, addresses, *comparison, entry->order.recordings.front()->mapping);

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

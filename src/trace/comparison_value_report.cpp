#include "comparison_rows.hpp"
#include "consensus.hpp"
#include "report_parts.hpp"
#include <algorithm>
#include <cmath>

namespace chernobog::trace
{
namespace
{
// Describes the values that something had.
class ValueWriter
{
  public:
    ValueWriter(const RowWriter &rows, size_t most) : rows_(rows), most_(most) {}

    // "0x10", "libc.so.6+0x1234", or "memory" for an address of other memory.
    std::string text(const CommonValue &value) const
    {
        const std::string number = *Value::address(value.number).get_text();
        if (value.kind == CommonValue::Kind::number)
            return number;
        if (value.kind == CommonValue::Kind::memory)
            return "memory";
        const Value name = rows_.describe_name(value.image);
        return (name.is_missing() ? "image" + std::to_string(value.image) : *name.get_text()) +
               '+' + number;
    }

    static std::vector<std::string> columns(const RowWriter &rows, std::vector<std::string> before,
                                            const std::vector<std::string> &counts)
    {
        before = rows.add_database(std::move(before));
        before.insert(before.end(), {"change", "certain"});
        for (size_t side = 0; side < 2; ++side)
        {
            std::vector<std::string> names = counts;
            names.insert(names.end(), {"unknown", "different", "lowest", "highest"});
            if (rows.is_group(side))
                names.insert(names.end(), {"parts", "part"});
            else
                names.push_back("last");
            names.push_back("event");
            for (const std::string &name : names)
                before.push_back(side_prefixes[side] + name);
        }
        before.push_back("values");
        return before;
    }

    // `add` adds the counts of a side.
    template <class Add> void set(Value &row, const ComparedValues &values, Add add) const
    {
        const bool is_known = !values.sides[0].unknown && !values.sides[1].unknown;
        rows_.set_change(row, find_change(values), is_known);
        for (size_t number = 0; number < 2; ++number)
        {
            const std::string prefix = side_prefixes[number];
            const ComparedValues::Side &side = values.sides[number];
            add(prefix, number);
            row.set(prefix + "unknown", Value::number(side.unknown));
            const auto different =
                std::count_if(values.values.begin(), values.values.end(),
                              [&](const auto &value) { return value.sides[number].count > 0; });
            row.set(prefix + "different",
                    side.is_many ? Value() : Value::number(uint64_t(different)));
            const bool has_numbers = side.lowest <= side.highest;
            row.set(prefix + "lowest", has_numbers ? Value::address(side.lowest) : Value());
            row.set(prefix + "highest", has_numbers ? Value::address(side.highest) : Value());
            if (rows_.is_group(number))
            {
                row.set(prefix + "parts", Value::number(side.parts));
                row.set(prefix + "part", side.parts ? Value::number(side.part) : Value());
            }
            else
                row.set(prefix + "last", side.last ? Value::text(text(*side.last)) : Value());
            row.set(prefix + "event", side.parts ? Value::number(side.event) : Value());
        }
        row.set("values", list(values));
    }

  private:
    // Those whose shares differ most come first, and then the most frequent ones.
    Value list(const ComparedValues &values) const
    {
        const auto share = [&](const ComparedValues::Value &value, size_t side)
        { return find_share(value.sides[side].count, values.sides[side].known); };
        std::vector<const ComparedValues::Value *> order;
        for (const ComparedValues::Value &value : values.values)
            order.push_back(&value);
        std::stable_sort(order.begin(), order.end(),
                         [&](const ComparedValues::Value *one, const ComparedValues::Value *other)
                         {
                             const auto key = [&](const ComparedValues::Value &value)
                             {
                                 const double first = share(value, 0), second = share(value, 1);
                                 return std::make_pair(std::abs(first - second), first + second);
                             };
                             return key(*one) > key(*other);
                         });
        Value result = Value::list();
        for (size_t at = 0; at < std::min(order.size(), most_); ++at)
        {
            const ComparedValues::Value &value = *order[at];
            Value entry = Value::object();
            entry.set("value", Value::text(text(value.value)));
            if (value.value.kind == CommonValue::Kind::place)
            {
                entry.set("image", Value::number(value.value.image));
                entry.set("offset", Value::address(value.value.number));
                if (rows_.has_database())
                    entry.set("database_address",
                              rows_.describe_database({value.value.image, value.value.number}));
            }
            for (size_t side = 0; side < 2; ++side)
            {
                const ComparedValues::Value::Count &count = value.sides[side];
                const std::string name = side ? "b" : "a";
                // Nothing is known about a side with too many values.
                const bool is_known = !values.sides[side].is_many;
                entry.set(name, is_known ? Value::number(count.count) : Value());
                if (rows_.is_group(side))
                    entry.set(name + "_part", count.count ? Value::number(count.part) : Value());
                entry.set(name + "_event", count.count ? Value::number(count.event) : Value());
            }
            result.push(std::move(entry));
        }
        return result;
    }

    const RowWriter &rows_;
    const size_t most_;
};

// The place of an argument.
Value describe_register(const std::string &name)
{
    return Value::text(name.empty() ? "stack" : name);
}

void check_no_place(const ComparisonOrder &order)
{
    if (order.image || !order.addresses.empty())
        throw std::invalid_argument("strings are compared by their contents, not by addresses");
}
} // namespace

ComparisonRows describe_arguments(const Comparison &comparison, const ComparisonOrder &order,
                                  Progress *progress)
{
    const RowChooser chooser(order);
    const RowWriter writer(comparison, progress);
    const ValueWriter values(writer, order.values);
    std::vector<const ComparedArgument *> rows;
    const auto arguments = comparison.arguments(order.prototypes, progress);
    for (const ComparedArgument &argument : *arguments)
        // `describe_functions` tells which functions only one side called.
        if ((order.has_same || argument.values.is_known()) &&
            chooser.has(find_change(argument.values)) && chooser.has(argument.function))
            rows.push_back(&argument);
    return chooser.describe(
        std::move(rows),
        ValueWriter::columns(writer, {"image", "name", "offset", "what", "number", "place"},
                             {"known"}),
        [](const ComparedArgument *argument) { return argument->values.distance(); },
        [&](const ComparedArgument *argument)
        {
            const bool is_result = argument->number == ComparedArgument::result;
            Value row = Value::object();
            writer.set_place(row, "", argument->function);
            row.set("what", Value::text(is_result ? "result" : "argument"));
            row.set("number", is_result ? Value() : Value::number(argument->number + 1u));
            row.set("place", describe_register(argument->place));
            values.set(
                row, argument->values, [&](const std::string &prefix, size_t side)
                { row.set(prefix + "known", Value::number(argument->values.sides[side].known)); });
            return row;
        },
        progress);
}

ComparisonRows describe_used_memory(const Comparison &comparison, const ComparisonOrder &order,
                                    Progress *progress)
{
    const RowChooser chooser(order);
    const RowWriter writer(comparison, progress);
    const ValueWriter values(writer, order.values);
    std::vector<const ComparedMemory *> rows;
    for (const ComparedMemory &memory : comparison.memory(progress).memory)
        if (chooser.has(find_change(memory.values)) && chooser.has(memory.address))
            rows.push_back(&memory);
    return chooser.describe(
        std::move(rows),
        ValueWriter::columns(writer, {"image", "name", "offset", "size"}, {"reads", "writes"}),
        [](const ComparedMemory *memory) { return memory->values.distance(); },
        [&](const ComparedMemory *memory)
        {
            Value row = Value::object();
            writer.set_place(row, "", memory->address);
            row.set("size", Value::number(memory->size));
            values.set(row, memory->values,
                       [&](const std::string &prefix, size_t side)
                       {
                           row.set(prefix + "reads", Value::number(memory->uses[side].reads));
                           row.set(prefix + "writes", Value::number(memory->uses[side].writes));
                       });
            return row;
        },
        progress);
}

ComparisonRows describe_used_texts(const Comparison &comparison, const ComparisonOrder &order,
                                   Progress *progress)
{
    check_no_place(order);
    const RowChooser chooser(order);
    const RowWriter writer(comparison, progress);
    std::vector<const ComparedText *> rows;
    for (const ComparedText &text : comparison.texts(progress).texts)
        if (chooser.has(find_change(text.sides)))
            rows.push_back(&text);
    std::vector<std::string> columns = writer.columns({"encoding", "size"}, "texts", {});
    columns.push_back("text");
    return chooser.describe(
        std::move(rows), std::move(columns),
        [](const ComparedText *text)
        {
            const uint64_t first = text->sides[0].count, second = text->sides[1].count;
            // One that a side lacks is more than one that it has less often.
            return std::make_tuple(!first || !second,
                                   first > second ? first - second : second - first);
        },
        [&](const ComparedText *text)
        {
            Value row = Value::object();
            row.set("encoding", Value::text(name_of(text->encoding)));
            row.set("size", Value::number(text->size));
            writer.set_counts(row, "texts", find_change(text->sides), text->sides,
                              [](const std::string &, size_t) {});
            row.set("text", Value::text(text->text));
            return row;
        },
        progress);
}

ComparisonRows describe_consensus(const Comparison &comparison, const ComparisonOrder &order,
                                  Progress *progress)
{
    const RowChooser chooser(order);
    const RowWriter writer(comparison, progress);
    const ValueWriter values(writer, order.values);
    const std::vector<SharedFact> facts = find_shared_facts(comparison, order.prototypes, progress);
    std::vector<const SharedFact *> rows;
    for (const SharedFact &fact : facts)
        if ((order.has_same || find_standing(fact.agreement) == Standing::variable) &&
            chooser.has(fact.address))
            rows.push_back(&fact);
    const size_t parts = comparison.sides()[0].size() + comparison.sides()[1].size();
    return chooser.describe(
        std::move(rows),
        writer.add_database({"image", "name", "offset", "what", "number", "place", "standing",
                             "applicable", "missing", "agreeing", "disagreeing", "values"}),
        [](const SharedFact *fact)
        {
            return find_share(fact->agreement.applicable - fact->agreement.agreeing,
                              fact->agreement.applicable);
        },
        [&](const SharedFact *fact)
        {
            const Agreement &agreement = fact->agreement;
            Value row = Value::object();
            writer.set_place(row, "", fact->address);
            row.set("what", Value::text(name_of(fact->what)));
            const bool is_argument = fact->what == SharedFact::What::argument;
            row.set("number", is_argument ? Value::number(fact->number + 1u) : Value());
            row.set("place", fact->place ? describe_register(*fact->place) : Value());
            row.set("standing", Value::text(name_of(find_standing(agreement))));
            row.set("applicable", Value::number(agreement.applicable));
            row.set("missing", Value::number(parts - agreement.applicable));
            row.set("agreeing", Value::number(agreement.agreeing));
            row.set("disagreeing", Value::number(agreement.applicable - agreement.agreeing));
            // Missing when there are too many.
            Value list = agreement.values.empty() ? Value() : Value::list();
            for (size_t at = 0; at < std::min(agreement.values.size(), order.values); ++at)
                list.push(Value::text(fact->what == SharedFact::What::branch
                                          ? agreement.values[at].number ? "taken" : "passed"
                                          : values.text(agreement.values[at])));
            row.set("values", std::move(list));
            return row;
        },
        progress);
}

Value count_values(const Comparison &comparison, const Prototypes &prototypes, Progress *progress)
{
    std::vector<const ComparedArgument *> known;
    const auto arguments = comparison.arguments(prototypes, progress);
    for (const ComparedArgument &argument : *arguments)
        if (argument.values.is_known())
            known.push_back(&argument);
    return count_changes(
        known, [](const ComparedArgument *argument) { return find_change(argument->values); },
        true);
}

Value count_memory(const Comparison &comparison, Progress *progress)
{
    const MemoryComparison &memory = comparison.memory(progress);
    Value result = count_changes(
        memory.memory, [](const ComparedMemory &entry) { return find_change(entry.values); }, true);
    result.set("outside_a", Value::number(memory.outside[0]));
    result.set("outside_b", Value::number(memory.outside[1]));
    return result;
}

Value count_strings(const Comparison &comparison, Progress *progress)
{
    const TextComparison &texts = comparison.texts(progress);
    Value result = count_changes(texts.texts,
                                 [](const ComparedText &text) { return find_change(text.sides); });
    result.set("limited", Value::boolean(texts.is_limited[0] || texts.is_limited[1]));
    return result;
}

Value count_consensus(const Comparison &comparison, const Prototypes &prototypes,
                      Progress *progress)
{
    std::array<uint64_t, size_t(Standing::variable) + 1> counts = {};
    for (const SharedFact &fact : find_shared_facts(comparison, prototypes, progress))
        ++counts[size_t(find_standing(fact.agreement))];
    Value result = Value::object();
    for (size_t standing = 0; standing < counts.size(); ++standing)
        result.set(name_of(Standing(standing)), Value::number(counts[standing]));
    return result;
}
} // namespace chernobog::trace

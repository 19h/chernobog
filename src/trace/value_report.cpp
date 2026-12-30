#include "value_report.hpp"
#include "report_parts.hpp"
#include "wide.hpp"

namespace chernobog::trace
{
namespace
{
// The low bytes of a number, which can have a sign.
Value describe_low(uint64_t number, uint8_t size)
{
    return Value::address(size < 8 ? number & ((uint64_t(1) << 8 * size) - 1) : number);
}

// Thousandths of a percent.
uint64_t share_of(uint64_t count, uint64_t all)
{
    return all ? divide(multiply(count, 100000), all).quotient : 0;
}
} // namespace

const char *name_of(ValueState state)
{
    constexpr const char *names[] = {"known", "unknown", "absent", "different"};
    return names[size_t(state)];
}

void set_value(Value &row, const ObservedValue &value, bool has_images)
{
    Value number = value.bytes.size() <= 8
                       ? Value::address(value.number())
                       : Value::text(wide_number({value.bytes.begin(), value.bytes.end()}));
    const bool is_offset = value.is_relative && has_images;
    row.set("value", is_offset ? Value() : number);
    row.set("offset", is_offset ? std::move(number) : Value());
}

StateReport describe_values(const ValueStatistics &statistics, bool has_images, uint64_t from,
                            size_t limit)
{
    StateReport report;
    report.facts = Value::object();
    Value &facts = report.facts;
    facts.set("known", Value::number(statistics.known));
    facts.set("unknown", Value::number(statistics.unknown));
    facts.set("absent", Value::number(statistics.absent));
    facts.set("different", Value::number(statistics.different));
    facts.set("distinct", statistics.values ? Value::number(statistics.values->size()) : Value());
    const auto &range = statistics.range;
    facts.set("size", range ? Value::number(range->size) : Value());
    facts.set("lowest", range ? Value::address(range->lowest) : Value());
    facts.set("highest", range ? Value::address(range->highest) : Value());
    facts.set("lowest_signed",
              range ? describe_low(uint64_t(range->lowest_signed), range->size) : Value());
    facts.set("highest_signed",
              range ? describe_low(uint64_t(range->highest_signed), range->size) : Value());
    facts.set("first", describe_number(statistics.first));
    facts.set("last", describe_number(statistics.last));
    report.table.columns = {"value", "offset", "count", "percent", "first"};
    if (!statistics.values)
        return report;
    for (uint64_t at = from; at < statistics.values->size(); ++at)
    {
        if (report.table.rows.size() == limit)
        {
            report.table.next = Value::number(at);
            break;
        }
        const ValueCount &entry = (*statistics.values)[size_t(at)];
        Value row = Value::object();
        set_value(row, entry.value, has_images);
        row.set("count", Value::number(entry.count));
        row.set("percent", Value::thousandths(share_of(entry.count, statistics.known)));
        row.set("first", Value::number(entry.first));
        report.table.rows.push_back(std::move(row));
    }
    return report;
}

Table describe_values(const ValueList &list, bool has_images)
{
    Table table;
    table.columns = {"event", "place", "state", "value", "offset"};
    for (const ValueAt &entry : list.values)
    {
        Value row = Value::object();
        row.set("event", Value::number(entry.event));
        row.set("place", Value::number(entry.probe));
        row.set("state", Value::text(name_of(entry.state)));
        if (entry.state == ValueState::known)
            set_value(row, entry.value, has_images);
        else
        {
            row.set("value", Value());
            row.set("offset", Value());
        }
        table.rows.push_back(std::move(row));
    }
    table.next = describe_number(list.next);
    return table;
}
} // namespace chernobog::trace

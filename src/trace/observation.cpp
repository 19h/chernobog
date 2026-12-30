#include "observation.hpp"
#include <algorithm>

namespace chernobog::trace
{
void Observation::add(const Observation &other)
{
    matching += other.matching;
    different += other.different;
    bytes += other.bytes;
    executions += other.executions;
    failures += other.failures;
    highest = std::max(highest, other.highest);
    first = std::min(first, other.first);
}

Observation ObservedCode::find(const AddressRange &range, uint64_t base,
                               CodeComparer &comparer) const
{
    const uint64_t moved = base - base_;
    Observation all;
    // The bytes before it were counted. Instructions can overlap.
    uint64_t counted = range.first;
    auto entry = std::lower_bound(code_.begin(), code_.end(), range.first - moved,
                                  [](const CoveredCode &item, uint64_t wanted)
                                  { return item.address < wanted; });
    while (entry != code_.end() && entry->address + moved >= range.first &&
           entry->address + moved <= range.last)
    {
        const uint64_t recorded = entry->address, address = recorded + moved;
        Observation here;
        uint64_t last = address;
        for (; entry != code_.end() && entry->address == recorded; ++entry)
        {
            if (comparer.compare(address, *entry->form) == CodeMatch::different)
                continue;
            here.matching = 1;
            here.executions += entry->executions;
            here.failures += entry->failures;
            here.first = std::min(here.first, entry->first);
            last = std::max(last, address + std::max<uint64_t>(entry->form->bytes.size(), 1) - 1);
        }
        here.different = here.matching ? 0 : 1;
        here.highest = here.executions - here.failures;
        const uint64_t end = std::min(last, range.last) + 1;
        if (here.matching && end > counted)
        {
            here.bytes = end - std::max(counted, address);
            counted = end;
        }
        all.add(here);
    }
    return all;
}

Table describe_functions(const ObservedCode &code, const std::vector<DatabaseFunction> &functions,
                         uint64_t base, CodeComparer &comparer, const FunctionView &view)
{
    Table table;
    table.columns = {"address",   "size",    "covered",    "addresses",
                     "different", "entries", "executions", "retired"};
    if (view.shows_first)
        table.columns.push_back("first");
    auto function = std::lower_bound(functions.begin(), functions.end(), view.from,
                                     [](const DatabaseFunction &item, uint64_t wanted)
                                     { return item.address < wanted; });
    for (; function != functions.end(); ++function)
    {
        Observation all;
        uint64_t size = 0;
        for (const AddressRange &area : function->areas)
        {
            size += area.last - area.first + 1;
            all.add(code.find(area, base, comparer));
        }
        if (!view.shows_unobserved && !all.matching && !all.different)
            continue;
        if (table.rows.size() == view.limit)
        {
            table.next = Value::address(function->address);
            break;
        }
        const Observation entry = code.find({function->address, function->address}, base, comparer);
        Value row = Value::object();
        row.set("address", Value::address(function->address));
        row.set("size", Value::number(size));
        row.set("covered", Value::number(all.bytes));
        row.set("addresses", Value::number(all.matching));
        row.set("different", Value::number(all.different));
        row.set("entries", Value::number(entry.executions));
        row.set("executions", Value::number(all.executions));
        row.set("retired",
                view.has_failures ? Value::number(all.executions - all.failures) : Value());
        if (view.shows_first)
            row.set("first", all.first == Query::no_event ? Value() : Value::number(all.first));
        table.rows.push_back(std::move(row));
    }
    return table;
}
} // namespace chernobog::trace

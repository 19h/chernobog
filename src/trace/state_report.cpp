#include "state_report.hpp"
#include "options.hpp"
#include "report_parts.hpp"

namespace chernobog::trace
{
namespace
{
const char *name_of(rxt::RegisterClass kind)
{
    constexpr const char *names[] = {"scalar", "flags", "vector"};
    return names[size_t(kind)];
}

const char *name_of(Evidence evidence)
{
    constexpr const char *names[] = {"read",     "write",      "change",
                                     "contents", "later-read", "later-contents"};
    return names[size_t(evidence)];
}

const char *name_of(Absence absence)
{
    constexpr const char *names[] = {"unseen", "left-out", "changed", "no-page", "device"};
    return names[size_t(absence)];
}

Value describe_part(const MemoryPart &part, bool has_address, bool has_physical)
{
    const bool is_known = !part.bytes.empty();
    Value row = Value::object();
    if (has_address)
        row.set("address", Value::address(part.address));
    if (has_physical)
        row.set("physical_address", part.physical ? Value::address(*part.physical) : Value());
    row.set("size", Value::number(part.size));
    row.set("bytes", is_known ? Value::bytes({part.bytes.data(), part.bytes.size()}) : Value());
    row.set("source", is_known ? Value::text(name_of(part.evidence)) : Value());
    row.set("missing", is_known ? Value() : Value::text(name_of(part.absence)));
    row.set("from", describe_number(part.event));
    row.set("certain", is_known ? Value::boolean(part.is_certain) : Value());
    return row;
}
} // namespace

Value StateReport::value() const
{
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    for (const auto &fact : *facts.members())
        result.set(fact.first, fact.second);
    const Value rows = table.value();
    for (const auto &member : *rows.members())
        if (member.first != "schema")
            result.set(member.first, member.second);
    return result;
}

StateReport describe_registers(const Store &store, uint64_t event)
{
    check_event(store, event);
    const RegisterState state = store.states().registers(event);
    const std::vector<rxt::Register> &registers = store.recording().config().architecture.registers;
    StateReport report;
    report.facts = Value::object();
    report.facts.set("event", Value::number(event));
    report.facts.set("context", describe_context(state.context));
    report.facts.set("certain", Value::boolean(state.is_certain));
    report.table.columns = {"register", "class", "before", "after", "set"};
    const auto describe = [](const rxt::Register &entry, const Cells &cells)
    {
        for (const std::optional<uint64_t> &cell : cells)
            if (cell)
                return describe_register(entry, cells);
        return Value();
    };
    for (size_t number = 0; number < registers.size(); ++number)
    {
        const rxt::Register &entry = registers[number];
        Value row = Value::object();
        row.set("register", Value::text(entry.name));
        row.set("class", Value::text(name_of(entry.kind)));
        row.set("before", describe(entry, state.before[number]));
        row.set("after", describe(entry, state.after[number]));
        row.set("set", Value::boolean(state.is_set[number]));
        report.table.rows.push_back(std::move(row));
    }
    return report;
}

StateReport describe_memory(const Store &store, uint64_t event, Moment moment,
                            const AddressRange &range, bool is_physical, Progress *progress)
{
    check_event(store, event);
    if (range.last - range.first >= max_memory)
        throw std::invalid_argument("at most " + std::to_string(max_memory) +
                                    " bytes of memory are possible");
    const uint64_t size = range.last - range.first + 1;
    const StateReader &reader = store.states();
    const MemoryState state =
        is_physical ? reader.physical_memory(event, moment, range.first, size, progress)
                    : reader.memory(event, moment, range.first, size, progress);
    const bool has_physical = store.recording().config().has(rxt::Capability::translations);
    StateReport report;
    report.facts = Value::object();
    report.facts.set("event", Value::number(event));
    report.facts.set("moment", Value::text(moment == Moment::before ? "before" : "after"));
    report.facts.set(is_physical ? "physical_address" : "address", Value::address(range.first));
    report.facts.set("size", Value::number(size));
    Value mapped;
    if (state.mapping)
    {
        mapped = Value::object();
        set_mapping(mapped, *state.mapping->source, state.mapping->access);
    }
    report.facts.set("mapped", std::move(mapped));
    if (!is_physical)
        report.table.columns.push_back("address");
    if (has_physical)
        report.table.columns.push_back("physical_address");
    for (const char *const column : {"size", "bytes", "source", "missing", "from", "certain"})
        report.table.columns.push_back(column);
    for (const MemoryPart &part : state.parts)
        report.table.rows.push_back(describe_part(part, !is_physical, has_physical));
    return report;
}

Moment parse_moment(const std::string &text)
{
    if (text == "before")
        return Moment::before;
    if (text == "after")
        return Moment::after;
    throw std::invalid_argument("\"" + text + "\" is neither \"before\" nor \"after\"");
}
} // namespace chernobog::trace

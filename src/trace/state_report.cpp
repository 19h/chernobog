#include "state_report.hpp"
#include "options.hpp"
#include "register_part.hpp"
#include "report_parts.hpp"
#include <algorithm>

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

const char *name_of(MemoryUse::Kind kind)
{
    constexpr const char *names[] = {"read", "write", "change", "gap"};
    return names[size_t(kind)];
}

void check_size(const AddressRange &range)
{
    if (range.last - range.first >= max_memory)
        throw std::invalid_argument("at most " + std::to_string(max_memory) +
                                    " bytes of memory are possible");
}

// The bytes of a register in ascending order.
std::vector<std::optional<uint8_t>> list_bytes(const Cells &cells)
{
    std::vector<std::optional<uint8_t>> bytes;
    for (const std::optional<uint64_t> &cell : cells)
        for (unsigned byte = 0; byte < 8; ++byte)
            bytes.push_back(cell ? std::optional<uint8_t>(uint8_t(*cell >> (8 * byte)))
                                 : std::nullopt);
    return bytes;
}

// Adds what assemblers know about a register.
void set_parts(Value &row, rxt::Isa isa, const rxt::Register &entry, const Cells &before,
               const Cells &after)
{
    const RegisterLayout layout = describe_layout(isa, entry);
    const std::vector<std::optional<uint8_t>> old = list_bytes(before), now = list_bytes(after);
    const auto describe_part = [](const std::vector<std::optional<uint8_t>> &bytes,
                                  const NamedPart &part) -> Value
    {
        const auto first = bytes.begin() + part.offset, last = first + part.size;
        const auto is_known = [](const std::optional<uint8_t> &byte) { return byte.has_value(); };
        if (std::none_of(first, last, is_known))
            return {};
        uint64_t value = 0;
        for (unsigned byte = 0; byte < std::min<unsigned>(part.size, 8); ++byte)
            value |= uint64_t(first[byte].value_or(0)) << (8 * byte);
        return part.size <= 8 && std::all_of(first, last, is_known)
                   ? Value::address(value)
                   : Value::text(wide_number({first, last}));
    };
    const auto describe_field = [](const Cells &cells, const BitField &field)
    {
        return cells.front() ? Value::number(*cells.front() >> field.first &
                                             ((uint64_t(1) << field.count) - 1))
                             : Value();
    };
    row.set("usual", layout.usual_name.empty() ? Value() : Value::text(layout.usual_name));
    Value parts = Value::list(), fields = Value::list();
    for (const NamedPart &part : layout.parts)
    {
        Value described = Value::object();
        described.set("register", Value::text(part.name));
        described.set("before", describe_part(old, part));
        described.set("after", describe_part(now, part));
        parts.push(std::move(described));
    }
    for (const BitField &field : layout.fields)
    {
        Value described = Value::object();
        described.set("name", Value::text(field.name));
        described.set("meaning", Value::text(field.meaning));
        described.set("before", describe_field(before, field));
        described.set("after", describe_field(after, field));
        fields.push(std::move(described));
    }
    row.set("parts", std::move(parts));
    row.set("fields", std::move(fields));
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

StateReport describe_registers(const Store &store, uint64_t event, bool has_parts)
{
    check_event(store, event);
    const RegisterState state = store.states().registers(event);
    const rxt::Architecture &architecture = store.recording().config().architecture;
    const std::vector<rxt::Register> &registers = architecture.registers;
    StateReport report;
    report.facts = Value::object();
    report.facts.set("event", Value::number(event));
    report.facts.set("context", describe_context(state.context));
    report.facts.set("certain", Value::boolean(state.is_certain));
    report.table.columns = {"register", "class", "before", "after", "set"};
    if (has_parts)
        for (const char *const column : {"usual", "parts", "fields"})
            report.table.columns.push_back(column);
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
        if (has_parts)
            set_parts(row, architecture.isa, entry, state.before[number], state.after[number]);
        report.table.rows.push_back(std::move(row));
    }
    return report;
}

StateReport describe_memory_uses(const Store &store, uint64_t event, const AddressRange &range,
                                 bool is_physical, const MemoryUseOrder &order, Progress *progress)
{
    check_event(store, event);
    check_size(range);
    const MemoryUses found = store.states().memory_uses(event, range, is_physical, order, progress);
    const bool has_physical = store.recording().config().has(rxt::Capability::translations);
    StateReport report;
    report.facts = Value::object();
    report.facts.set("event", Value::number(event));
    report.facts.set(is_physical ? "physical_address" : "address", Value::address(range.first));
    report.facts.set("size", Value::number(range.last - range.first + 1));
    report.facts.set("complete", Value::boolean(found.is_complete));
    report.table.columns = {"event", "kind", "context", "instruction", "address"};
    if (has_physical)
        report.table.columns.push_back("physical_address");
    for (const char *const column : {"size", "bytes"})
        report.table.columns.push_back(column);
    const auto describe_address = [](const std::optional<uint64_t> &address)
    { return address ? Value::address(*address) : Value(); };
    for (const MemoryUse &use : found.uses)
    {
        const bool is_access =
            use.kind == MemoryUse::Kind::read || use.kind == MemoryUse::Kind::write;
        std::optional<Execution> execution;
        if (is_access)
            execution = store.execution(*use.event);
        Value row = Value::object();
        row.set("event", describe_number(use.event));
        row.set("kind", Value::text(name_of(use.kind)));
        row.set("context", execution ? describe_context(execution->context) : Value());
        row.set("instruction", execution ? Value::address(execution->form->address) : Value());
        row.set("address", describe_address(use.address));
        if (has_physical)
            row.set("physical_address", describe_address(use.physical));
        row.set("size", describe_number(use.size));
        row.set("bytes",
                use.bytes.empty() ? Value() : Value::bytes({use.bytes.data(), use.bytes.size()}));
        report.table.rows.push_back(std::move(row));
    }
    report.table.next = describe_number(found.next);
    return report;
}

void choose_uses(MemoryUseOrder &order, const std::vector<std::string> &names)
{
    order.has_reads = order.has_writes = order.has_changes = order.has_gaps = false;
    for (const std::string &name : names)
    {
        const bool is_all = name == "all";
        bool is_known = is_all;
        const auto choose = [&](bool &has, MemoryUse::Kind kind)
        {
            const bool is_this = name == name_of(kind);
            has |= is_all || is_this;
            is_known |= is_this;
        };
        choose(order.has_reads, MemoryUse::Kind::read);
        choose(order.has_writes, MemoryUse::Kind::write);
        choose(order.has_changes, MemoryUse::Kind::change);
        choose(order.has_gaps, MemoryUse::Kind::gap);
        if (!is_known)
            throw std::invalid_argument("\"" + name +
                                        "\" is not one of read, write, change, gap, all");
    }
}

StateReport describe_memory(const Store &store, uint64_t event, Moment moment,
                            const AddressRange &range, bool is_physical, Progress *progress)
{
    check_event(store, event);
    check_size(range);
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
        const uint32_t lane = store.segments()[store.segment_of(event)].lane;
        const std::optional<uint64_t> &end = state.mapping->end;
        mapped = Value::object();
        set_mapping(mapped, *state.mapping->source, state.mapping->access);
        // The first event that finds it like this, and the first one that does not.
        mapped.set("from", describe_number(store.event_of(lane, state.mapping->begin)));
        mapped.set("until", end ? describe_number(store.event_of(lane, *end)) : Value());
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

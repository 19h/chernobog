#include "report.hpp"
#include "coverage.hpp"
#include "effects.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
using rxt::Capability;

struct CapabilityName
{
    Capability capability;
    const char *name;
};
constexpr CapabilityName capability_names[] = {
    {Capability::instruction_bytes, "instruction-bytes"},
    {Capability::registers, "registers"},
    {Capability::flags, "flags"},
    {Capability::vectors, "vectors"},
    {Capability::reads, "reads"},
    {Capability::writes, "writes"},
    {Capability::external_writes, "external-writes"},
    {Capability::physical_addresses, "physical-addresses"},
    {Capability::modules, "modules"},
    {Capability::mappings, "mappings"},
    {Capability::system_calls, "system-calls"},
    {Capability::exceptions, "exceptions"},
    {Capability::serialized, "serialized"},
    {Capability::outcomes, "outcomes"},
    {Capability::transitions, "transitions"},
    {Capability::external_registers, "external-registers"},
};

const char *name_of(rxt::Isa isa)
{
    constexpr const char *names[] = {"x86-64",   "aarch64", "aarch32", "riscv64",
                                     "cortex-m", "hexagon", "ebpf"};
    return names[uint8_t(isa) - 1];
}

const char *name_of(rxt::Profile profile)
{
    constexpr const char *names[] = {"coverage", "instructions", "standard", "full"};
    return names[uint8_t(profile) - 1];
}

const char *name_of(rxt::EndReason reason)
{
    constexpr const char *names[] = {"completed",   "end-address",  "instruction-limit",
                                     "size-limit",  "window-limit", "cancelled",
                                     "guest-exit",  "failed",       "never-triggered",
                                     "unsupported", "unknown"};
    return names[uint8_t(reason) - 1];
}

const char *name_of(rxt::Outcome outcome)
{
    constexpr const char *names[] = {"faulted", "partial", "emulated", "rewound"};
    return names[uint8_t(outcome) - 1];
}

Value describe_mode(rxt::Isa isa, uint8_t mode)
{
    const auto choose = [mode](std::initializer_list<const char *> names)
    {
        const char *name = mode < names.size() ? names.begin()[mode] : nullptr;
        return name ? Value::text(name) : Value();
    };
    switch (isa)
    {
    case rxt::Isa::x86_64:
        return mode == rxt::unknown_mode ? Value() : Value::text(std::to_string(mode));
    case rxt::Isa::aarch64:
        return choose({"a64", nullptr, nullptr, nullptr, "a32", "thumb"});
    case rxt::Isa::aarch32:
        return choose({"a32", "thumb", "jazelle"});
    default:
        return Value();
    }
}

Value describe_context(uint64_t context)
{
    return context == rxt::unknown_context ? Value() : Value::number(context);
}

// A number of `size` bytes from its bytes in ascending order. Those that are
// not known become question marks.
std::string wide_number(const std::vector<std::optional<uint8_t>> &bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string text = "0x";
    for (size_t at = bytes.size(); at-- > 0;)
    {
        const std::optional<uint8_t> byte = bytes[at];
        text += byte ? digits[*byte >> 4] : '?';
        text += byte ? digits[*byte & 15] : '?';
    }
    return text;
}

Value describe_register(const rxt::Register &entry, const RegisterChange &change)
{
    if (entry.bits <= 64 && change.cells.front())
        return Value::address(*change.cells.front());
    std::vector<std::optional<uint8_t>> bytes;
    for (const std::optional<uint64_t> &cell : change.cells)
        for (unsigned byte = 0; byte < 8 && bytes.size() < (entry.bits + 7u) / 8; ++byte)
            bytes.push_back(cell ? std::optional<uint8_t>(uint8_t(*cell >> (8 * byte)))
                                 : std::nullopt);
    return Value::text(wide_number(bytes));
}

Value describe_access(const MemoryAccess &access)
{
    Value row = Value::object();
    row.set("kind", Value::text(access.write ? "write" : "read"));
    row.set("address", Value::address(access.address));
    row.set("size", Value::number(access.size));
    Value contents;
    if (access.bytes && access.size <= 8)
    {
        uint64_t value = 0;
        for (size_t byte = 0; byte < access.bytes->size(); ++byte)
            value |= uint64_t((*access.bytes)[byte]) << (8 * byte);
        contents = Value::address(value);
    }
    else if (access.bytes)
        contents = Value::text(wide_number({access.bytes->begin(), access.bytes->end()}));
    row.set("value", std::move(contents));
    return row;
}

Value describe_lane(const Store &store, uint32_t number)
{
    const rxt::Lane &lane = store.recording().lanes()[number];
    uint64_t instructions = 0;
    for (const uint32_t segment : store.lane(number).segments)
        instructions += store.segments()[segment].instructions;
    Value row = Value::object();
    row.set("lane", Value::number(number));
    row.set("name", Value::text(lane.name));
    row.set("instructions", Value::number(instructions));
    row.set("end", lane.end ? Value::text(name_of(lane.end->reason)) : Value());
    row.set("detail",
            lane.end && !lane.end->detail.empty() ? Value::text(lane.end->detail) : Value());
    row.set("omitted", lane.end && lane.end->omitted ? Value::number(*lane.end->omitted) : Value());
    Value origin;
    if (lane.origin)
    {
        origin = Value::object();
        origin.set("lane", Value::number(lane.origin->lane));
        origin.set("instruction", Value::number(lane.origin->instruction));
    }
    row.set("origin", std::move(origin));
    return row;
}

Value describe_event(const Store &store, EffectReader &effects, uint64_t event)
{
    const rxt::Config &config = store.recording().config();
    const Execution execution = store.execution(event);
    const rxt::Form &form = *execution.form;
    Value row = Value::object();
    row.set("event", Value::number(event));
    row.set("lane", Value::number(execution.lane));
    row.set("context", describe_context(execution.context));
    row.set("window", Value::number(execution.window));
    row.set("address", Value::address(form.address));
    row.set("mode", describe_mode(config.architecture.isa, form.mode));
    row.set("bytes",
            form.bytes.empty() ? Value() : Value::bytes({form.bytes.data(), form.bytes.size()}));
    Value outcome;
    if (execution.outcome)
        outcome = Value::text(name_of(*execution.outcome));
    else if (config.has(Capability::outcomes))
        outcome = Value::text("retired");
    row.set("outcome", std::move(outcome));
    row.set("after_gap", execution.after_gap || config.has(Capability::transitions)
                             ? Value::boolean(execution.after_gap)
                             : Value());

    const bool has_registers = config.has(Capability::registers) || config.has(Capability::flags) ||
                               config.has(Capability::vectors);
    const bool has_accesses = config.has(Capability::reads) || config.has(Capability::writes);
    Effects known;
    if (has_registers || has_accesses)
        known = effects.read(event);
    Value registers, accesses;
    if (has_registers)
    {
        registers = Value::object();
        for (const RegisterChange &change : known.registers)
        {
            const rxt::Register &entry = config.architecture.registers[change.number];
            registers.set(entry.name, describe_register(entry, change));
        }
    }
    if (has_accesses)
    {
        accesses = Value::list();
        for (const MemoryAccess &access : known.accesses)
            accesses.push(describe_access(access));
    }
    row.set("registers", std::move(registers));
    row.set("accesses", std::move(accesses));
    return row;
}

Table describe_list(const Store &store, const std::vector<uint64_t> &events, Value next,
                    const Progress *progress)
{
    Table table;
    table.columns = event_columns();
    table.next = std::move(next);
    EffectReader effects(store);
    for (const uint64_t event : events)
    {
        Progress::check(progress);
        table.rows.push_back(describe_event(store, effects, event));
    }
    return table;
}

// A context or window that several lanes share counts once.
Value count_contexts(const Summary &summary)
{
    std::vector<uint64_t> contexts;
    for (const ContextSummary &context : summary.contexts)
        contexts.push_back(context.context);
    std::sort(contexts.begin(), contexts.end());
    if (!contexts.empty() && contexts.back() == rxt::unknown_context)
        return {};
    return Value::number(
        uint64_t(std::unique(contexts.begin(), contexts.end()) - contexts.begin()));
}

uint64_t count_windows(const Summary &summary)
{
    uint64_t count = 0;
    for (size_t at = 0; at < summary.windows.size(); ++at)
        count += !at || summary.windows[at].window != summary.windows[at - 1].window;
    return count;
}

struct PageCounts
{
    uint64_t read = 0, changed = 0;
};

// Different pages of memory that were used.
PageCounts count_pages(const Store &store)
{
    std::vector<std::pair<uint64_t, uint8_t>> pages;
    for (size_t lane = 0; lane < store.recording().lanes().size(); ++lane)
        for (const rxt::Index &group : store.lane(lane).index)
            for (const rxt::Index::PageEntry &page : group.pages)
                pages.emplace_back(page.number,
                                   (page.reads.empty() ? 0 : rxt::MemoryPage::read) |
                                       (page.changes.empty() ? 0 : rxt::MemoryPage::changed));
    std::sort(pages.begin(), pages.end());
    PageCounts counts;
    for (size_t at = 0; at < pages.size();)
    {
        const uint64_t number = pages[at].first;
        uint8_t uses = 0;
        for (; at < pages.size() && pages[at].first == number; ++at)
            uses |= pages[at].second;
        counts.read += (uses & rxt::MemoryPage::read) != 0;
        counts.changed += (uses & rxt::MemoryPage::changed) != 0;
    }
    return counts;
}

// The bytes of a recording by what they are for.
Value describe_size(const rxt::Recording &recording)
{
    uint64_t execution = 0, code = 0, index = 0;
    for (const rxt::PageRef &page : recording.directory().pages)
        if (page.kind == uint8_t(rxt::PageKind::chunk))
            execution += page.length;
        else if (page.kind == uint8_t(rxt::PageKind::code))
            code += page.length;
        else if (page.kind == uint8_t(rxt::PageKind::index))
            index += page.length;
    const uint64_t file = recording.file().size;
    Value size = Value::object();
    size.set("file", Value::number(file));
    size.set("execution", Value::number(execution));
    size.set("code", Value::number(code));
    size.set("index", Value::number(index));
    size.set("other", Value::number(file - execution - code - index));
    return size;
}

// Appends rows made from `items`, which are in ascending order of `address`.
template <typename Item, typename Make>
void put_rows(Table &table, const std::vector<Item> &items, uint64_t Item::*address, uint64_t from,
              size_t limit, Make make)
{
    auto item = std::lower_bound(items.begin(), items.end(), from,
                                 [address](const Item &entry, uint64_t wanted)
                                 { return entry.*address < wanted; });
    for (; item != items.end() && table.rows.size() < limit; ++item)
        table.rows.push_back(make(*item));
    if (item != items.end())
        table.next = Value::address((*item).*address);
}
} // namespace

Value Table::value() const
{
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("rows", Value::list(rows));
    result.set("next", next);
    return result;
}

Value describe_recording(const OpenTrace &trace)
{
    const Store &store = *trace.store;
    const rxt::Recording &recording = store.recording();
    const rxt::Config &config = recording.config();
    const Digest &identity = recording.directory().identity;
    Value available = Value::list(), unavailable = Value::list();
    for (const CapabilityName &entry : capability_names)
        (config.has(entry.capability) ? available : unavailable).push(Value::text(entry.name));
    Value lanes = Value::list();
    // Unknown when one of them does not tell.
    std::optional<uint64_t> omitted = 0;
    for (uint32_t lane = 0; lane < recording.lanes().size(); ++lane)
    {
        lanes.push(describe_lane(store, lane));
        const std::optional<rxt::LaneEnd> &end = recording.lanes()[lane].end;
        omitted = omitted && end && end->omitted ? std::optional<uint64_t>(*omitted + *end->omitted)
                                                 : std::nullopt;
    }
    Value omissions = Value::list();
    for (const Omission &omission : trace.report.omissions)
    {
        Value row = Value::object();
        row.set("what", Value::text(omission.what));
        row.set("count", Value::number(omission.count));
        row.set("first", Value::number(omission.first));
        omissions.push(std::move(row));
    }
    Value properties = Value::object();
    for (const auto &property : config.properties)
        properties.set(property.first, Value::text(property.second));

    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("format", Value::text(name_of(trace.report.format)));
    result.set("identity", Value::bytes({identity.data(), identity.size()}));
    result.set("architecture", Value::text(name_of(config.architecture.isa)));
    result.set("profile", Value::text(name_of(config.profile)));
    result.set("available", std::move(available));
    result.set("unavailable", std::move(unavailable));
    result.set("complete", Value::boolean(recording.is_complete()));
    result.set("closed", Value::boolean(recording.directory().finished));
    result.set("instructions", Value::number(store.events()));
    result.set("omitted", omitted ? Value::number(*omitted) : Value());
    result.set("omissions", std::move(omissions));
    result.set("properties", std::move(properties));
    result.set("lanes", std::move(lanes));
    return result;
}

Value describe_statistics(const Store &store, const Summary &summary, Progress *progress)
{
    const rxt::Recording &recording = store.recording();
    const rxt::Config &config = recording.config();
    const std::vector<CoveredAddress> addresses =
        find_coverage(store, Query(store, Filter()), progress);
    uint64_t versions = 0, bytes = 0;
    for (const CoveredAddress &entry : addresses)
        versions += entry.versions;
    for (const CoveredRange &range : join_coverage(addresses))
        bytes += range.end - range.begin;

    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("instructions", Value::number(store.events()));
    result.set("lanes", Value::number(recording.lanes().size()));
    result.set("contexts", count_contexts(summary));
    result.set("windows", Value::number(count_windows(summary)));
    result.set("gaps", config.has(Capability::transitions) ? Value::number(summary.gaps) : Value());
    Value outcomes;
    if (config.has(Capability::outcomes))
    {
        outcomes = Value::object();
        for (const rxt::Outcome outcome : {rxt::Outcome::faulted, rxt::Outcome::partial,
                                           rxt::Outcome::emulated, rxt::Outcome::rewound})
            outcomes.set(name_of(outcome), Value::number(summary.outcomes[size_t(outcome)]));
    }
    result.set("outcomes", std::move(outcomes));
    result.set("code_addresses", Value::number(addresses.size()));
    result.set("code_versions", Value::number(versions));
    result.set("code_bytes",
               config.has(Capability::instruction_bytes) ? Value::number(bytes) : Value());
    const PageCounts pages = count_pages(store);
    result.set("pages_read", config.has(Capability::reads) ? Value::number(pages.read) : Value());
    result.set("pages_changed",
               config.has(Capability::writes) ? Value::number(pages.changed) : Value());
    result.set("size", describe_size(recording));
    const uint64_t size = recording.file().size;
    // Rounded to the nearest thousandth.
    result.set("bits_per_instruction",
               store.events()
                   ? Value::thousandths((size * 8000 + store.events() / 2) / store.events())
                   : Value());
    return result;
}

const std::vector<std::string> &event_columns()
{
    static const std::vector<std::string> columns = {"event",     "lane",      "context", "window",
                                                     "address",   "mode",      "bytes",   "outcome",
                                                     "after_gap", "registers", "accesses"};
    return columns;
}

Table describe_events(const Store &store, const Filter &filter, uint64_t from, size_t limit,
                      const Progress *progress)
{
    std::vector<uint64_t> events = Query(store, filter).list(from, limit + 1, progress);
    Value next;
    if (events.size() > limit)
    {
        next = Value::number(events.back());
        events.pop_back();
    }
    return describe_list(store, events, std::move(next), progress);
}

Table describe_events_before(const Store &store, const Filter &filter, uint64_t before,
                             size_t limit, const Progress *progress)
{
    std::vector<uint64_t> events = Query(store, filter).list_before(before, limit + 1, progress);
    Value next;
    if (events.size() > limit)
    {
        // The rows before the first one that is shown.
        next = Value::number(limit ? events[1] : before);
        events.erase(events.begin());
    }
    return describe_list(store, events, std::move(next), progress);
}

void visit_events(const Store &store, const Filter &filter, uint64_t from,
                  const std::function<void(const Value &)> &visit, Progress *progress)
{
    constexpr size_t batch = 4096;
    const Query query(store, filter);
    from = std::max(from, filter.begin);
    const uint64_t end = std::min(filter.end, store.events());
    if (progress)
        progress->start(end > from ? end - from : 0);
    EffectReader effects(store);
    while (from < end)
    {
        const std::vector<uint64_t> events = query.list(from, batch, progress);
        for (const uint64_t event : events)
            visit(describe_event(store, effects, event));
        const uint64_t next = events.size() == batch ? events.back() + 1 : end;
        Progress::step(progress, next - from);
        from = next;
    }
}

Table describe_coverage(const Store &store, const Filter &filter, bool ranges, uint64_t from,
                        size_t limit, Progress *progress)
{
    const std::vector<CoveredAddress> addresses =
        find_coverage(store, Query(store, filter), progress);
    const bool sized = store.recording().config().has(Capability::instruction_bytes);
    Table table;
    if (ranges)
    {
        table.columns = {"begin", "end", "instructions", "executions"};
        put_rows(table, join_coverage(addresses), &CoveredRange::begin, from, limit,
                 [&](const CoveredRange &range)
                 {
                     Value row = Value::object();
                     row.set("begin", Value::address(range.begin));
                     row.set("end", Value::address(range.end));
                     row.set("instructions", Value::number(range.instructions));
                     row.set("executions", Value::number(range.executions));
                     return row;
                 });
        return table;
    }
    table.columns = {"address", "size", "executions", "versions"};
    put_rows(table, addresses, &CoveredAddress::address, from, limit,
             [&](const CoveredAddress &entry)
             {
                 Value row = Value::object();
                 row.set("address", Value::address(entry.address));
                 row.set("size", sized && entry.size ? Value::number(entry.size) : Value());
                 row.set("executions", Value::number(entry.executions));
                 row.set("versions", Value::number(entry.versions));
                 return row;
             });
    return table;
}

Table describe_contexts(const Store &store, const Summary &summary)
{
    Table table;
    table.columns = {"lane", "name", "context", "instructions", "first", "last"};
    for (const ContextSummary &context : summary.contexts)
    {
        Value row = Value::object();
        row.set("lane", Value::number(context.lane));
        row.set("name", Value::text(store.recording().lanes()[context.lane].name));
        row.set("context", describe_context(context.context));
        row.set("instructions", Value::number(context.instructions));
        row.set("first", Value::number(context.first));
        row.set("last", Value::number(context.last));
        table.rows.push_back(std::move(row));
    }
    return table;
}

Table describe_windows(const Summary &summary)
{
    Table table;
    table.columns = {"window", "lane", "instructions", "first", "last"};
    for (const WindowSummary &window : summary.windows)
    {
        Value row = Value::object();
        row.set("window", Value::number(window.window));
        row.set("lane", Value::number(window.lane));
        row.set("instructions", Value::number(window.instructions));
        row.set("first", Value::number(window.first));
        row.set("last", Value::number(window.last));
        table.rows.push_back(std::move(row));
    }
    return table;
}

Table describe_cache(const std::vector<Cache::Entry> &entries)
{
    Table table;
    table.columns = {"key", "format", "instructions", "size", "sources"};
    for (const Cache::Entry &entry : entries)
    {
        Value sources = Value::list();
        for (const Cache::Source &source : entry.sources)
        {
            Value file = Value::object();
            file.set("state", Value::text(name_of(source.state)));
            file.set("path", Value::text(source.path));
            sources.push(std::move(file));
        }
        Value row = Value::object();
        row.set("key", Value::text(entry.key));
        row.set("format", Value::text(name_of(entry.format)));
        row.set("instructions", Value::number(entry.instructions));
        row.set("size", Value::number(entry.bytes));
        row.set("sources", std::move(sources));
        table.rows.push_back(std::move(row));
    }
    return table;
}

Value describe_added(const Cache::Added &added)
{
    Value built = Value::list();
    for (const std::string &part : added.built)
        built.push(Value::text(part));
    Value result = Value::object();
    result.set("schema", Value::number(report_schema));
    result.set("key", Value::text(added.key));
    result.set("format", Value::text(name_of(added.trace.report.format)));
    result.set("instructions", Value::number(added.trace.store->events()));
    result.set("built", std::move(built));
    return result;
}
} // namespace chernobog::trace

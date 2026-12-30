#include "report.hpp"
#include "coverage.hpp"
#include "report_parts.hpp"
#include <algorithm>
#include <map>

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
    {Capability::domains, "domains"},
    {Capability::lifecycle, "lifecycle"},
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

Value describe_format(rxt::ImageFormat format)
{
    constexpr const char *names[] = {nullptr, "elf", "mach-o", "pe", "dyld-cache"};
    const char *name = names[uint8_t(format)];
    return name ? Value::text(name) : Value();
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

// Whether one or more programs were recorded, or a whole system.
Value describe_kind(const OpenTrace &trace)
{
    switch (trace.report.format)
    {
    case SourceFormat::user_text:
    case SourceFormat::memory_trace:
        return Value::text("user");
    case SourceFormat::machine_text:
        return Value::text("system");
    case SourceFormat::rxt:
        break;
    }
    // Only programs have a system that loads modules and maps memory for them.
    const rxt::Config &config = trace.store->recording().config();
    for (const Capability capability :
         {Capability::modules, Capability::mappings, Capability::system_calls})
        if (config.has(capability))
            return Value::text("user");
    return config.has(Capability::domains) ? Value::text("system") : Value();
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

Value describe_happenings(const Store &store, uint32_t lane,
                          const std::vector<Happening> &happenings)
{
    Value list = Value::list();
    for (const Happening &happening : happenings)
        list.push(describe_happening(store, lane, happening));
    return list;
}

// What the rows of events need besides the store.
struct EventReader
{
    const Store &store;
    const History &history;
    EffectReader effects;
    SettingReader settings;

    EventReader(const Store &source, Progress *progress)
        : store(source), history(source.history(progress)), effects(source), settings(source)
    {
    }
};

Value describe_event(EventReader &reader, uint64_t event)
{
    const Store &store = reader.store;
    const rxt::Config &config = store.recording().config();
    const Execution execution = store.execution(event);
    const rxt::Form &form = *execution.form;
    const Setting setting = reader.settings.setting(event);
    const std::optional<uint32_t> image = reader.settings.image(execution, setting);
    Value row = Value::object();
    row.set("event", Value::number(event));
    row.set("lane", Value::number(execution.lane));
    row.set("process", describe_process(reader.history, setting.space));
    row.set("space", describe_number(setting.space));
    row.set("context", describe_context(execution.context));
    row.set("window", Value::number(execution.window));
    row.set("privilege", describe_number(setting.privilege));
    row.set("address", Value::address(form.address));
    row.set("module", describe_number(image));
    row.set("offset",
            image ? Value::address(form.address - reader.history.images()[*image].module.base)
                  : Value());
    row.set("mode", describe_mode(config.architecture.isa, form.mode));
    row.set("bytes",
            form.bytes.empty() ? Value() : Value::bytes({form.bytes.data(), form.bytes.size()}));
    const char *flow = trace::name_of(form.flow);
    row.set("flow", flow ? Value::text(flow) : Value());
    const std::optional<Continuation> next =
        is_transfer(form.flow) ? find_continuation(store, execution) : std::nullopt;
    row.set("target", next ? Value::address(next->address) : Value());
    const bool is_branch = form.flow == rxt::Flow::conditional_jump;
    row.set("taken", next && is_branch && !form.bytes.empty()
                         ? Value::boolean(next->address != form.address + form.bytes.size())
                         : Value());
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
        known = reader.effects.read(event);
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
    const Happenings around = find_happenings(store, event);
    row.set("before", describe_happenings(store, execution.lane, around.before));
    row.set("after", describe_happenings(store, execution.lane, around.after));
    return row;
}

Table describe_list(const Store &store, const std::vector<uint64_t> &events, Value next,
                    Progress *progress)
{
    Table table;
    table.columns = event_columns();
    table.next = std::move(next);
    EventReader reader(store, progress);
    for (const uint64_t event : events)
    {
        Progress::check(progress);
        table.rows.push_back(describe_event(reader, event));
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
    result.set("mode", describe_kind(trace));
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
    const std::vector<CoveredAddress> addresses = find_coverage(store, Filter(), {}, progress);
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
    static const std::vector<std::string> columns = {
        "event",   "lane",    "process",   "space",     "context",  "window", "privilege",
        "address", "module",  "offset",    "mode",      "bytes",    "flow",   "target",
        "taken",   "outcome", "after_gap", "registers", "accesses", "before", "after"};
    return columns;
}

Table describe_events(const Store &store, const Filter &filter, uint64_t from, size_t limit,
                      Progress *progress)
{
    std::vector<uint64_t> events = Query(store, filter, progress).list(from, limit + 1, progress);
    Value next;
    if (events.size() > limit)
    {
        next = Value::number(events.back());
        events.pop_back();
    }
    return describe_list(store, events, std::move(next), progress);
}

Table describe_call_end(const Store &store, const CallEnd &end, Progress *progress)
{
    std::vector<uint64_t> events;
    if (end.event)
        events.push_back(*end.event);
    return describe_list(store, events, {}, progress);
}

void set_call_end(Value &result, const CallEnd &end)
{
    result.set("certain", end.event ? Value::boolean(end.is_certain) : Value());
    result.set("reason", end.reason.empty() ? Value() : Value::text(end.reason));
}

Table describe_events_before(const Store &store, const Filter &filter, uint64_t before,
                             size_t limit, Progress *progress)
{
    std::vector<uint64_t> events =
        Query(store, filter, progress).list_before(before, limit + 1, progress);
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
    const Query query(store, filter, progress);
    EventReader reader(store, progress);
    from = std::max(from, filter.begin);
    const uint64_t end = std::min(filter.end, store.events());
    if (progress)
        progress->start(end > from ? end - from : 0);
    while (from < end)
    {
        const std::vector<uint64_t> events = query.list(from, batch, progress);
        for (const uint64_t event : events)
            visit(describe_event(reader, event));
        const uint64_t next = events.size() == batch ? events.back() + 1 : end;
        Progress::step(progress, next - from);
        from = next;
    }
}

Table describe_coverage(const Store &store, const Filter &filter, CoverageView view,
                        Progress *progress)
{
    view.is_relative = !filter.images.empty();
    view.has_failures = store.recording().config().has(Capability::outcomes);
    return describe_coverage(
        find_coverage(store, filter, {view.has_failures, view.shows_first}, progress), view);
}

Table describe_coverage(const std::vector<CoveredAddress> &addresses, const CoverageView &view)
{
    // What ranges and single addresses have in common.
    const auto set_counts = [&](Value &row, const auto &entry)
    {
        row.set("executions", Value::number(entry.executions));
        row.set("retired",
                view.has_failures ? Value::number(entry.executions - entry.failures) : Value());
        if (view.shows_first)
            row.set("first", Value::number(entry.first));
    };
    // A name tells from where the numbers count.
    Table table;
    if (view.ranges)
    {
        const std::string begin = view.is_relative ? "begin_offset" : "begin";
        const std::string end = view.is_relative ? "end_offset" : "end";
        table.columns = {begin, end, "instructions", "executions", "retired"};
        if (view.shows_first)
            table.columns.push_back("first");
        put_rows(table, join_coverage(addresses), &CoveredRange::begin, view.from, view.limit,
                 [&](const CoveredRange &range)
                 {
                     Value row = Value::object();
                     row.set(begin, Value::address(range.begin));
                     row.set(end, Value::address(range.end));
                     row.set("instructions", Value::number(range.instructions));
                     set_counts(row, range);
                     return row;
                 });
        return table;
    }
    const std::string address = view.is_relative ? "offset" : "address";
    table.columns = {address, "size", "executions", "retired"};
    if (view.shows_first)
        table.columns.push_back("first");
    table.columns.push_back("versions");
    if (view.shows_recordings)
        table.columns.push_back("recordings");
    put_rows(table, addresses, &CoveredAddress::address, view.from, view.limit,
             [&](const CoveredAddress &entry)
             {
                 Value row = Value::object();
                 row.set(address, Value::address(entry.address));
                 row.set("size", entry.size ? Value::number(entry.size) : Value());
                 set_counts(row, entry);
                 row.set("versions", Value::number(entry.versions));
                 if (view.shows_recordings)
                     row.set("recordings", Value::number(entry.recordings));
                 return row;
             });
    return table;
}

Table describe_contexts(const Store &store, const Summary &summary, Progress *progress)
{
    const History &history = store.history(progress);
    std::map<std::pair<uint32_t, uint64_t>, rxt::Ending> endings;
    for (const ThreadEnd &thread : history.thread_ends())
        endings[{thread.lane, thread.context}] = thread.ending;
    SettingReader settings(store);
    Table table;
    table.columns = {"lane",  "name", "process", "context", "instructions",
                     "first", "last", "end",     "status"};
    for (const ContextSummary &context : summary.contexts)
    {
        Progress::check(progress);
        const auto only = history.only_space(store.segment_of(context.first));
        const auto ending = endings.find({context.lane, context.context});
        Value row = Value::object();
        row.set("lane", Value::number(context.lane));
        row.set("name", Value::text(store.recording().lanes()[context.lane].name));
        row.set("process",
                describe_process(history, only ? *only : settings.setting(context.first).space));
        row.set("context", describe_context(context.context));
        row.set("instructions", Value::number(context.instructions));
        row.set("first", Value::number(context.first));
        row.set("last", Value::number(context.last));
        set_ending(row, ending == endings.end() ? std::nullopt
                                                : std::optional<rxt::Ending>(ending->second));
        table.rows.push_back(std::move(row));
    }
    return table;
}

Table describe_spaces(const Store &store, Progress *progress)
{
    const History &history = store.history(progress);
    // The last program that was loaded, if there are several.
    std::map<uint32_t, uint32_t> programs;
    for (size_t image = 0; image < history.images().size(); ++image)
        if (history.images()[image].module.is_program && history.images()[image].space)
            programs[*history.images()[image].space] = uint32_t(image);
    Table table;
    table.columns = {"space",        "lane",  "process", "program", "path",
                     "translation",  "root",  "upper",   "tag",     "copy",
                     "instructions", "first", "last",    "end",     "status"};
    for (size_t number = 0; number < history.spaces().size(); ++number)
    {
        const AddressSpace &space = history.spaces()[number];
        const AddressSpace::OfProcess *owner = space.process();
        const rxt::TranslationEvent *translation = space.translation();
        const auto program = programs.find(uint32_t(number));
        const bool has_program = program != programs.end();
        const std::optional<rxt::Tables> tables = translation ? translation->tables : std::nullopt;
        Value row = Value::object();
        row.set("space", Value::number(number));
        row.set("lane", owner ? Value::number(owner->lane) : Value());
        row.set("process", owner ? Value::number(owner->process) : Value());
        row.set("program", has_program ? Value::number(program->second) : Value());
        row.set("path",
                has_program ? Value::text(history.images()[program->second].module.path) : Value());
        row.set("translation", translation ? Value::boolean(tables.has_value()) : Value());
        row.set("root", tables ? Value::address(tables->root) : Value());
        row.set("upper", tables ? Value::address(tables->upper) : Value());
        row.set("tag", tables ? Value::number(tables->tag) : Value());
        row.set("copy", owner ? Value::boolean(owner->is_copy) : Value());
        row.set("instructions", Value::number(space.instructions));
        row.set("first", space.instructions ? Value::number(space.first) : Value());
        row.set("last", space.instructions ? Value::number(space.last) : Value());
        set_ending(row, owner ? owner->ending : std::nullopt);
        table.rows.push_back(std::move(row));
    }
    return table;
}

Table describe_modules(const Store &store, Progress *progress)
{
    const History &history = store.history(progress);
    if (!store.recording().config().has(Capability::modules) && history.images().empty())
        throw UnavailableError("the recording does not tell which modules were loaded");
    Table table;
    table.columns = {"module", "lane",      "space",   "process", "base",
                     "size",   "preferred", "program", "format",  "identity",
                     "digest", "path",      "copy",    "first",   "last"};
    for (size_t number = 0; number < history.images().size(); ++number)
    {
        const LoadedImage &image = history.images()[number];
        const rxt::Module &module = image.module;
        // The first and last event while it was loaded.
        std::optional<uint64_t> first, last;
        if (!image.end || *image.end > image.begin)
            first = store.event_of(image.lane, image.begin);
        if (first)
            last = image.end ? store.event_of(image.lane, *image.end - 1)
                             : store.last_event(image.lane);
        Value row = Value::object();
        row.set("module", Value::number(number));
        row.set("lane", Value::number(image.lane));
        row.set("space", describe_number(image.space));
        row.set("process", describe_process(history, image.space));
        row.set("base", Value::address(module.base));
        row.set("size", Value::address(module.size));
        row.set("preferred", Value::address(module.preferred));
        row.set("program", Value::boolean(module.is_program));
        row.set("format", describe_format(module.format));
        row.set("identity", module.identity.empty()
                                ? Value()
                                : Value::bytes({module.identity.data(), module.identity.size()}));
        row.set("digest", module.digest
                              ? Value::bytes({module.digest->data(), module.digest->size()})
                              : Value());
        row.set("path", Value::text(module.path));
        row.set("copy", Value::boolean(image.is_copy));
        row.set("first", describe_number(first));
        row.set("last", describe_number(last));
        table.rows.push_back(std::move(row));
    }
    return table;
}

Value describe_mapping(const Store &store, const Mapping &mapping)
{
    constexpr const char *states[] = {"unmapped", "ambiguous", "manual", "verified", "stale"};
    constexpr const char *matches[] = {nullptr, "name", "identity", "digest"};
    const History &history = store.history();
    const DatabaseImage &database = mapping.database();
    const auto list = [](const std::vector<uint32_t> &numbers)
    {
        Value items = Value::list();
        for (const uint32_t number : numbers)
            items.push(Value::number(number));
        return items;
    };
    Value image = Value::object();
    image.set("name", Value::text(database.name));
    image.set("format", describe_format(database.format));
    image.set("base", Value::address(database.base));
    image.set("size", Value::address(database.size));
    image.set("identity", database.identity.empty()
                              ? Value()
                              : Value::bytes({database.identity.data(), database.identity.size()}));
    image.set("digest",
              database.digest ? Value::bytes({database.digest->data(), sizeof(Digest)}) : Value());

    Value spaces = Value::list();
    for (size_t at = 0; at < mapping.candidates().size(); ++at)
    {
        const Candidate &candidate = mapping.candidates()[at];
        const AddressSpace *space = candidate.space ? &history.spaces()[*candidate.space] : nullptr;
        const rxt::TranslationEvent *translation = space ? space->translation() : nullptr;
        const std::vector<size_t> &selected = mapping.selected();
        Value row = Value::object();
        row.set("space", describe_number(candidate.space));
        row.set("process", describe_process(history, candidate.space));
        row.set("root", translation && translation->tables
                            ? Value::address(translation->tables->root)
                            : Value());
        row.set("modules", list(candidate.images));
        row.set("instructions", Value::number(candidate.instructions));
        row.set("selected",
                Value::boolean(std::find(selected.begin(), selected.end(), at) != selected.end()));
        spaces.push(std::move(row));
    }

    const char *match = matches[size_t(mapping.match())];
    const std::string problem = mapping.problem();
    Value value = Value::object();
    value.set("state", Value::text(states[size_t(mapping.state())]));
    value.set("match", match ? Value::text(match) : Value());
    value.set("problem", problem.empty() ? Value() : Value::text(problem));
    value.set("address", mapping.choice().base ? Value::address(*mapping.choice().base) : Value());
    value.set("modules", list(mapping.images()));
    value.set("spaces", std::move(spaces));
    value.set("database", std::move(image));
    return value;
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

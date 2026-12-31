#include "code_report.hpp"
#include "invocation_report.hpp"
#include "report_parts.hpp"
#include <algorithm>
#include <map>

namespace chernobog::trace
{
namespace
{
// Null when nothing has written it.
Value describe_kind(CodeSource::Kind kind)
{
    constexpr const char *names[] = {nullptr, "instruction", "system", "unknown", "no-page"};
    const char *const name = names[size_t(kind)];
    return name ? Value::text(name) : Value();
}

// Instructions that belong to one row.
struct Region
{
    // The one that ran first.
    CodeVersion first;
    // The end is not included. It is zero at the end of the address space.
    uint64_t begin = 0, end = 0;
    // Different addresses, and the highest one.
    uint64_t instructions = 1, highest = 0;
    uint32_t versions = 1;
    uint64_t executions = 0, last = 0;
    std::optional<uint32_t> module;

    explicit Region(const CodeVersion &version)
        : first(version), begin(version.form->address), end(begin + version.form->bytes.size()),
          highest(begin), versions(version.versions), executions(version.executions),
          last(version.last)
    {
    }

    bool can_have(const Region &next, rxt::Isa isa) const
    {
        // Not all code of a function runs, and functions have data between them.
        constexpr uint64_t distance = 4096;
        const CodePlace &place = first.place, &other = next.first.place;
        // A kernel is at the same addresses with all translation tables.
        const bool is_same = place.is_physical ? other.is_physical && (place.space == other.space ||
                                                                       is_shared_half(isa, begin))
                                               : place.has_same_memory(other);
        return is_same && first.source.kind == next.first.source.kind && module == next.module &&
               (next.begin <= end || next.begin - end <= distance);
    }
    // For code that does not begin before this one.
    void add(const Region &next)
    {
        // The versions of an address follow each other.
        instructions += highest != next.begin;
        highest = next.begin;
        end = std::max(end, next.end);
        versions = std::max(versions, next.versions);
        executions += next.executions;
        last = std::max(last, next.last);
        if (next.first.first < first.first)
            first = next.first;
    }
};

std::vector<Region> find_regions(const std::vector<Region> &code, rxt::Isa isa)
{
    std::vector<Region> regions;
    // The last one for each way to make code, by their positions.
    std::map<CodeSource::Kind, size_t> open;
    for (const Region &next : code)
    {
        const auto last = open.find(next.first.source.kind);
        if (last != open.end() && regions[last->second].can_have(next, isa))
        {
            regions[last->second].add(next);
            continue;
        }
        open[next.first.source.kind] = regions.size();
        regions.push_back(next);
    }
    return regions;
}
} // namespace

CodeRows describe_code(const Store &store, const std::vector<CodeVersion> &versions,
                       const CodeOrder &order, Progress *progress)
{
    const CallPlaces places(store, progress);
    const rxt::Config &config = store.recording().config();
    const rxt::Isa isa = config.architecture.isa;
    CodeRows rows;
    rows.has_writes = config.has(rxt::Capability::writes);
    rows.has_changes = config.has(rxt::Capability::external_writes);
    std::vector<Region> list;
    for (const CodeVersion &version : versions)
    {
        rows.unplaced += version.source.kind == CodeSource::Kind::no_page;
        if (order.is_changed ? version.versions > 1 : order.has_unchanged || version.is_made())
        {
            Progress::check(progress);
            list.emplace_back(version);
            list.back().module =
                places.image(version.first, version.place.space, version.form->address);
        }
    }
    rows.instructions = list.size();
    if (order.has_regions)
        list = find_regions(list, isa);
    rows.count = list.size();

    std::vector<std::string> &columns = rows.table.columns;
    columns = {"address", "module", "offset"};
    if (order.has_regions)
        columns.insert(columns.end(),
                       {"size", "instructions", "entry", "entry_module", "entry_offset"});
    else
        columns.insert(columns.end(), {"mode", "bytes"});
    columns.insert(columns.end(),
                   {"versions", "executions", "first", "last", "written_by", "written", "site",
                    "site_module", "site_offset", "lane", "process", "context"});
    SettingReader settings(store, progress);
    const size_t begin = size_t(std::min(order.from, rows.count));
    const size_t end = begin + size_t(std::min<uint64_t>(rows.count - begin, order.limit));
    for (size_t at = begin; at < end; ++at)
    {
        Progress::check(progress);
        const Region &region = list[at];
        const CodeVersion &version = region.first;
        const std::optional<uint32_t> &space = version.place.space;
        const uint64_t event = version.first;
        Value row = Value::object();
        places.set(row, "address", event, space, region.begin);
        if (order.has_regions)
        {
            row.set("size", Value::number(region.end - region.begin));
            row.set("instructions", Value::number(region.instructions));
            places.set(row, "entry", event, space, version.form->address);
        }
        else
            set_code(row, isa, *version.form);
        row.set("versions", Value::number(region.versions));
        row.set("executions", Value::number(region.executions));
        row.set("first", Value::number(event));
        row.set("last", Value::number(region.last));
        row.set("written_by", describe_kind(version.source.kind));
        const std::optional<uint64_t> &written = version.source.event;
        row.set("written", describe_number(written));
        // The next instruction after something else did it says nothing.
        if (written && version.source.kind == CodeSource::Kind::instruction)
            places.set(row, "site", *written, settings.setting(*written).space,
                       store.execution(*written).form->address);
        else
            places.set(row, "site", 0, std::nullopt, std::nullopt);
        row.set("lane", Value::number(version.place.lane));
        row.set("process", describe_process(places.history(), space));
        row.set("context", describe_context(store.execution(event).context));
        rows.table.rows.push_back(std::move(row));
        rows.code.push_back(version);
    }
    if (end < rows.count)
        rows.table.next = Value::number(end);
    return rows;
}

void set_facts(Value &result, const CodeRows &rows)
{
    result.set("count", Value::number(rows.count));
    result.set("instructions", Value::number(rows.instructions));
    result.set("unplaced", Value::number(rows.unplaced));
    result.set("has_writes", Value::boolean(rows.has_writes));
    result.set("has_changes", Value::boolean(rows.has_changes));
}
} // namespace chernobog::trace

#include "text_report.hpp"
#include "invocation_report.hpp"
#include "report_parts.hpp"
#include "state_report.hpp"
#include <algorithm>
#include <map>

namespace chernobog::trace
{
namespace
{
const char *name_of(Text::Edge edge)
{
    constexpr const char *names[] = {"zero", "other", "unknown"};
    return names[size_t(edge)];
}

std::string to_small(std::string text)
{
    for (char &letter : text)
        if (letter >= 'A' && letter <= 'Z')
            letter = char(letter - 'A' + 'a');
    return text;
}

class TextChooser
{
  public:
    explicit TextChooser(const TextOrder &order) : order_(order), part_(to_small(order.part)) {}

    bool has(const Texts &texts, const Text &text) const
    {
        if (order_.is_complete && !text.is_complete())
            return false;
        const std::vector<TextEncoding> &encodings = order_.encodings;
        if (!encodings.empty() &&
            std::find(encodings.begin(), encodings.end(), text.encoding) == encodings.end())
            return false;
        const std::vector<AddressRange> &memory = order_.memory;
        const uint64_t last = text.address + (text.size - 1);
        if (!memory.empty() &&
            std::none_of(memory.begin(), memory.end(), [&](const AddressRange &range)
                         { return range.first <= last && text.address <= range.last; }))
            return false;
        const Bytes bytes = texts.bytes(text);
        // Longer texts than those that are kept have enough of them.
        if (order_.least > min_characters && text.stored == text.size &&
            look_at(text.encoding, bytes.data, bytes.size).characters < order_.least)
            return false;
        return part_.empty() || to_small(texts.read(text)).find(part_) != std::string::npos;
    }

  private:
    const TextOrder &order_;
    const std::string part_;
};

// The invocations in which events ran.
std::vector<uint64_t> find_invocations(const Store &store, const std::vector<uint64_t> &events,
                                       Progress *progress)
{
    std::vector<uint64_t> numbers(events.size());
    if (events.empty())
        return numbers;
    const Invocations &invocations = store.invocations(progress);
    // Those of a chunk are found together.
    std::map<size_t, std::vector<size_t>> chunks;
    for (size_t at = 0; at < events.size(); ++at)
        chunks[store.segment_of(events[at])].push_back(at);
    std::vector<const std::vector<size_t> *> groups;
    for (const auto &[segment, group] : chunks)
        groups.push_back(&group);
    for_each_parallel(groups.size(),
                      [&](size_t group)
                      {
                          Progress::check(progress);
                          for (const size_t at : *groups[group])
                              numbers[at] = invocations.at(events[at]);
                      });
    return numbers;
}

// Adds when something else came to where the text was, and what was mapped there.
void set_lifetime(Value &row, const Store &store, const Text &text,
                  const std::optional<uint32_t> &space, Progress *progress)
{
    MemoryUseOrder order;
    order.has_reads = false;
    order.event = text.last + 1;
    order.limit = 1;
    const AddressRange range{text.address, text.address + (text.size - 1)};
    const MemoryUses uses = store.states().memory_uses(text.last, range, false, order, progress);
    const MemoryUse *const change = uses.uses.empty() ? nullptr : &uses.uses.front();
    row.set("changed", change ? describe_number(change->event) : Value());
    row.set("changed_by", change ? Value::text(name_of(change->kind)) : Value());
    const uint32_t lane = store.segments()[store.segment_of(text.last)].lane;
    const std::optional<MappedMemory> mapping = store.history(progress).find_memory(
        lane, store.instruction_of(text.last), space, text.address);
    row.set("mapped", mapping ? describe_mapped(store, lane, *mapping) : Value());
}
} // namespace

TextRows describe_texts(const Store &store, const TextOrder &order, Progress *progress)
{
    TextRows rows;
    rows.all = &store.texts(progress);
    rows.is_limited = rows.all->is_limited();
    const std::vector<Text> &list = rows.all->list();
    const std::shared_ptr<const TextUses> uses =
        order.uses == TextChoice() ? nullptr : store.text_uses(order.uses, progress);
    const TextChooser chooser(order);
    SettingReader settings(store, progress);
    for (size_t number = 0; number < list.size(); ++number)
    {
        Progress::check(progress);
        const Text &text = list[number];
        const std::optional<uint64_t> event = uses ? uses->event(number) : text.first;
        if (!event || !chooser.has(*rows.all, text))
            continue;
        const bool is_shown = rows.count >= order.from && rows.texts.size() < order.limit;
        std::optional<uint32_t> space;
        if (is_shown || order.is_wanted)
            space = settings.setting(*event).space;
        if (order.is_wanted && !order.is_wanted(text, *event, space))
            continue;
        ++rows.count;
        if (!is_shown)
            continue;
        rows.texts.push_back(&text);
        rows.events.push_back(*event);
        rows.spaces.push_back(space);
    }

    const bool has_calls = store.recording().config().has(rxt::Capability::transitions);
    const std::vector<uint64_t> invocations =
        has_calls ? find_invocations(store, rows.events, progress) : std::vector<uint64_t>();
    const CallPlaces places(store, progress);
    rows.table.columns = {"event",       "first",       "last",    "text",      "encoding",
                          "address",     "module",      "offset",  "size",      "complete",
                          "cut",         "begin",       "end",     "read",      "written",
                          "outside",     "versions",    "lane",    "process",   "site",
                          "site_module", "site_offset", "context", "invocation"};
    if (order.has_lifetime)
        for (const char *const name : {"changed", "changed_by", "mapped"})
            rows.table.columns.push_back(name);
    rows.table.rows.resize(rows.texts.size());
    for (size_t at = 0; at < rows.texts.size(); ++at)
    {
        Progress::check(progress);
        const Text &text = *rows.texts[at];
        const std::optional<uint32_t> &space = rows.spaces[at];
        const uint64_t event = rows.events[at];
        const Execution execution = store.execution(event);
        Value &row = rows.table.rows[at];
        row = Value::object();
        row.set("event", Value::number(event));
        row.set("first", Value::number(text.first));
        row.set("last", Value::number(text.last));
        row.set("text", Value::text(rows.all->read(text)));
        row.set("encoding", Value::text(trace::name_of(text.encoding)));
        places.set(row, "address", event, space, text.address);
        row.set("size", Value::number(text.size));
        row.set("complete", Value::boolean(text.is_complete()));
        row.set("cut", Value::boolean(text.stored != text.size));
        row.set("begin", Value::text(name_of(text.begin)));
        row.set("end", Value::text(name_of(text.end)));
        row.set("read", Value::boolean(text.is_read));
        row.set("written", Value::boolean(text.is_written));
        row.set("outside", Value::boolean(text.is_from_outside));
        row.set("versions", Value::number(text.versions));
        row.set("lane", Value::number(execution.lane));
        row.set("process", describe_process(places.history(), space));
        places.set(row, "site", event, space, execution.form->address);
        row.set("context", describe_context(execution.context));
        row.set("invocation",
                has_calls && invocations[at] ? Value::number(invocations[at]) : Value());
    }
    if (order.has_lifetime)
        for_each_parallel(rows.texts.size(),
                          [&](size_t at)
                          {
                              Progress::check(progress);
                              set_lifetime(rows.table.rows[at], store, *rows.texts[at],
                                           rows.spaces[at], progress);
                          });
    if (order.from < rows.count && rows.count - order.from > rows.texts.size())
        rows.table.next = Value::number(order.from + rows.texts.size());
    return rows;
}

void set_facts(Value &result, const TextRows &rows)
{
    result.set("count", Value::number(rows.count));
    result.set("limited", Value::boolean(rows.is_limited));
}
} // namespace chernobog::trace

#include "text_request.hpp"
#include "call_entries.hpp"
#include "report_parts.hpp"
#include "text_report.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <unordered_map>

namespace chernobog::trace
{
namespace
{
// Most invocations of a function whose texts are looked for together.
constexpr size_t max_runs = 10000;

Value describe_address(const std::optional<uint64_t> &address)
{
    return address ? Value::address(*address) : Value();
}

// Finds addresses that events used in the database.
class EventMapper
{
  public:
    explicit EventMapper(const LoadedRecording &recording)
        : store_(recording.store()), mapping_(recording.mapping)
    {
    }

    std::optional<uint64_t> find(uint64_t event, const std::optional<uint32_t> &space,
                                 uint64_t address) const
    {
        if (!mapping_.is_usable())
            return std::nullopt;
        const uint32_t lane = store_.segments()[store_.segment_of(event)].lane;
        return mapping_.find_address(lane, store_.instruction_of(event), space, address);
    }

  private:
    const Store &store_;
    const Mapping &mapping_;
};

// ---- Texts of a function ----

// The times when a function of the database ran.
struct FunctionRuns
{
    ContextRanges parts;
    // The invocations. When it was entered with a jump, that is the one in which
    // the jump was.
    std::set<uint64_t> invocations;
    size_t count = 0;
    bool is_limited = false;
};

FunctionRuns find_runs(const LoadedRecording &recording, uint64_t function, const Filter &scope,
                       Progress *progress)
{
    const Store &store = recording.store();
    FilterOrder order;
    order.is_program = true;
    order.addresses = {{function, function}};
    order.filter.lane = scope.lane;
    order.filter.context = scope.context;
    order.filter.window = scope.window;
    order.filter.begin = scope.begin;
    order.filter.end = scope.end;
    const CodeEntries found = find_entries(store, make_filter(order, recording, progress),
                                           scope.begin, max_runs, progress);
    FunctionRuns runs;
    runs.count = found.entries.size();
    runs.is_limited = found.next.has_value();
    for (const CodeEntry &entry : found.entries)
    {
        Progress::check(progress);
        const Invocation call = store.invocations().get(entry.invocation);
        if (entry.is_jump)
            runs.parts.add(call.lane, call.context, {entry.event, call.last.value_or(0) + 1});
        else
            runs.parts.add(call);
        runs.invocations.insert(entry.invocation);
    }
    return runs;
}

// Adds the instruction of the function that was running when an event used a text.
// That is often a call of something else.
void set_call(Value &row, uint64_t used, const FunctionRuns &runs, const LoadedRecording &recording,
              const EventMapper &mapper)
{
    const Store &store = recording.store();
    const Invocations &all = store.invocations();
    std::optional<uint64_t> event = used, address = store.execution(used).form->address;
    std::optional<uint32_t> space;
    uint64_t number = all.at(used);
    if (number)
        space = all.get(number).space;
    while (number && !runs.invocations.count(number))
    {
        const Invocation call = all.get(number);
        event = call.caller;
        address = call.site;
        space = call.space;
        number = call.parent;
    }
    const bool is_known = number && event && address;
    row.set("call", is_known ? Value::number(*event) : Value());
    row.set("database_call",
            is_known ? describe_address(mapper.find(*event, space, *address)) : Value());
}

// ---- Other recordings ----

// What a recording shows, by contents and by places of the database.
class OtherTexts
{
  public:
    OtherTexts(uint32_t number, std::shared_ptr<const LoadedRecording> recording)
        : number_(number), recording_(std::move(recording))
    {
    }

    void read(Progress *progress)
    {
        const Store &store = recording_->store();
        try
        {
            texts_ = &store.texts(progress);
        }
        catch (const UnavailableError &)
        {
            return;
        }
        const EventMapper mapper(*recording_);
        SettingReader settings(store, progress);
        for (const Text &text : texts_->list())
        {
            Progress::check(progress);
            contents_.try_emplace(key(*texts_, text), &text);
            if (!recording_->mapping.is_usable())
                continue;
            const std::optional<uint32_t> space = settings.setting(text.first).space;
            if (const std::optional<uint64_t> address =
                    mapper.find(text.first, space, text.address))
                places_[*address].push_back(&text);
        }
    }

    // How a text compares, which has a place in the database if it is a part of the
    // program.
    Value compare(const Texts &texts, const Text &text, const std::optional<uint64_t> &place) const
    {
        Value result = Value::object();
        result.set("recording", Value::number(number_));
        const char *state = texts_ ? "missing" : "unknown";
        const Text *other = nullptr;
        if (texts_)
        {
            const std::string wanted = key(texts, text);
            const auto there = place ? places_.find(*place) : places_.end();
            if (there != places_.end())
            {
                const auto same = std::find_if(there->second.begin(), there->second.end(),
                                               [&](const Text *const one)
                                               { return key(*texts_, *one) == wanted; });
                other = same != there->second.end() ? *same : there->second.front();
                state = same != there->second.end() ? "same" : "different";
            }
            else if (const auto found = contents_.find(wanted); found != contents_.end())
            {
                other = found->second;
                state = place ? "elsewhere" : "same";
            }
        }
        result.set("state", Value::text(state));
        result.set("event", other ? Value::number(other->first) : Value());
        result.set("text", other ? Value::text(texts_->read(*other)) : Value());
        return result;
    }

  private:
    static std::string key(const Texts &texts, const Text &text)
    {
        const Bytes bytes = texts.bytes(text);
        return std::string(1, char(text.encoding)) +
               std::string(reinterpret_cast<const char *>(bytes.data), bytes.size);
    }

    const uint32_t number_;
    const std::shared_ptr<const LoadedRecording> recording_;
    // Null when the recording has no contents of memory.
    const Texts *texts_ = nullptr;
    std::unordered_map<std::string, const Text *> contents_;
    std::map<uint64_t, std::vector<const Text *>> places_;
};

// ---- Options ----

std::vector<TextEncoding> read_encodings(Options &options)
{
    std::vector<TextEncoding> encodings;
    for (const std::string &name : options.texts("encoding"))
    {
        const std::optional<TextEncoding> encoding = find_encoding(name);
        if (!encoding)
            throw std::invalid_argument("\"" + name + "\" is not an encoding of texts");
        encodings.push_back(*encoding);
    }
    return encodings;
}
} // namespace

Value ask_strings(const Context &context, Options &options)
{
    const Attachment &attachment = find_loaded(context);
    const std::shared_ptr<const LoadedRecording> loaded = attachment.loaded;
    const FilterOrder uses = read_filter(options, attachment.scope);
    TextOrder order;
    const std::vector<AddressRange> memory = options.addresses("memory");
    order.memory = options.addresses("recorded_memory");
    order.encodings = read_encodings(options);
    order.part = options.text("text").value_or("");
    order.least = options.number("least").value_or(0);
    order.is_complete = options.flag("complete");
    order.has_lifetime = options.flag("lifetime");
    order.from = options.number("from").value_or(0);
    order.limit = read_limit(options, default_texts);
    const std::optional<uint64_t> within = options.number("within"),
                                  function = options.number("function");
    const bool compares = options.flag("compare");
    options.finish();
    if (!memory.empty() && !order.memory.empty())
        throw std::invalid_argument("\"memory\" does not fit \"recorded_memory\"");
    if (within && function)
        throw std::invalid_argument("\"within\" does not fit \"function\"");
    const Mapping &mapping = loaded->mapping;
    if (!memory.empty() && !mapping.is_usable())
        throw RequestError(name_of(mapping.state()), mapping.problem());

    std::vector<OtherTexts> others;
    if (compares)
        for (const std::unique_ptr<Attachment> &other : context.session.attachments())
            if (other->loaded && other->number != attachment.number)
                others.emplace_back(other->number, other->loaded);
    Value start = start_answer(attachment);
    TextRows rows;
    FunctionRuns runs;
    context.run(
        [&](Progress *progress)
        {
            const Store &store = loaded->store();
            const EventMapper mapper(*loaded);
            order.uses.filter = make_filter(uses, *loaded, progress);
            if (within)
                order.uses.parts.emplace().add(store.invocations(progress).get(*within));
            if (function)
            {
                runs = find_runs(*loaded, *function, order.uses.filter, progress);
                order.uses.parts = runs.parts;
            }
            if (!memory.empty())
                order.is_wanted =
                    [&](const Text &text, uint64_t event, const std::optional<uint32_t> &space)
                {
                    const std::optional<uint64_t> first = mapper.find(event, space, text.address);
                    return first &&
                           std::any_of(memory.begin(), memory.end(),
                                       [&](const AddressRange &range)
                                       {
                                           return range.first <= *first + (text.size - 1) &&
                                                  *first <= range.last;
                                       });
                };
            rows = describe_texts(store, order, progress);
            for (OtherTexts &other : others)
                other.read(progress);
            for (size_t at = 0; at < rows.texts.size(); ++at)
            {
                Progress::check(progress);
                const Text &text = *rows.texts[at];
                const uint64_t event = rows.events[at];
                Value &row = rows.table.rows[at];
                const auto find = [&](uint64_t address)
                { return mapper.find(event, rows.spaces[at], address); };
                const std::optional<uint64_t> place = find(text.address);
                row.set("database_address", describe_address(place));
                row.set("database_site",
                        describe_address(find(store.execution(event).form->address)));
                if (function)
                    set_call(row, event, runs, *loaded, mapper);
                if (!compares)
                    continue;
                Value list = Value::list();
                for (const OtherTexts &other : others)
                    list.push(other.compare(*rows.all, text, place));
                row.set("others", std::move(list));
            }
        });
    // Of all rows.
    start.set("count", Value::number(rows.count));
    start.set("limited", Value::boolean(rows.all->is_limited() || runs.is_limited));
    start.set("runs", function ? Value::number(runs.count) : Value());
    return finish_answer(std::move(start), std::move(rows.table));
}
} // namespace chernobog::trace

#include "comparisons.hpp"
#include <algorithm>

namespace chernobog::trace
{
namespace
{
// How many comparisons are kept.
constexpr size_t most_comparisons = 4;

// The recordings with a tag. When there are none, the one with a name.
std::vector<uint32_t> find_named(const Session &session, const std::string &text)
{
    std::vector<uint32_t> tagged, named;
    for (const std::unique_ptr<Attachment> &attachment : session.attachments())
    {
        const std::vector<std::string> &tags = attachment->labels.tags;
        if (std::find(tags.begin(), tags.end(), text) != tags.end())
            tagged.push_back(attachment->number);
        if (attachment->title() == text)
            named.push_back(attachment->number);
    }
    if (tagged.empty() && named.size() > 1)
        throw std::invalid_argument("several recordings have the name \"" + text +
                                    "\". Use the number of one");
    return tagged.empty() ? named : tagged;
}

// `wanted` is a tag, a name or a number.
void add_recordings(const Session &session, const Value &wanted,
                    std::vector<const Attachment *> &attachments)
{
    const std::string *const text = wanted.get_text();
    std::vector<uint32_t> numbers;
    if (text)
        numbers = find_named(session, *text);
    if (numbers.empty())
    {
        const std::optional<uint64_t> number = text ? parse_number(*text) : std::nullopt;
        if (!number && !wanted.get_number())
        {
            if (text)
                throw RequestError("no-recording",
                                   "no recording has the tag or name \"" + *text + '"');
            throw std::invalid_argument("a recording is a number, a tag or a name");
        }
        numbers.push_back(find_attachment(session, number ? *number : *wanted.get_number()).number);
    }
    for (const uint32_t number : numbers)
    {
        const Attachment &attachment = find_loaded(session, number);
        if (std::find(attachments.begin(), attachments.end(), &attachment) == attachments.end())
            attachments.push_back(&attachment);
    }
}

// Finds the part that an invocation is, which can take long.
Filter find_part(const Store &store, uint64_t number, Progress *progress)
{
    const Invocations &invocations = store.invocations(progress);
    if (!number || number > invocations.size())
        throw std::invalid_argument("there is no invocation " + std::to_string(number));
    return trace::find_part(invocations.get(number));
}
} // namespace

std::vector<const Attachment *> read_recordings(const Session &session, uint64_t recording,
                                                Options &options)
{
    std::vector<const Attachment *> attachments = {&find_loaded(session, recording)};
    for (const Value &wanted : options.items("with"))
        add_recordings(session, wanted, attachments);
    return attachments;
}

SidesOrder read_sides(const Session &session, uint64_t recording, Options &options)
{
    std::array<std::vector<const Attachment *>, 2> attachments;
    attachments[0] = read_recordings(session, recording, options);
    for (const Value &wanted : options.items("against"))
        add_recordings(session, wanted, attachments[1]);
    if (attachments[1].empty())
        throw std::invalid_argument("\"against\" is missing, which names the other recordings");

    SidesOrder order;
    order.by_name = options.flag("by_name");
    const bool wants_everything = options.flag("everything");
    for (size_t side = 0; side < 2; ++side)
    {
        const std::string prefix = side ? "b_" : "a_";
        const Scope scope = read_scope(options, prefix);
        const std::optional<uint64_t> call = options.number(prefix + "call");
        if (call && (attachments[side].size() > 1 || !scope.is_everything()))
            throw std::invalid_argument('"' + prefix +
                                        "call\" fits one recording without other choices");
        for (const Attachment *const attachment : attachments[side])
        {
            SidesOrder::Part &part = order.sides[side].emplace_back();
            part.number = attachment->number;
            part.title = attachment->title();
            part.recording = attachment->loaded;
            part.call = call;
            scope.apply(part.filter);
            if (!wants_everything)
                attachment->scope.apply(part.filter);
        }
    }
    return order;
}

Options take_sides(Options &options)
{
    Value taken = Value::object();
    for (const char *const name :
         {"against", "with", "by_name", "everything", "a_events", "a_window", "a_lane", "a_context",
          "a_call", "b_events", "b_window", "b_lane", "b_context", "b_call"})
    {
        std::vector<Value> items = options.items(name);
        if (items.empty())
            continue;
        Value list = Value::list();
        for (Value &item : items)
            list.push(std::move(item));
        taken.set(name, items.size() == 1 ? list.items()->front() : list);
    }
    return Options(std::move(taken));
}

Value list_recordings(const std::vector<SidesOrder::Part> &side)
{
    Value list = Value::list();
    for (const SidesOrder::Part &part : side)
        list.push(Value::number(part.number));
    return list;
}

Comparisons::Key Comparisons::make_key(const SidesOrder &order, Progress *progress)
{
    Key key;
    key.by_name = order.by_name;
    for (size_t side = 0; side < 2; ++side)
        for (const SidesOrder::Part &wanted : order.sides[side])
        {
            const auto known =
                std::find(key.recordings.begin(), key.recordings.end(), wanted.recording);
            ComparedPart &part = key.sides[side].emplace_back();
            part.recording = size_t(known - key.recordings.begin());
            if (known == key.recordings.end())
                key.recordings.push_back(wanted.recording);
            const Store &store = wanted.recording->store();
            if (wanted.call)
                part.filter = find_part(store, *wanted.call, progress);
            else
            {
                part.filter = wanted.filter;
                check_filter(store, part.filter, progress);
            }
        }
    return key;
}

std::shared_ptr<const Comparison> Comparisons::get(const SidesOrder &order, Progress *progress)
{
    Key key = make_key(order, progress);
    std::shared_ptr<Entry> entry;
    {
        const std::lock_guard lock(mutex_);
        const auto known = std::find_if(entries_.begin(), entries_.end(),
                                        [&](const auto &other) { return other->key == key; });
        if (known != entries_.end())
        {
            entry = *known;
            entries_.erase(known);
        }
        else
            entry = std::make_shared<Entry>(std::move(key));
        entries_.push_front(entry);
        if (entries_.size() > most_comparisons)
            entries_.pop_back();
    }
    const std::lock_guard lock(entry->mutex);
    if (!entry->comparison)
    {
        std::vector<ComparedRecording> recordings;
        for (const std::shared_ptr<const LoadedRecording> &loaded : entry->key.recordings)
            recordings.push_back({&loaded->store(), &loaded->mapping});
        entry->comparison = std::make_unique<const Comparison>(
            std::move(recordings), entry->key.sides, entry->key.by_name, progress);
    }
    return {entry, entry->comparison.get()};
}

void Comparisons::clean(const Session &session)
{
    const auto is_attached = [&](const std::shared_ptr<const LoadedRecording> &recording)
    {
        return std::any_of(session.attachments().begin(), session.attachments().end(),
                           [&](const std::unique_ptr<Attachment> &attachment)
                           { return attachment->loaded == recording; });
    };
    const std::lock_guard lock(mutex_);
    entries_.erase(std::remove_if(entries_.begin(), entries_.end(),
                                  [&](const std::shared_ptr<Entry> &entry)
                                  {
                                      const auto &recordings = entry->key.recordings;
                                      return !std::all_of(recordings.begin(), recordings.end(),
                                                          is_attached);
                                  }),
                   entries_.end());
}
} // namespace chernobog::trace

#include "call_values.hpp"
#include "rxt/replay.hpp"
#include "state.hpp"
#include <algorithm>
#include <tuple>

namespace chernobog::trace
{
namespace
{
// A part of the registers before or after an event, and where it belongs to.
struct WantedPart
{
    uint64_t event = 0;
    bool is_after = false;
    RegisterPart part;
    std::optional<ObservedValue> *value = nullptr;
};

std::optional<ObservedValue> read_part(const rxt::Replay &replay, const RegisterPart &part)
{
    ObservedValue value;
    for (size_t at = part.offset; at < size_t(part.offset) + part.size; ++at)
    {
        const std::optional<uint64_t> cell = replay.cell(part.cell + at / 8);
        if (!cell)
            return std::nullopt;
        value.bytes.push_back(uint8_t(*cell >> (8 * (at % 8))));
    }
    return value;
}

class CallValueReader
{
  public:
    CallValueReader(const Store &store, Progress *progress)
        : store_(store), config_(store.recording().config()), progress_(progress)
    {
    }

    void add(const Invocation &call, const Prototype &prototype, CallValues &values)
    {
        values.arguments.resize(prototype.arguments.size());
        // A call does not change them, apart from the address on the stack.
        const std::optional<uint64_t> start = call.first ? call.first : call.caller;
        if (!start || call.kind == Invocation::Kind::start)
            return;
        for (size_t number = 0; number < prototype.arguments.size(); ++number)
        {
            const Parameter &argument = prototype.arguments[number];
            if (!argument.place.empty())
                want(*start, false, argument.place, values.arguments[number]);
            else if (argument.stack && call.stack)
                values.arguments[number] =
                    read_memory(*start, *call.stack + *argument.stack, argument.size);
        }
        if (call.end != Invocation::End::returned || !call.is_certain() || !prototype.result ||
            prototype.result->place.empty())
            return;
        // The emulator can have carried out the function itself.
        if (call.last)
            want(*call.last, true, prototype.result->place, values.result);
        else if (call.next)
            want(*call.next, false, prototype.result->place, values.result);
    }

    // The values must still be where they were.
    void read()
    {
        std::sort(
            wanted_.begin(), wanted_.end(), [](const WantedPart &one, const WantedPart &other)
            { return std::tie(one.event, one.is_after) < std::tie(other.event, other.is_after); });
        // Those of one chunk follow each other.
        std::vector<std::pair<size_t, size_t>> groups;
        for (size_t at = 0; at < wanted_.size();)
        {
            const uint64_t end = store_.segments()[store_.segment_of(wanted_[at].event)].end();
            const size_t begin = at;
            while (at < wanted_.size() && wanted_[at].event < end)
                ++at;
            groups.emplace_back(begin, at);
        }
        for_each_parallel(groups.size(),
                          [&](size_t group) { read(groups[group].first, groups[group].second); });
    }

  private:
    void want(uint64_t event, bool is_after, const std::string &place,
              std::optional<ObservedValue> &value)
    {
        try
        {
            wanted_.push_back(
                {event, is_after, find_register(config_.architecture, place), &value});
        }
        catch (const std::exception &)
        {
            // The recording does not have this register.
        }
    }

    std::optional<ObservedValue> read_memory(uint64_t event, uint64_t address, uint32_t size) const
    {
        const bool has_memory =
            config_.has(rxt::Capability::reads) || config_.has(rxt::Capability::writes);
        if (!has_memory || !size || address > UINT64_MAX - size)
            return std::nullopt;
        ObservedValue value;
        for (const MemoryPart &part :
             store_.states().memory(event, Moment::before, address, size, progress_).parts)
        {
            if (part.bytes.empty())
                return std::nullopt;
            value.bytes.insert(value.bytes.end(), part.bytes.begin(), part.bytes.end());
        }
        return value;
    }

    void read(size_t begin, size_t end) const
    {
        Progress::check(progress_);
        const size_t number = store_.segment_of(wanted_[begin].event);
        const Store::Segment &segment = store_.segments()[number];
        const std::shared_ptr<const Section> section = store_.section(number);
        rxt::Replay replay(section->chunk, store_.lane(segment.lane).forms, config_.architecture);
        for (size_t at = begin; at < end; ++at)
        {
            const WantedPart &wanted = wanted_[at];
            const uint32_t position = uint32_t(wanted.event - segment.first);
            if (!wanted.is_after)
            {
                replay.run_to(position);
                replay.prepare();
            }
            else if (replay.position() <= position)
            {
                rxt::Replay::Step step;
                replay.run_to(position);
                replay.step(step);
            }
            *wanted.value = read_part(replay, wanted.part);
        }
    }

    const Store &store_;
    const rxt::Config &config_;
    Progress *const progress_;
    std::vector<WantedPart> wanted_;
};
} // namespace

std::vector<CallValues> read_call_values(const Store &store, const std::vector<Invocation> &calls,
                                         const std::vector<const Prototype *> &prototypes,
                                         Progress *progress)
{
    std::vector<CallValues> values(calls.size());
    CallValueReader reader(store, progress);
    for (size_t at = 0; at < calls.size(); ++at)
    {
        Progress::check(progress);
        if (prototypes[at])
            reader.add(calls[at], *prototypes[at], values[at]);
    }
    reader.read();
    return values;
}
} // namespace chernobog::trace

#include "values.hpp"
#include "accesses.hpp"
#include "calls.hpp"
#include <algorithm>
#include <mutex>
#include <unordered_map>

namespace chernobog::trace
{
namespace
{
using Place = ValuePlace::Kind;
constexpr size_t longest_value = 64;

bool is_register(Place kind)
{
    return kind == Place::before || kind == Place::after || kind == Place::returned;
}
bool is_write(Place kind) { return kind == Place::write || kind == Place::write_address; }

// Whether an instruction has addresses of 32 bits.
bool is_narrow(rxt::Isa isa, uint8_t mode)
{
    switch (isa)
    {
    case rxt::Isa::x86_64:
        return mode == 32 || mode == 16;
    case rxt::Isa::aarch64:
        return mode == 4 || mode == 5;
    case rxt::Isa::aarch32:
    case rxt::Isa::cortex_m:
        return true;
    default:
        return false;
    }
}

// A value while it is read.
struct Reading
{
    ValueState state = ValueState::unknown;
    bool is_relative = false;
    uint8_t size = 0;
    uint8_t bytes[longest_value];

    void set(uint64_t number, uint8_t width)
    {
        store_little64(bytes, number);
        size = width;
        state = ValueState::known;
    }
    ObservedValue value() const { return {{bytes, bytes + size}, is_relative}; }
};

// The instructions of the probes, in every segment that a filter with one image
// or without any has.
struct Part
{
    Query query;
    // Where the addresses of the filter begin, and how many there are.
    uint64_t base = 0, size = ~uint64_t(0);
};

// What is wanted of all segments.
struct Survey
{
    const Store &store;
    const std::vector<Probe> &probes;
    // Addresses and positions of the probes, in ascending order.
    std::vector<std::pair<uint64_t, uint32_t>> by_address;
    // By the position of the probe.
    std::vector<bool> is_impossible;
    std::vector<Part> parts;

    Survey(const Store &source, const Filter &filter, const std::vector<Probe> &wanted,
           Progress *progress)
        : store(source), probes(wanted)
    {
        if (probes.empty())
            return;
        Filter instructions = filter;
        instructions.addresses.clear();
        for (uint32_t number = 0; number < probes.size(); ++number)
        {
            const Probe &probe = probes[number];
            by_address.emplace_back(probe.address, number);
            is_impossible.push_back(
                !find_obstacle(store.recording().config(), probe.place).empty());
        }
        std::sort(by_address.begin(), by_address.end());
        for (const auto &entry : by_address)
            if (instructions.addresses.empty() ||
                instructions.addresses.back().first != entry.first)
                instructions.addresses.push_back({entry.first, entry.first});
        if (filter.images.empty())
            parts.push_back({Query(store, instructions, progress)});
        // One after the other, because another image can be loaded at the same
        // addresses later.
        std::vector<uint32_t> images = filter.images;
        std::sort(images.begin(), images.end());
        images.erase(std::unique(images.begin(), images.end()), images.end());
        for (const uint32_t image : images)
        {
            instructions.images = {image};
            const rxt::Module &module = store.history(progress).images().at(image).module;
            parts.push_back({Query(store, instructions, progress), module.base, module.size});
        }
    }
};

// Reads the values at instructions of a segment, in ascending order.
class SegmentReader
{
  public:
    SegmentReader(const Survey &survey, const Part &part, size_t number,
                  std::shared_ptr<const Section> section)
        : survey_(survey), part_(part), number_(number), segment_(survey.store.segments()[number]),
          section_(std::move(section)), forms_(survey.store.lane(segment_.lane).forms),
          config_(survey.store.recording().config())
    {
        for (const uint32_t form : section_->chunk.forms())
            choices_.push_back(choose(forms_[form]));
        if (needs_replay_)
            replay_.emplace(section_->chunk, forms_, config_.architecture);
    }
    size_t number() const { return number_; }
    const Part &part() const { return part_; }

    // Calls `visit` with the position of each probe of the instruction, and with
    // what was read.
    template <typename Visit> void read(uint32_t position, Visit visit)
    {
        const std::vector<Choice> &choices = choices_[section_->path[position]];
        const rxt::Form &form = forms_[section_->chunk.forms()[section_->path[position]]];
        const std::vector<rxt::Event> &events = section_->chunk.events();
        while (event_ < events.size() && events[event_].position < position)
            ++event_;
        const bool is_32_bit = is_narrow(config_.architecture.isa, form.mode);
        readings_.assign(choices.size(), Reading());
        accesses_.clear();
        bytes_.clear();
        if (replay_)
        {
            replay_->run_to(position);
            for (size_t at = 0; at < choices.size(); ++at)
                if (choices[at].is_readable)
                    read_before(place_of(choices[at]), position, is_32_bit, readings_[at]);
            const auto add = [&](bool write, uint64_t address, uint64_t size, const uint8_t *bytes)
            { add_access(write, address, size, bytes); };
            if (needs_accesses_)
                visit_transfers(events, event_, *replay_, add);
            rxt::Replay::Step step;
            replay_->step(step);
            if (needs_accesses_)
                visit_accesses(form, step.values, add);
        }
        for (size_t at = 0; at < choices.size(); ++at)
        {
            Reading &reading = readings_[at];
            if (!choices[at].is_same)
                reading.state = ValueState::different;
            else if (choices[at].is_readable)
                read_after(place_of(choices[at]), position, is_32_bit, reading);
            visit(choices[at].probe, reading);
        }
    }

  private:
    // A probe at the address of a form.
    struct Choice
    {
        uint32_t probe = 0;
        // Whether it is about this code.
        bool is_same = true;
        // Whether this is so and the recording has such values.
        bool is_readable = true;
    };
    struct Access
    {
        bool write = false, is_known = false;
        uint64_t address = 0, size = 0;
        // Of the first byte in `bytes_`.
        size_t offset = 0;
    };

    const ValuePlace &place_of(const Choice &choice) const
    {
        return survey_.probes[choice.probe].place;
    }

    std::vector<Choice> choose(const rxt::Form &form)
    {
        std::vector<Choice> choices;
        const uint64_t address = form.address - part_.base;
        auto entry = std::lower_bound(survey_.by_address.begin(), survey_.by_address.end(),
                                      std::pair<uint64_t, uint32_t>(address, 0));
        for (; entry != survey_.by_address.end() && entry->first == address; ++entry)
        {
            const Probe &probe = survey_.probes[entry->second];
            Choice choice;
            choice.probe = entry->second;
            choice.is_same = !probe.code || compare_code(form, *probe.code) != CodeMatch::different;
            choice.is_readable = choice.is_same && !survey_.is_impossible[entry->second];
            choices.push_back(choice);
            if (!choice.is_readable || probe.place.kind == Place::next)
                continue;
            needs_replay_ = true;
            needs_accesses_ |= !is_register(probe.place.kind);
        }
        return choices;
    }

    void add_access(bool write, uint64_t address, uint64_t size, const uint8_t *bytes)
    {
        Access access;
        access.write = write;
        access.is_known = bytes != nullptr;
        access.address = address;
        access.size = size;
        access.offset = bytes_.size();
        if (bytes)
            bytes_.insert(bytes_.end(), bytes, bytes + size);
        accesses_.push_back(access);
    }

    void read_register(const RegisterPart &part, Reading &reading) const
    {
        reading.size = part.size;
        reading.state = ValueState::known;
        for (uint16_t cell = part.cell; cell < part.end_cell(); ++cell)
        {
            const std::optional<uint64_t> contents = replay_->cell(cell);
            if (!contents)
            {
                reading.state = ValueState::unknown;
                return;
            }
            for (unsigned byte = 0; byte < 8; ++byte)
            {
                const unsigned at = 8u * unsigned(cell - part.cell) + byte - part.offset;
                if (at < part.size)
                    reading.bytes[at] = uint8_t(*contents >> (8 * byte));
            }
        }
    }

    // Reads what the instruction finds. The address of named memory is kept as the
    // value until its accesses are known.
    void read_before(const ValuePlace &place, uint32_t position, bool is_32_bit, Reading &reading)
    {
        switch (place.kind)
        {
        case Place::returned:
            reading.state = find_return_to(position);
            if (reading.state == ValueState::known)
                read_register(place.part, reading);
            return;
        case Place::before:
            read_register(place.part, reading);
            return;
        case Place::read:
        case Place::write:
        {
            if (!place.memory)
                return;
            const std::optional<uint64_t> base =
                place.memory->base ? replay_->cell(*place.memory->base) : part_.base;
            const uint64_t address = base.value_or(0) + place.memory->address;
            if (base)
                reading.set(is_32_bit ? uint32_t(address) : address, 8);
            return;
        }
        default:
            return;
        }
    }

    void read_after(const ValuePlace &place, uint32_t position, bool is_32_bit, Reading &reading)
    {
        switch (place.kind)
        {
        case Place::before:
        case Place::returned:
            return;
        case Place::after:
            // Only an event can tell that it did not complete.
            if (has_event_at(position) &&
                !is_completed(survey_.store.execution(number_, *section_, position)))
                reading.state = ValueState::absent;
            else
                read_register(place.part, reading);
            return;
        case Place::next:
            read_next(position, reading);
            return;
        case Place::read:
        case Place::write:
            if (place.memory)
            {
                read_memory(place, reading);
                return;
            }
            [[fallthrough]];
        default:
            if (const Access *access = find_access(place, reading))
                read_access(*access, place, is_32_bit, reading);
        }
    }

    // Named memory, which several accesses can have together.
    void read_memory(const ValuePlace &place, Reading &reading) const
    {
        if (reading.state != ValueState::known)
            return;
        const uint64_t address = load_little64(reading.bytes);
        const uint8_t size = place.memory->size;
        size_t found = 0, known = 0;
        for (uint8_t byte = 0; byte < size; ++byte)
        {
            const Access *source = nullptr;
            for (const Access &access : accesses_)
                // The last one of several writes stays.
                if (access.write == is_write(place.kind) &&
                    address + byte - access.address < access.size && (access.write || !source))
                    source = &access;
            if (!source)
                continue;
            ++found;
            if (!source->is_known)
                continue;
            ++known;
            reading.bytes[byte] = bytes_[source->offset + size_t(address + byte - source->address)];
        }
        reading.size = size;
        reading.state = !found          ? ValueState::absent
                        : known == size ? ValueState::known
                                        : ValueState::unknown;
    }

    // Null when there is none, or when it is not clear which one is meant. The
    // state of the reading then tells it.
    const Access *find_access(const ValuePlace &place, Reading &reading) const
    {
        const Access *found = nullptr;
        uint32_t count = 0;
        for (const Access &access : accesses_)
            if (access.write == is_write(place.kind) && count++ == place.number.value_or(0))
                found = &access;
        if (!found)
            reading.state = ValueState::absent;
        else if (!place.number && count > 1)
            return nullptr;
        return found;
    }

    void read_access(const Access &access, const ValuePlace &place, bool is_32_bit,
                     Reading &reading) const
    {
        if (place.kind == Place::read_address || place.kind == Place::write_address)
            reading.set(access.address, is_32_bit ? 4 : 8);
        else if (access.is_known && access.size <= longest_value)
        {
            std::copy_n(bytes_.begin() + ptrdiff_t(access.offset), size_t(access.size),
                        reading.bytes);
            reading.size = uint8_t(access.size);
            reading.state = ValueState::known;
        }
    }

    const Span &span_at(uint32_t position)
    {
        const std::vector<Span> &spans = section_->spans;
        while (spans[span_].end <= position)
            ++span_;
        return spans[span_];
    }
    bool has_event_at(uint32_t position) const
    {
        const std::vector<rxt::Event> &events = section_->chunk.events();
        // The current event is the first one that is not before the instruction.
        const size_t first = event_ ? event_ - 1 : 0;
        for (size_t at = first; at < events.size() && events[at].position <= position; ++at)
            if (events[at].position == position)
                return true;
        return false;
    }
    // Whether the recording tells which instructions follow each other.
    bool can_follow(const Span &span) const
    {
        return config_.has(rxt::Capability::transitions) && span.context != rxt::unknown_context;
    }

    void read_next(uint32_t position, Reading &reading)
    {
        const Span &span = span_at(position);
        std::optional<uint64_t> next;
        // Mostly nothing happens between two instructions.
        if (can_follow(span) && position + 1 < span.end && !has_event_at(position) &&
            !has_event_at(position + 1))
            next = forms_[section_->chunk.forms()[section_->path[position + 1]]].address;
        else if (const auto found = find_continuation(
                     survey_.store, survey_.store.execution(number_, *section_, position)))
            next = found->address;
        if (!next)
            return;
        reading.is_relative = *next - part_.base < part_.size;
        reading.set(reading.is_relative ? *next - part_.base : *next, 8);
    }

    // Whether something has returned to the instruction.
    ValueState find_return_to(uint32_t position)
    {
        const Span &span = span_at(position);
        Arrival arrival = Arrival::unclear;
        if (can_follow(span) && position > span.begin && !has_event_at(position - 1) &&
            !has_event_at(position))
            arrival =
                arrival_after(forms_[section_->chunk.forms()[section_->path[position - 1]]].flow);
        else
            arrival =
                find_arrival(survey_.store, survey_.store.execution(number_, *section_, position));
        switch (arrival)
        {
        case Arrival::returned:
            return ValueState::known;
        case Arrival::other:
            return ValueState::absent;
        default:
            return ValueState::unknown;
        }
    }

    const Survey &survey_;
    const Part &part_;
    const size_t number_;
    const Store::Segment &segment_;
    std::shared_ptr<const Section> section_;
    const rxt::Forms &forms_;
    const rxt::Config &config_;
    // By local form.
    std::vector<std::vector<Choice>> choices_;
    bool needs_replay_ = false, needs_accesses_ = false;
    std::optional<rxt::Replay> replay_;
    // The first event that is not before the current instruction, and its span.
    size_t event_ = 0, span_ = 0;
    // Of the current instruction.
    std::vector<Reading> readings_;
    std::vector<Access> accesses_;
    std::vector<uint8_t> bytes_;
};

// Counts values.
class Tally
{
  public:
    void add(const Reading &reading, uint64_t event, size_t most_values)
    {
        ++states_[size_t(reading.state)];
        if (reading.state != ValueState::known)
            return;
        first_ = std::min(first_.value_or(event), event);
        last_ = std::max(last_.value_or(event), event);
        Count count;
        count.count = 1;
        count.first = event;
        count.size = reading.size;
        if (reading.size > 8)
        {
            is_wide_ = true;
            if (!is_full_)
                put(wide_, std::string(reinterpret_cast<const char *>(reading.bytes), reading.size),
                    count);
        }
        else
        {
            const uint64_t number = load_little(reading.bytes, reading.size);
            const unsigned shift = 64 - 8u * reading.size;
            const int64_t with_sign = int64_t(number << shift) >> shift;
            widen({number, number, with_sign, with_sign, reading.size});
            if (!is_full_)
                put(reading.is_relative ? relative_ : numbers_, number, count);
        }
        limit(most_values);
    }
    void add(const Tally &other, size_t most_values)
    {
        for (size_t state = 0; state < std::size(states_); ++state)
            states_[state] += other.states_[state];
        if (other.first_)
        {
            first_ = std::min(first_.value_or(*other.first_), *other.first_);
            last_ = std::max(last_.value_or(*other.last_), *other.last_);
        }
        is_wide_ |= other.is_wide_;
        if (other.range_)
            widen(*other.range_);
        is_full_ |= other.is_full_;
        if (!is_full_)
        {
            for (const auto &[number, count] : other.numbers_)
                put(numbers_, number, count);
            for (const auto &[number, count] : other.relative_)
                put(relative_, number, count);
            for (const auto &[bytes, count] : other.wide_)
                put(wide_, bytes, count);
        }
        limit(most_values);
    }

    ValueStatistics finish() const
    {
        ValueStatistics result;
        result.known = states_[size_t(ValueState::known)];
        result.unknown = states_[size_t(ValueState::unknown)];
        result.absent = states_[size_t(ValueState::absent)];
        result.different = states_[size_t(ValueState::different)];
        result.first = first_;
        result.last = last_;
        if (!is_wide_)
            result.range = range_;
        if (is_full_)
            return result;
        std::vector<ValueCount> &values = result.values.emplace();
        const auto add = [&](std::vector<uint8_t> bytes, bool is_relative, const Count &count)
        { values.push_back({{std::move(bytes), is_relative}, count.count, count.first}); };
        const auto add_numbers =
            [&](const std::unordered_map<uint64_t, Count> &numbers, bool is_relative)
        {
            for (const auto &[number, count] : numbers)
            {
                uint8_t bytes[8];
                store_little64(bytes, number);
                add({bytes, bytes + count.size}, is_relative, count);
            }
        };
        add_numbers(numbers_, false);
        add_numbers(relative_, true);
        for (const auto &[bytes, count] : wide_)
            add({bytes.begin(), bytes.end()}, false, count);
        std::sort(values.begin(), values.end(), comes_before);
        return result;
    }

  private:
    struct Count
    {
        uint64_t count = 0, first = ~uint64_t(0);
        // The most bytes that the value had.
        uint8_t size = 0;
    };

    // Frequent values come first, and then low ones.
    static bool comes_before(const ValueCount &one, const ValueCount &other)
    {
        if (one.count != other.count)
            return one.count > other.count;
        if (one.value.is_relative != other.value.is_relative)
            return other.value.is_relative;
        // Compares the most significant bytes first. Missing ones are zero.
        const std::vector<uint8_t> &left = one.value.bytes, &right = other.value.bytes;
        for (size_t at = std::max(left.size(), right.size()); at-- > 0;)
        {
            const uint8_t mine = at < left.size() ? left[at] : 0;
            const uint8_t its = at < right.size() ? right[at] : 0;
            if (mine != its)
                return mine < its;
        }
        return left.size() < right.size();
    }
    template <typename Map, typename Key>
    static void put(Map &map, const Key &key, const Count &count)
    {
        Count &all = map[key];
        all.count += count.count;
        all.first = std::min(all.first, count.first);
        all.size = std::max(all.size, count.size);
    }
    void widen(const ValueStatistics::Range &other)
    {
        if (!range_)
            range_ = other;
        range_->lowest = std::min(range_->lowest, other.lowest);
        range_->highest = std::max(range_->highest, other.highest);
        range_->lowest_signed = std::min(range_->lowest_signed, other.lowest_signed);
        range_->highest_signed = std::max(range_->highest_signed, other.highest_signed);
        range_->size = std::max(range_->size, other.size);
    }
    void limit(size_t most_values)
    {
        if (!is_full_ && numbers_.size() + relative_.size() + wide_.size() <= most_values)
            return;
        is_full_ = true;
        numbers_ = {};
        relative_ = {};
        wide_ = {};
    }

    uint64_t states_[4] = {};
    std::optional<uint64_t> first_, last_;
    std::optional<ValueStatistics::Range> range_;
    bool is_wide_ = false;
    // Whether there are too many different values, so that they are not counted.
    bool is_full_ = false;
    std::unordered_map<uint64_t, Count> numbers_, relative_;
    std::unordered_map<std::string, Count> wide_;
};

// An event with a wanted instruction, and the part that has it.
using PartEvent = std::pair<uint64_t, size_t>;

// Sorts them. The same event could belong to several parts.
void sort_events(std::vector<PartEvent> &events)
{
    std::sort(events.begin(), events.end());
    events.erase(std::unique(events.begin(), events.end(),
                             [](const PartEvent &one, const PartEvent &other)
                             { return one.first == other.first; }),
                 events.end());
}

std::vector<ValueAt> read_values(const Survey &survey, const std::vector<PartEvent> &events,
                                 const Progress *progress)
{
    std::vector<ValueAt> values;
    std::optional<SegmentReader> reader;
    for (const auto &[event, number] : events)
    {
        const Part &part = survey.parts[number];
        const size_t segment = survey.store.segment_of(event);
        if (!reader || reader->number() != segment || &reader->part() != &part)
        {
            Progress::check(progress);
            reader.reset();
            reader.emplace(survey, part, segment, survey.store.section(segment));
        }
        reader->read(uint32_t(event - survey.store.segments()[segment].first),
                     [&, at = event](uint32_t probe, const Reading &reading)
                     {
                         ValueAt &value = values.emplace_back();
                         value.event = at;
                         value.probe = probe;
                         value.state = reading.state;
                         if (reading.state == ValueState::known)
                             value.value = reading.value();
                     });
    }
    return values;
}
} // namespace

std::vector<ValueStatistics> count_values(const Store &store, const Filter &filter,
                                          const std::vector<Probe> &probes, size_t groups,
                                          size_t most_values, Progress *progress)
{
    const Survey survey(store, filter, probes, progress);
    std::vector<std::pair<const Part *, size_t>> jobs;
    for (const Part &part : survey.parts)
        for (const size_t segment : part.query.segments())
            jobs.emplace_back(&part, segment);
    if (progress)
        progress->start(jobs.size());
    std::vector<Tally> all(groups);
    std::mutex mutex;
    for_each_parallel(
        jobs.size(),
        [&](size_t number)
        {
            Progress::step(progress, 1);
            const auto [part, segment] = jobs[number];
            const std::shared_ptr<const Section> section = store.section(segment, false);
            const std::vector<uint32_t> positions = part->query.positions(segment, section);
            if (positions.empty())
                return;
            const uint64_t first = store.segments()[segment].first;
            SegmentReader reader(survey, *part, segment, section);
            std::unordered_map<uint32_t, Tally> found;
            for (const uint32_t position : positions)
                reader.read(
                    position, [&](uint32_t probe, const Reading &reading)
                    { found[probes[probe].group].add(reading, first + position, most_values); });
            const std::lock_guard<std::mutex> lock(mutex);
            for (const auto &[group, tally] : found)
                all.at(group).add(tally, most_values);
        });
    std::vector<ValueStatistics> results;
    for (const Tally &tally : all)
        results.push_back(tally.finish());
    return results;
}

ValueList list_values(const Store &store, const Filter &filter, const std::vector<Probe> &probes,
                      uint64_t event, size_t limit, Progress *progress)
{
    const Survey survey(store, filter, probes, progress);
    std::vector<PartEvent> events;
    for (size_t part = 0; part < survey.parts.size(); ++part)
        for (const uint64_t found : survey.parts[part].query.list(event, limit + 1, progress))
            events.emplace_back(found, part);
    sort_events(events);
    ValueList result;
    if (events.size() > limit)
    {
        result.next = events[limit].first;
        events.resize(limit);
    }
    result.values = read_values(survey, events, progress);
    return result;
}

ValueList list_values_before(const Store &store, const Filter &filter,
                             const std::vector<Probe> &probes, uint64_t event, size_t limit,
                             Progress *progress)
{
    const Survey survey(store, filter, probes, progress);
    std::vector<PartEvent> events;
    for (size_t part = 0; part < survey.parts.size(); ++part)
        for (const uint64_t found :
             survey.parts[part].query.list_before(event, limit + 1, progress))
            events.emplace_back(found, part);
    sort_events(events);
    ValueList result;
    if (events.size() > limit)
    {
        events.erase(events.begin(), events.end() - ptrdiff_t(limit));
        result.next = events.empty() ? event : events.front().first;
    }
    result.values = read_values(survey, events, progress);
    return result;
}
} // namespace chernobog::trace

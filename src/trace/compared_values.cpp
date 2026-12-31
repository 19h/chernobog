#include "compared_values.hpp"
#include "accesses.hpp"
#include "conventions.hpp"
#include "register_part.hpp"
#include <algorithm>
#include <map>
#include <unordered_map>

namespace chernobog::trace
{
namespace
{
// Where a function has its arguments and its result.
struct Signature
{
    struct Place
    {
        // As `ComparedArgument::number`.
        uint32_t number = 0;
        // The register, or empty.
        std::string name;
        // Missing when the recording does not have the register.
        std::optional<RegisterPart> part;
        // Bytes above the stack pointer from before the call.
        std::optional<uint64_t> stack;
        uint32_t size = 0;
    };
    std::vector<Place> places;
    // Whether one of them is on the stack.
    bool has_stack = false;
};
// The values that a function had in a part.
struct ArgumentSets
{
    std::shared_ptr<const Signature> signature;
    // For each place of the signature.
    std::vector<ValueSet> values;
};

// The sets that belong to a key, for every part of each side.
template <class Entry, class Find>
std::array<std::vector<const ValueSet *>, 2>
find_sets(const std::array<std::vector<Entry>, 2> &entries, Find find)
{
    std::array<std::vector<const ValueSet *>, 2> sets;
    for (size_t side = 0; side < 2; ++side)
        for (const Entry &entry : entries[side])
            sets[side].push_back(find(entry));
    return sets;
}

// ---- Arguments and results ----

// Reads the values of all calls of one part.
class ArgumentCounter
{
  public:
    ArgumentCounter(const CommonPlaces &places, const ComparedPart &part,
                    const FindFunction &find_function, const Prototypes &prototypes,
                    Progress *progress)
        : places_(places), part_(part), store_(places.store(part.recording)),
          architecture_(store_.recording().config().architecture), find_function_(find_function),
          prototypes_(prototypes), progress_(progress), used_(store_),
          wants_(store_.segments().size())
    {
        for (const CommonImages::Image &image : places.images().list())
            has_windows_ |=
                image.is_present[part.recording] && image.module.format == rxt::ImageFormat::pe;
    }

    std::map<CommonAddress, ArgumentSets> run()
    {
        Filter filter = part_.filter;
        filter.addresses.clear();
        filter.images.clear();
        store_.invocations(progress_).visit(
            filter, [&](const std::vector<const Invocation *> &calls) { collect(calls); },
            progress_);
        sets_.resize(numbers_.size());
        functions_.resize(numbers_.size());
        for (const auto &[function, number] : numbers_)
        {
            const auto known = prototypes_.find(function);
            functions_[number] = {is_windows(function),
                                  known == prototypes_.end() ? nullptr : &known->second};
        }
        if (progress_)
            progress_->start(wants_.size());
        for_each_parallel(wants_.size(),
                          [&](size_t segment)
                          {
                              Progress::step(progress_, 1);
                              if (!wants_[segment].empty())
                                  read(segment, std::move(wants_[segment]));
                          });
        std::map<CommonAddress, ArgumentSets> result;
        for (const auto &[function, number] : numbers_)
            result.emplace(function, std::move(sets_[number]));
        return result;
    }

  private:
    // What is wanted at an instruction of a segment.
    struct Want
    {
        enum class Moment : uint8_t
        {
            // The arguments, where the function begins, or at a call that did not
            // come there.
            entry,
            call,
            // The result, behind the instruction that returns, or before the one that
            // follows a call.
            end,
            returned
        };
        uint32_t position = 0;
        uint32_t function = 0;
        Moment moment = Moment::entry;

        bool is_after() const { return moment == Moment::end; }
        bool is_result() const { return moment == Moment::end || moment == Moment::returned; }
    };
    struct Function
    {
        bool is_windows = false;
        // Null when nobody knows it.
        const Prototype *prototype = nullptr;
    };

    void collect(const std::vector<const Invocation *> &calls)
    {
        using Moment = Want::Moment;
        struct Found
        {
            uint64_t event = 0;
            CommonAddress function;
            Moment moment = Moment::entry;
        };
        std::vector<Found> found;
        for (const Invocation *const call : calls)
        {
            if (call->kind != Invocation::Kind::call || !call->target)
                continue;
            if (!part_.filter.spaces.empty() &&
                (!call->space || std::find(part_.filter.spaces.begin(), part_.filter.spaces.end(),
                                           *call->space) == part_.filter.spaces.end()))
                continue;
            const CommonAddress function = find_function_(part_, *call);
            if (call->first)
                found.push_back({*call->first, function, Moment::entry});
            else if (call->caller)
                found.push_back({*call->caller, function, Moment::call});
            if (call->end != Invocation::End::returned || !call->is_certain())
                continue;
            // The emulator can have carried out the function itself.
            if (call->last)
                found.push_back({*call->last, function, Moment::end});
            else if (call->next)
                found.push_back({*call->next, function, Moment::returned});
        }
        const std::lock_guard lock(mutex_);
        for (const Found &one : found)
        {
            const uint32_t number =
                numbers_.try_emplace(one.function, uint32_t(numbers_.size())).first->second;
            const size_t segment = store_.segment_of(one.event);
            wants_[segment].push_back(
                {uint32_t(one.event - store_.segments()[segment].first), number, one.moment});
        }
    }

    bool is_windows(const CommonAddress &function) const
    {
        return function.image == CommonPlace::outside
                   ? has_windows_
                   : places_.images().list()[function.image].module.format == rxt::ImageFormat::pe;
    }

    std::optional<RegisterPart> find_part(const std::string &name) const
    {
        try
        {
            return name.empty() ? std::nullopt : std::optional(find_register(architecture_, name));
        }
        catch (const std::exception &)
        {
            // The recording does not have this register.
            return std::nullopt;
        }
    }

    // Nothing for an instruction set whose rules are not known.
    std::shared_ptr<const Signature> find_signature(const Function &function, uint8_t mode) const
    {
        const auto signature = std::make_shared<Signature>();
        const auto add = [&](uint32_t number, const std::string &name,
                             const std::optional<uint64_t> &stack, uint32_t size)
        {
            const bool is_number = size && size <= sizeof(uint64_t);
            if (!is_number || (name.empty() && !stack))
                return;
            signature->places.push_back({number, name, find_part(name), stack, size});
            signature->has_stack |= name.empty();
        };
        if (const Prototype *const prototype = function.prototype)
        {
            for (size_t number = 0; number < prototype->arguments.size(); ++number)
            {
                const Parameter &argument = prototype->arguments[number];
                add(uint32_t(number), argument.place, argument.stack, argument.size);
            }
            if (prototype->result)
                add(ComparedArgument::result, prototype->result->place, std::nullopt,
                    prototype->result->size);
            return signature;
        }
        const Convention *const convention =
            find_convention(architecture_.isa, mode, function.is_windows);
        if (!convention)
            return nullptr;
        for (uint32_t number = 0; number < std::size(convention->arguments); ++number)
        {
            const char *const name = convention->arguments[number];
            add(number, name,
                *name ? std::nullopt : std::optional(uint64_t(number) * convention->size),
                convention->size);
        }
        add(ComparedArgument::result, convention->result, std::nullopt, convention->size);
        return signature;
    }

    static std::optional<uint64_t> read_register(const rxt::Replay &replay,
                                                 const std::optional<RegisterPart> &part)
    {
        const std::optional<uint64_t> cell = part ? replay.cell(part->cell) : std::nullopt;
        if (!cell)
            return std::nullopt;
        const uint64_t value = *cell >> (8 * part->offset);
        return part->size < 8 ? value & ((uint64_t(1) << (8 * part->size)) - 1) : value;
    }

    // Only what the chunk has shown before.
    static std::optional<uint64_t> read_memory(rxt::Replay &replay, uint64_t address, uint32_t size)
    {
        uint64_t value = 0;
        for (uint32_t at = 0; at < size; ++at)
        {
            const std::optional<uint8_t> byte = replay.memory(address + at);
            if (!byte)
                return std::nullopt;
            value |= uint64_t(*byte) << (8 * at);
        }
        return value;
    }

    void read(size_t segment, std::vector<Want> wants)
    {
        std::sort(wants.begin(), wants.end(),
                  [](const Want &one, const Want &other)
                  {
                      return std::make_tuple(one.position, one.is_after()) <
                             std::make_tuple(other.position, other.is_after());
                  });
        const Store::Segment &place = store_.segments()[segment];
        const std::shared_ptr<const Section> section = store_.section(segment, false);
        const rxt::Forms &forms = store_.lane(place.lane).forms;
        rxt::Replay replay(section->chunk, forms, architecture_);
        PlaceReader reader(places_, part_.recording, segment, *section);
        reader.next();
        NumberReader numbers(reader, used_);
        const bool is_x86 = architecture_.isa == rxt::Isa::x86_64;
        const std::optional<RegisterPart> stack_pointer = find_part(is_x86 ? "rsp" : "sp");
        std::unordered_map<uint32_t, ArgumentSets> sets;
        for (const Want &want : wants)
        {
            while (reader.end() <= want.position)
                reader.next();
            if (!want.is_after())
            {
                replay.run_to(want.position);
                replay.prepare();
            }
            else if (replay.position() <= want.position)
            {
                rxt::Replay::Step step;
                replay.run_to(want.position);
                replay.step(step);
            }
            const rxt::Form &form = forms[section->chunk.forms()[section->path[want.position]]];
            const auto [entry, is_new] = sets.try_emplace(want.function);
            ArgumentSets &function = entry->second;
            if (is_new)
            {
                function.signature = find_signature(functions_[want.function], form.mode);
                if (function.signature)
                    function.values.resize(function.signature->places.size());
            }
            if (!function.signature)
                continue;
            const uint32_t word = architecture_.isa == rxt::Isa::aarch32 || form.mode == 32 ? 4 : 8;
            std::optional<uint64_t> stack;
            if (function.signature->has_stack && !want.is_result())
                stack = read_register(replay, stack_pointer);
            // A call for x86 puts the return address there.
            if (stack && is_x86 && want.moment == Want::Moment::entry)
                *stack += word;
            for (size_t at = 0; at < function.values.size(); ++at)
            {
                const Signature::Place &wanted = function.signature->places[at];
                if ((wanted.number == ComparedArgument::result) != want.is_result())
                    continue;
                const std::optional<uint64_t> value =
                    wanted.part ? read_register(replay, wanted.part)
                    : stack && wanted.stack
                        ? read_memory(replay, *stack + *wanted.stack, wanted.size)
                        : std::nullopt;
                if (value)
                    function.values[at].add(numbers.read(*value, wanted.size == word),
                                            place.first + want.position);
                else
                    function.values[at].add_unknown();
            }
        }
        const std::lock_guard lock(mutex_);
        for (const auto &[number, function] : sets)
        {
            if (!function.signature)
                continue;
            ArgumentSets &sum = sets_[number];
            // Code that ran in several modes has different ones. The first one counts.
            if (!sum.signature)
            {
                sum = function;
                continue;
            }
            for (size_t at = 0; at < std::min(sum.values.size(), function.values.size()); ++at)
                sum.values[at].add(function.values[at]);
        }
    }

    const CommonPlaces &places_;
    const ComparedPart &part_;
    const Store &store_;
    const rxt::Architecture &architecture_;
    const FindFunction &find_function_;
    const Prototypes &prototypes_;
    Progress *const progress_;
    const UsedPages used_;
    bool has_windows_ = false;
    std::mutex mutex_;
    std::map<CommonAddress, uint32_t> numbers_;
    // By segment.
    std::vector<std::vector<Want>> wants_;
    // By the number of the function.
    std::vector<ArgumentSets> sets_;
    std::vector<Function> functions_;
};

// ---- Memory ----

struct MemoryKey
{
    CommonAddress address;
    uint8_t size = 0;

    bool operator==(const MemoryKey &other) const
    {
        return address == other.address && size == other.size;
    }
    bool operator<(const MemoryKey &other) const
    {
        return std::tie(address, size) < std::tie(other.address, other.size);
    }
};
struct MemoryKeyHash
{
    size_t operator()(const MemoryKey &key) const
    {
        const uint64_t mixed = (key.address.address ^ (uint64_t(key.address.image) << 40) ^
                                (uint64_t(key.size) << 60)) *
                               0x9e3779b97f4a7c15;
        return size_t(mixed ^ (mixed >> 32));
    }
};
struct MemoryEntry
{
    ComparedMemory::Uses uses;
    ValueSet values;
};
using MemoryEntries = std::unordered_map<MemoryKey, MemoryEntry, MemoryKeyHash>;

// Reads the accesses of the wanted instructions of one part.
class MemoryCounter
{
  public:
    MemoryCounter(const CommonPlaces &places, const ComparedPart &part, Progress *progress)
        : places_(places), part_(part), store_(places.store(part.recording)), progress_(progress),
          used_(store_)
    {
    }

    MemoryEntries run()
    {
        const Query query(store_, part_.filter, progress_);
        const std::vector<size_t> segments = query.segments();
        const bool wants_all = part_.filter == Filter();
        if (progress_)
            progress_->start(segments.size());
        for_each_parallel(segments.size(),
                          [&](size_t at)
                          {
                              Progress::step(progress_, 1);
                              read(segments[at], wants_all ? nullptr : &query);
                          });
        return std::move(entries_);
    }
    // Uses of memory that is in no image.
    uint64_t outside() const { return outside_; }

  private:
    // Null stands for a query that wants everything.
    void read(size_t segment, const Query *query)
    {
        const Store::Segment &place = store_.segments()[segment];
        const std::shared_ptr<const Section> section = store_.section(segment, false);
        const std::vector<uint32_t> positions =
            query ? query->positions(segment, section) : std::vector<uint32_t>();
        const rxt::Forms &forms = store_.lane(place.lane).forms;
        const rxt::Architecture &architecture = store_.recording().config().architecture;
        const std::vector<rxt::Event> &events = section->chunk.events();
        rxt::Replay replay(section->chunk, forms, architecture);
        PlaceReader reader(places_, part_.recording, segment, *section);
        NumberReader numbers(reader, used_);

        MemoryEntries entries;
        uint64_t outside = 0, event = 0;
        unsigned word = 8;
        const auto visit = [&](bool is_write, uint64_t address, uint64_t size, const uint8_t *bytes)
        {
            for (uint64_t at = 0; at < size; at += 8)
            {
                const CommonAddress found = reader.find(address + at);
                if (found.image == CommonPlace::outside)
                {
                    ++outside;
                    continue;
                }
                const uint8_t length = uint8_t(std::min<uint64_t>(size - at, 8));
                MemoryEntry &entry = entries[{found, length}];
                ++(is_write ? entry.uses.writes : entry.uses.reads);
                if (bytes)
                    entry.values.add(numbers.read(load_little(bytes + at, length), length == word),
                                     event);
                else
                    entry.values.add_unknown();
            }
        };
        const size_t count = query ? positions.size() : place.instructions;
        size_t next = 0;
        for (size_t at = 0; at < count; ++at)
        {
            const uint32_t position = query ? positions[at] : uint32_t(at);
            while (reader.end() <= position)
                reader.next();
            event = place.first + position;
            const rxt::Form &form = forms[section->chunk.forms()[section->path[position]]];
            word = architecture.isa == rxt::Isa::aarch32 || form.mode == 32 ? 4 : 8;
            replay.run_to(position);
            while (next < events.size() && events[next].position < position)
                ++next;
            if (next < events.size() && events[next].position == position)
            {
                replay.prepare();
                next = visit_transfers(events, next, replay, visit);
            }
            rxt::Replay::Step step;
            replay.step(step);
            if (!form.accesses.empty())
                visit_accesses(form, step.values, visit);
        }
        const std::lock_guard lock(mutex_);
        outside_ += outside;
        for (const auto &[key, entry] : entries)
        {
            MemoryEntry &sum = entries_[key];
            sum.uses.reads += entry.uses.reads;
            sum.uses.writes += entry.uses.writes;
            sum.values.add(entry.values);
        }
    }

    const CommonPlaces &places_;
    const ComparedPart &part_;
    const Store &store_;
    Progress *const progress_;
    const UsedPages used_;
    std::mutex mutex_;
    MemoryEntries entries_;
    uint64_t outside_ = 0;
};
} // namespace

CommonValue NumberReader::read(uint64_t number, bool is_whole)
{
    using Kind = CommonValue::Kind;
    const uint64_t page = number >> rxt::page_bits;
    // The lowest numbers are something else in every program.
    if (!is_whole || !page)
        return {Kind::number, 0, number};
    const CommonAddress place = places_.find(number);
    if (place.image != CommonPlace::outside)
        return {Kind::place, place.image, place.address};
    if (page != page_)
    {
        page_ = page;
        is_used_ = used_.has(number);
    }
    return is_used_ ? CommonValue{Kind::memory, 0, 0} : CommonValue{Kind::number, 0, number};
}

bool has_same_places(const Prototypes &one, const Prototypes &other)
{
    const auto is_same = [](const Parameter &first, const Parameter &second)
    {
        return first.place == second.place && first.stack == second.stack &&
               first.size == second.size;
    };
    return std::equal(one.begin(), one.end(), other.begin(), other.end(),
                      [&](const auto &first, const auto &second)
                      {
                          const Prototype &left = first.second, &right = second.second;
                          return first.first == second.first &&
                                 std::equal(left.arguments.begin(), left.arguments.end(),
                                            right.arguments.begin(), right.arguments.end(),
                                            is_same) &&
                                 left.result.has_value() == right.result.has_value() &&
                                 (!left.result || is_same(*left.result, *right.result));
                      });
}

std::vector<ComparedArgument> compare_arguments(const CommonPlaces &places,
                                                const ComparedSides &sides,
                                                const FindFunction &find_function,
                                                const Prototypes &prototypes, Progress *progress)
{
    using Sets = std::map<CommonAddress, ArgumentSets>;
    std::array<std::vector<Sets>, 2> found;
    std::map<CommonAddress, std::shared_ptr<const Signature>> functions;
    for (size_t side = 0; side < 2; ++side)
        for (const ComparedPart &part : sides[side])
        {
            const rxt::Config &config = places.store(part.recording).recording().config();
            if (!config.has(rxt::Capability::registers))
                throw UnavailableError("a recording has no registers");
        }
    for (size_t side = 0; side < 2; ++side)
        for (const ComparedPart &part : sides[side])
        {
            Sets &sets = found[side].emplace_back(
                ArgumentCounter(places, part, find_function, prototypes, progress).run());
            for (const auto &[function, entry] : sets)
                if (entry.signature)
                    functions.emplace(function, entry.signature);
        }
    std::vector<ComparedArgument> result;
    for (const auto &[function, signature] : functions)
        for (size_t at = 0; at < signature->places.size(); ++at)
        {
            Progress::check(progress);
            const Signature::Place &place = signature->places[at];
            ComparedArgument argument;
            argument.function = function;
            argument.number = place.number;
            argument.place = place.name;
            argument.values = compare_values(
                find_sets(found,
                          [&, address = function](const Sets &sets) -> const ValueSet *
                          {
                              const auto known = sets.find(address);
                              return known == sets.end() || at >= known->second.values.size()
                                         ? nullptr
                                         : &known->second.values[at];
                          }));
            if (argument.values.sides[0].known || argument.values.sides[1].known)
                result.push_back(std::move(argument));
        }
    return result;
}

MemoryComparison compare_memory(const CommonPlaces &places, const ComparedSides &sides,
                                Progress *progress)
{
    for (const std::vector<ComparedPart> &side : sides)
        for (const ComparedPart &part : side)
        {
            const rxt::Config &config = places.store(part.recording).recording().config();
            if (!config.has(rxt::Capability::reads) && !config.has(rxt::Capability::writes))
                throw UnavailableError("a recording has no memory accesses");
        }
    MemoryComparison result;
    std::array<std::vector<MemoryEntries>, 2> found;
    std::vector<MemoryKey> keys;
    for (size_t side = 0; side < 2; ++side)
        for (const ComparedPart &part : sides[side])
        {
            MemoryCounter counter(places, part, progress);
            MemoryEntries &entries = found[side].emplace_back(counter.run());
            result.outside[side] += counter.outside();
            for (const auto &[key, entry] : entries)
                keys.push_back(key);
        }
    std::sort(keys.begin(), keys.end());
    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
    result.memory.resize(keys.size());
    for_each_parallel(
        keys.size(),
        [&](size_t at)
        {
            ComparedMemory &memory = result.memory[at];
            memory.address = keys[at].address;
            memory.size = keys[at].size;
            for (size_t side = 0; side < 2; ++side)
                for (const MemoryEntries &entries : found[side])
                    if (const auto known = entries.find(keys[at]); known != entries.end())
                    {
                        memory.uses[side].reads += known->second.uses.reads;
                        memory.uses[side].writes += known->second.uses.writes;
                    }
            memory.values = compare_values(
                find_sets(found,
                          [&](const MemoryEntries &entries) -> const ValueSet *
                          {
                              const auto known = entries.find(keys[at]);
                              return known == entries.end() ? nullptr : &known->second.values;
                          }));
        });
    return result;
}
} // namespace chernobog::trace

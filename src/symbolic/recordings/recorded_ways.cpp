#include "recorded_ways.hpp"
#include "recorded_calls.hpp"
#include "section_addresses.hpp"
#include "trace/calls.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
namespace
{
bool is_transfer(const trace::rxt::Event &event)
{
    using Code = trace::rxt::EventCode;
    return event.code == Code::transfer_read || event.code == Code::transfer_write ||
           event.code == Code::transfer_known || event.code == Code::transfer_unknown_read ||
           event.code == Code::transfer_unknown_write;
}

// What a recording shows of some instructions.
struct Counts
{
    std::map<RecordedStep, Seen> steps;
    // By the address of the instruction.
    std::unordered_map<uint64_t, Seen> executions;
};

class Counter
{
  public:
    Counter(const trace::Store &store, const trace::Mapping &mapping)
        : store_(store), mapping_(mapping)
    {
    }

    // `ends` are the instructions after which the next one is of interest.
    Counts run(const std::set<uint64_t> &ends, const std::set<uint64_t> &others,
               trace::Progress *progress) const
    {
        Counts result;
        std::optional<trace::Filter> filter;
        for (const std::set<uint64_t> *each : {&ends, &others})
            for (uint64_t address : *each)
                if (const auto one = mapping_.filter(address, address))
                {
                    if (filter)
                        filter->addresses.insert(filter->addresses.end(), one->addresses.begin(),
                                                 one->addresses.end());
                    else
                        filter = one;
                }
        if (!filter)
            return result;
        const trace::Query query(store_, *filter, progress);
        const std::vector<size_t> segments = query.segments();
        std::mutex mutex;
        if (progress)
            progress->start(segments.size());
        trace::for_each_parallel(segments.size(),
                                 [&](size_t number)
                                 {
                                     const Counts found =
                                         count(query, segments[number], ends, others);
                                     const std::lock_guard<std::mutex> lock(mutex);
                                     for (const auto &[step, seen] : found.steps)
                                         result.steps[step].add(seen);
                                     for (const auto &[address, seen] : found.executions)
                                         result.executions[address].add(seen);
                                     trace::Progress::step(progress, 1);
                                 });
        return result;
    }

  private:
    Counts count(const trace::Query &query, size_t segment, const std::set<uint64_t> &ends,
                 const std::set<uint64_t> &others) const
    {
        Counts result;
        const trace::Store::Segment &place = store_.segments()[segment];
        const std::shared_ptr<const trace::Section> section = store_.section(segment, false);
        const std::vector<trace::rxt::Event> &events = section->chunk.events();
        SectionAddresses addresses(store_, mapping_, segment, *section);
        size_t event = 0;
        for (const uint32_t position : query.positions(segment, section))
        {
            const std::optional<uint64_t> from = addresses.find(position);
            if (!from)
                continue;
            const Seen once{1, place.first + position};
            if (others.count(*from) != 0)
                result.executions[*from].add(once);
            if (ends.count(*from) == 0)
                continue;
            while (event < events.size() && events[event].position < position)
                ++event;
            bool is_plain = position + 1 < section->span_at(position).end;
            for (size_t at = event;
                 is_plain && at < events.size() && events[at].position <= position + 1; ++at)
                is_plain = is_transfer(events[at]);
            std::optional<uint64_t> to;
            if (is_plain)
                to = addresses.recorded(position + 1);
            else if (const auto next = trace::find_continuation(
                         store_, store_.execution(segment, *section, position)))
                to = next->address;
            if (to)
                result
                    .steps[{*from, addresses.find(position, *to).value_or(RecordedStep::elsewhere)}]
                    .add(once);
        }
        return result;
    }

    const trace::Store &store_;
    const trace::Mapping &mapping_;
};

// The ways from the last instruction of blocks to the first ones of others, through blocks that
// belong to the same instruction.
class Paths
{
  public:
    Paths(const Description &description, std::vector<uint32_t> starts)
        : description_(description), code_(*description.code), starts_(std::move(starts))
    {
        walk(nullptr);
        ways_ = seen_;
        ends_ = found_;
    }

    // All ways to an address, and those that nothing leads around. The address of no block is
    // outside of the function.
    void find(uint64_t address, std::vector<Ways::Way> &all, std::vector<Ways::Way> &certain)
    {
        const std::optional<uint64_t> end =
            ends_.count(address) != 0 ? std::optional(address) : std::nullopt;
        if (!end && !leaves_)
            return;
        if (ways_.size() > most_ways)
        {
            all.insert(all.end(), ways_.begin(), ways_.end());
            return;
        }
        for (const Ways::Way &way : ways_)
        {
            walk(&way);
            const bool is_needed = end ? found_.count(*end) == 0 : !has_left_;
            if (is_needed)
                certain.push_back(way);
            if (is_needed || leads_to(way, end))
                all.push_back(way);
        }
    }

    // Whether a block begins an instruction. One that only chooses a copy of another block has
    // an address, but does nothing there.
    static bool has_address(const Description &description, uint32_t block)
    {
        return !description.code->blocks[block].marks.empty() &&
               description.origins[block] != Split::none;
    }

  private:
    // Where a loop was split, there can be very many, and nobody can tell them apart.
    static constexpr size_t most_ways = 200;

    void walk(const Ways::Way *without)
    {
        seen_.clear();
        found_.clear();
        has_left_ = false;
        std::set<uint32_t> known;
        std::vector<uint32_t> open(starts_);
        while (!open.empty())
        {
            const uint32_t at = open.back();
            open.pop_back();
            if (known.insert(at).second)
                leave(at, without, open);
        }
        leaves_ |= has_left_ && !without;
    }
    void leave(uint32_t at, const Ways::Way *without, std::vector<uint32_t> &open)
    {
        const Block &block = code_.blocks[at];
        const auto take = [&](const Ways::Way &way)
        {
            if (without && without->node == way.node && without->way == way.way)
                return false;
            seen_.insert(way);
            return true;
        };
        for (uint32_t way = 0; way < block.targets.size(); ++way)
        {
            const Block::Target &target = block.targets[way];
            if (target.is_impossible || !take({at, way}))
                continue;
            if (has_address(description_, target.block))
                found_.insert(code_.blocks[target.block].marks.front().address);
            else
                open.push_back(target.block);
        }
        if (block.end == Block::End::computed && !block.has_all_targets &&
            take({at, Ways::Way::leaves}))
            has_left_ = true;
    }
    // Whether the end can come after a way.
    bool leads_to(const Ways::Way &way, std::optional<uint64_t> end)
    {
        if (way.way == Ways::Way::leaves)
            return !end;
        const uint32_t next = code_.blocks[way.node].targets[way.way].block;
        if (has_address(description_, next))
            return end == code_.blocks[next].marks.front().address;
        Paths rest(description_, {next});
        return end ? rest.ends_.count(*end) != 0 : rest.leaves_;
    }

    const Description &description_;
    const Code &code_;
    std::vector<uint32_t> starts_;
    // Of the last walk, and of the one with all ways.
    std::set<Ways::Way> seen_, ways_;
    std::set<uint64_t> found_, ends_;
    bool has_left_ = false, leaves_ = false;
};
} // namespace

RecordedWays count_ways(const Description &description, const trace::Store &store,
                        const trace::Mapping &mapping, trace::Progress *progress)
{
    const Code &code = *description.code;
    // After a call comes the function that it calls. Then only the next block tells something.
    const std::unordered_map<uint64_t, InstructionCalls> calls = list_instructions(code);
    std::map<uint64_t, std::vector<uint32_t>> ends;
    std::set<uint64_t> wanted, starts;
    std::map<uint64_t, std::vector<uint32_t>> blocks;
    // Hex-Rays can have an instruction inside a block and again in a block of its own, for
    // example a call that does not return. Each address here comes after the other in a block.
    std::set<std::pair<uint64_t, uint64_t>> neighbours;
    std::set<uint64_t> inside;
    std::vector<std::vector<Ways::Way>> before(code.blocks.size());
    for (uint32_t number = 0; number < code.blocks.size(); ++number)
    {
        const Block &block = code.blocks[number];
        for (uint32_t way = 0; way < block.targets.size(); ++way)
            if (!block.targets[way].is_impossible)
                before[block.targets[way].block].push_back({number, way});
        if (!Paths::has_address(description, number))
            continue;
        for (size_t at = 1; at < block.marks.size(); ++at)
        {
            neighbours.emplace(block.marks[at - 1].address, block.marks[at].address);
            inside.insert(block.marks[at].address);
        }
        blocks[block.marks.front().address].push_back(number);
        const uint64_t last = block.marks.back().address;
        if (calls.at(last).count != 0 || block.end == Block::End::stop)
            continue;
        ends[last].push_back(number);
        wanted.insert(last);
    }
    // The only block with an address, and the only way to it.
    std::map<uint64_t, Ways::Way> only;
    // Blocks to which nothing leads.
    std::set<uint64_t> unreached;
    for (const auto &[address, numbers] : blocks)
    {
        if (inside.count(address) != 0)
            continue;
        const bool is_unreached = std::all_of(numbers.begin(), numbers.end(), [&](uint32_t number)
                                              { return number != 0 && before[number].empty(); });
        if (is_unreached)
            unreached.insert(address);
        else if (numbers.size() == 1 && numbers[0] != 0 && before[numbers[0]].size() == 1)
            only.emplace(address, before[numbers[0]][0]);
        else
            continue;
        starts.insert(address);
    }
    Counts counts = Counter(store, mapping).run(wanted, starts, progress);
    RecordedWays result;
    for (const auto &[step, seen] : counts.steps)
    {
        std::vector<Ways::Way> all, certain;
        Paths(description, ends.at(step.from)).find(step.to, all, certain);
        const bool is_inside = neighbours.count({step.from, step.to}) != 0;
        if (all.empty() && !is_inside)
            result.refuted.emplace(step, seen);
        if (!is_inside)
            for (const Ways::Way &way : certain)
                result.ways[way].add(seen);
        result.uncertain.insert(all.begin(), all.end());
    }
    for (const auto &[address, way] : only)
        if (const auto found = counts.executions.find(address); found != counts.executions.end())
            result.ways.emplace(way, found->second);
    for (uint64_t address : unreached)
        if (const auto found = counts.executions.find(address); found != counts.executions.end())
            result.refuted.emplace(RecordedStep{RecordedStep::elsewhere, address}, found->second);
    for (const auto &[way, seen] : result.ways)
        result.uncertain.erase(way);
    result.steps = std::move(counts.steps);
    return result;
}
} // namespace chernobog::symbolic

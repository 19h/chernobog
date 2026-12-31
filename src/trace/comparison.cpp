#include "comparison.hpp"
#include <algorithm>
#include <map>

namespace chernobog::trace
{
namespace
{
// Adds what one part has.
void add(SideCount &side, uint32_t part, uint64_t count, uint64_t event, uint64_t address)
{
    if (!side.parts++)
    {
        side.part = part;
        side.event = event;
        side.address = address;
    }
    side.count += count;
    side.least = side.parts == 1 ? count : std::min(side.least, count);
    side.most = std::max(side.most, count);
}

// Afterwards, parts that were not added count as zero.
void finish(std::array<SideCount, 2> &sides, const Comparison::Sides &parts)
{
    for (size_t side = 0; side < 2; ++side)
        if (sides[side].parts < parts[side].size())
            sides[side].least = 0;
}

// What is counted of something in one part.
struct PartCount
{
    uint64_t count = 0, event = 0, address = 0;

    void add(uint64_t more, uint64_t at_event, uint64_t at_address)
    {
        if (!count || at_event < event)
        {
            event = at_event;
            address = at_address;
        }
        count += more;
    }
};

// Only the parts of a recording that count for its calls.
Filter without_code(Filter filter)
{
    filter.addresses.clear();
    filter.images.clear();
    return filter;
}

bool has_space(const Filter &filter, const std::optional<uint32_t> &space)
{
    return filter.spaces.empty() || (space && std::find(filter.spaces.begin(), filter.spaces.end(),
                                                        *space) != filter.spaces.end());
}

// Whether a part has every instruction that ran.
bool has_everything(const Store &store, const ComparedPart &part, Progress *progress)
{
    using Reason = rxt::EndReason;
    const Filter &filter = part.filter;
    const std::vector<rxt::Lane> &lanes = store.recording().lanes();
    // Whether the execution was over, or at least the last window, and nothing is missing.
    bool is_over = !lanes.empty(), is_closed = is_over, has_all = is_over;
    for (uint32_t number = 0; number < lanes.size(); ++number)
    {
        if (filter.lane && *filter.lane != number)
            continue;
        const std::optional<rxt::LaneEnd> &end = lanes[number].end;
        const Reason reason = end ? end->reason : Reason::unknown;
        const bool is_end = reason == Reason::completed || reason == Reason::guest_exit;
        is_over &= is_end;
        is_closed &= is_end || reason == Reason::end_address || reason == Reason::window_limit;
        has_all &= end && end->omitted && !*end->omitted;
    }
    if (is_over && has_all)
        return true;
    // What ran outside of a window or of some events is not a part of these.
    const bool has_end = filter.end < store.events();
    if (!(filter.window || filter.begin || has_end) || !(is_closed || has_end))
        return false;
    for (const Strand &strand : find_strands(store, part.recording, filter, progress))
        for (const Strand::Piece &piece : strand.pieces())
            if (piece.after_gap)
                return false;
    return true;
}
} // namespace

const char *name_of(Change change)
{
    constexpr const char *names[] = {"same", "varies", "more", "less", "only-a", "only-b", "other"};
    return names[size_t(change)];
}

Change find_change(const std::array<SideCount, 2> &sides)
{
    const SideCount &first = sides[0], &second = sides[1];
    if (first.least > second.most)
        return second.most ? Change::less : Change::only_a;
    if (second.least > first.most)
        return first.most ? Change::more : Change::only_b;
    return first.least == second.most && first.most == second.least ? Change::same : Change::varies;
}

Change find_change(const std::array<ComparedCode::Outcomes, 2> &sides)
{
    const ComparedCode::Outcomes &first = sides[0], &second = sides[1];
    if (first.least > second.most)
        return Change::less;
    if (second.least > first.most)
        return Change::more;
    return first.least == second.most && first.most == second.least ? Change::same : Change::varies;
}

Comparison::Comparison(std::vector<ComparedRecording> recordings, Sides sides, bool by_name,
                       Progress *progress)
    : places_(std::move(recordings), by_name, progress), sides_(std::move(sides))
{
}

const std::array<uint64_t, 2> &Comparison::instructions(Progress *progress) const
{
    return instructions_.get(
        [&]
        {
            std::array<uint64_t, 2> counts = {0, 0};
            for (size_t side = 0; side < 2; ++side)
                for (const ComparedPart &part : sides_[side])
                    counts[side] += Query(store(part), part.filter, progress).count(progress);
            return counts;
        });
}

const std::array<bool, 2> &Comparison::is_complete(Progress *progress) const
{
    return is_complete_.get(
        [&]
        {
            std::array<bool, 2> result = {true, true};
            for (size_t side = 0; side < 2; ++side)
                for (const ComparedPart &part : sides_[side])
                    result[side] = result[side] && has_everything(store(part), part, progress);
            return result;
        });
}

const std::vector<ComparedCode> &Comparison::code(Progress *progress) const
{
    return code_.get([&] { return compare_code(progress); });
}

const std::vector<ComparedCall> &Comparison::calls(Progress *progress) const
{
    return calls_.get([&] { return compare_calls(progress); });
}

const std::vector<ComparedFunction> &Comparison::functions(Progress *progress) const
{
    return functions_.get([&] { return compare_functions(progress); });
}

const Alignment &Comparison::alignment(Progress *progress) const
{
    if (!is_alignable())
        throw UnavailableError("the instructions of groups of recordings cannot be aligned");
    return alignment_.get(
        [&] { return align(places_, {sides_[0].front(), sides_[1].front()}, {}, progress); });
}

CommonAddress Comparison::find(const ComparedPart &part, uint64_t event,
                               const std::optional<uint32_t> &space, uint64_t address) const
{
    const Store &store = this->store(part);
    const auto found = places_.find(part.recording, store.segments()[store.segment_of(event)].lane,
                                    store.instruction_of(event), space, address);
    return {found.first, found.second};
}

std::vector<ComparedCode> Comparison::compare_code(Progress *progress) const
{
    // By place.
    std::vector<ComparedCode> code;
    for (size_t side = 0; side < 2; ++side)
        for (uint32_t part = 0; part < sides_[side].size(); ++part)
            for (const PlaceCount &count : count_places(places_, sides_[side][part], progress))
            {
                if (count.place >= code.size())
                    code.resize(size_t(count.place) + 1);
                ComparedCode &entry = code[count.place];
                add(entry.sides[side], part, count.executions, count.first, count.address);
                ComparedCode::Outcomes outcomes;
                outcomes.taken = count.taken;
                outcomes.passed = count.passed;
                if (!outcomes.is_known())
                    continue;
                ComparedCode::Outcomes &sum = entry.outcomes[side];
                sum.taken += count.taken;
                sum.passed += count.passed;
                sum.least = std::min(sum.least, outcomes.share());
                sum.most = std::max(sum.most, outcomes.share());
            }
    Progress::check(progress);
    // Which code a place has is known now.
    std::vector<std::pair<CommonPlace, uint32_t>> order;
    for (uint32_t number = 0; number < code.size(); ++number)
        if (code[number].sides[0].count || code[number].sides[1].count)
            order.emplace_back(places_.get(number), number);
    std::sort(order.begin(), order.end(),
              [](const auto &one, const auto &other) { return one.first < other.first; });
    std::vector<ComparedCode> result;
    result.reserve(order.size());
    for (const auto &[place, number] : order)
    {
        ComparedCode &entry = result.emplace_back(code[number]);
        entry.place = number;
        entry.address = {place.image, place.address};
        finish(entry.sides, sides_);
    }
    return result;
}

std::vector<ComparedCall> Comparison::compare_calls(Progress *progress) const
{
    std::map<std::pair<CommonAddress, CommonAddress>, ComparedCall> calls;
    std::map<CommonAddress, std::array<uint64_t, 2>> all;
    for (size_t side = 0; side < 2; ++side)
        for (uint32_t part = 0; part < sides_[side].size(); ++part)
        {
            const ComparedPart &wanted = sides_[side][part];
            const Filter filter = without_code(wanted.filter);
            std::map<std::pair<CommonAddress, CommonAddress>, PartCount> counts;
            for (const CallEdge &edge : store(wanted).invocations(progress).edges(filter, progress))
            {
                Progress::check(progress);
                if (!has_space(filter, edge.space) || !edge.target)
                    continue;
                const CommonAddress site = find(wanted, edge.first, edge.space, edge.site);
                const CommonAddress target =
                    find_target(wanted, edge.first, edge.space, *edge.target, edge.reached);
                counts[{site, target}].add(edge.count, edge.first, edge.site);
                calls[{site, target}].is_indirect |= edge.is_indirect;
                all[site][side] += edge.count;
            }
            for (const auto &[key, count] : counts)
                add(calls[key].sides[side], part, count.count, count.event, count.address);
        }
    std::vector<ComparedCall> result;
    result.reserve(calls.size());
    for (auto &[key, call] : calls)
    {
        std::tie(call.site, call.target) = key;
        call.all = all[call.site];
        finish(call.sides, sides_);
        result.push_back(call);
    }
    return result;
}

std::vector<ComparedFunction> Comparison::compare_functions(Progress *progress) const
{
    struct Sum
    {
        PartCount calls;
        ComparedFunction::Total total;
    };
    std::map<CommonAddress, ComparedFunction> functions;
    for (size_t side = 0; side < 2; ++side)
        for (uint32_t part = 0; part < sides_[side].size(); ++part)
        {
            const ComparedPart &wanted = sides_[side][part];
            const Filter filter = without_code(wanted.filter);
            std::mutex mutex;
            std::map<CommonAddress, Sum> sums;
            const auto count = [&](const std::vector<const Invocation *> &invocations)
            {
                std::map<CommonAddress, Sum> found;
                for (const Invocation *invocation : invocations)
                {
                    if (invocation->kind == Invocation::Kind::start || !invocation->target ||
                        !has_space(filter, invocation->space))
                        continue;
                    const uint64_t event =
                        invocation->first ? *invocation->first : *invocation->caller;
                    Sum &sum = found[find_target(wanted, event, invocation->space,
                                                 *invocation->target, invocation->reached)];
                    sum.calls.add(1, event, *invocation->target);
                    sum.total.instructions += invocation->own;
                    sum.total.left += invocation->end == Invocation::End::left;
                    sum.total.depth = std::max(sum.total.depth, invocation->depth);
                }
                const std::lock_guard lock(mutex);
                for (const auto &[address, sum] : found)
                {
                    Sum &known = sums[address];
                    known.calls.add(sum.calls.count, sum.calls.event, sum.calls.address);
                    known.total.instructions += sum.total.instructions;
                    known.total.left += sum.total.left;
                    known.total.depth = std::max(known.total.depth, sum.total.depth);
                }
            };
            store(wanted).invocations(progress).visit(filter, count, progress);
            for (const auto &[address, sum] : sums)
            {
                ComparedFunction &function = functions[address];
                add(function.sides[side], part, sum.calls.count, sum.calls.event,
                    sum.calls.address);
                ComparedFunction::Total &total = function.totals[side];
                total.instructions += sum.total.instructions;
                total.left += sum.total.left;
                total.depth = std::max(total.depth, sum.total.depth);
            }
        }
    std::vector<ComparedFunction> result;
    result.reserve(functions.size());
    for (auto &[address, function] : functions)
    {
        function.address = address;
        finish(function.sides, sides_);
        result.push_back(function);
    }
    return result;
}

CommonAddress Comparison::find_target(const ComparedPart &part, uint64_t event,
                                      const std::optional<uint32_t> &space, uint64_t target,
                                      const std::optional<uint64_t> &reached) const
{
    const CommonAddress stub = find(part, event, space, target);
    if (!reached)
        return stub;
    // A function can also begin with a jump to one of its own parts.
    const CommonAddress function = find(part, event, space, *reached);
    return function.image != stub.image ? function : stub;
}

Filter find_part(const Invocation &invocation)
{
    if (!invocation.first || !invocation.last)
        throw std::invalid_argument("invocation " + std::to_string(invocation.number) +
                                    " has no instruction");
    Filter filter;
    filter.lane = invocation.lane;
    filter.context = invocation.context;
    filter.begin = *invocation.first;
    filter.end = *invocation.last + 1;
    return filter;
}
} // namespace chernobog::trace

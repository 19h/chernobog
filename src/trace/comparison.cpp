#include "comparison.hpp"
#include "place_counts.hpp"
#include <algorithm>
#include <map>

namespace chernobog::trace
{
namespace
{
// Parts that were not added count as zero.
void finish(std::array<SideCount, 2> &sides, const Comparison::Sides &parts)
{
    for (size_t side = 0; side < 2; ++side)
        sides[side].finish(parts[side].size());
}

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
    constexpr const char *names[] = {"same",   "varies", "more",  "less",
                                     "only-a", "only-b", "other", "shares"};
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

Change find_change(const ComparedValues &values)
{
    if (!values.is_known())
        return values.sides[0].known   ? Change::only_a
               : values.sides[1].known ? Change::only_b
                                       : Change::same;
    const ValueDifference difference = values.difference();
    if (difference.is_new)
        return difference.is_lost ? Change::other : Change::more;
    return difference.is_lost            ? Change::less
           : difference.has_other_shares ? Change::shares
           : difference.is_same          ? Change::same
                                         : Change::varies;
}

Agreement ComparedCode::agreement() const
{
    const CommonValue passed{CommonValue::Kind::number, 0, 0},
        taken{CommonValue::Kind::number, 0, 1};
    std::vector<DistinctValues> parts;
    for (const Outcomes &side : outcomes)
    {
        parts.insert(parts.end(), side.always, DistinctValues{{taken}});
        parts.insert(parts.end(), side.never, DistinctValues{{passed}});
        parts.insert(parts.end(), side.sometimes, DistinctValues{{passed, taken}});
    }
    return find_agreement(std::move(parts));
}

Comparison::Comparison(std::vector<ComparedRecording> recordings, Sides sides, bool by_name,
                       Progress *progress)
    : places_(std::move(recordings), by_name, progress), sides_(std::move(sides)),
      used_pages_(places_.recordings().size())
{
}

const UsedPages &Comparison::used_pages(size_t recording) const
{
    return used_pages_[recording].get([&] { return UsedPages(places_.store(recording)); });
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

const CallComparison &Comparison::calls(Progress *progress) const
{
    return calls_.get([&] { return compare_calls(progress); });
}

std::shared_ptr<const std::vector<ComparedArgument>>
Comparison::arguments(const Prototypes &prototypes, Progress *progress) const
{
    const std::lock_guard lock(arguments_.mutex);
    if (!arguments_.result || !has_same_places(arguments_.prototypes, prototypes))
    {
        arguments_.result = std::make_shared<const std::vector<ComparedArgument>>(compare_arguments(
            places_, sides_, [this](const ComparedPart &part, const Invocation &invocation)
            { return find_function(part, invocation); }, prototypes, progress));
        arguments_.prototypes = prototypes;
    }
    return arguments_.result;
}

const MemoryComparison &Comparison::memory(Progress *progress) const
{
    return memory_.get([&] { return compare_memory(places_, sides_, progress); });
}

const TextComparison &Comparison::texts(Progress *progress) const
{
    return texts_.get([&] { return compare_texts(places_, sides_, progress); });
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
    return places_.find(part.recording, store.segments()[store.segment_of(event)].lane,
                        store.instruction_of(event), space, address);
}

CommonAddress Comparison::find_function(const ComparedPart &part,
                                        const Invocation &invocation) const
{
    return find_target(part, invocation.first ? *invocation.first : *invocation.caller,
                       invocation.space, *invocation.target, invocation.reached);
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
                entry.sides[side].add(part, {count.executions, count.first, count.address});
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
                ++(!count.passed ? sum.always : !count.taken ? sum.never : sum.sometimes);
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

CallComparison Comparison::compare_calls(Progress *progress) const
{
    std::map<std::pair<CommonAddress, CommonAddress>, ComparedCall> calls;
    std::map<CommonAddress, std::array<uint64_t, 2>> all;
    // The targets of each site in one part after the other.
    std::map<CommonAddress, std::vector<DistinctValues>> targets;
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
            // The calls of a site follow each other.
            std::optional<CommonAddress> last;
            for (const auto &[key, count] : counts)
            {
                const auto &[site, target] = key;
                calls[key].sides[side].add(part, count);
                std::vector<DistinctValues> &parts = targets[site];
                if (!last || !(*last == site))
                    parts.emplace_back();
                last = site;
                const bool is_inside = target.image != CommonPlace::outside;
                parts.back().values.push_back(
                    {is_inside ? CommonValue::Kind::place : CommonValue::Kind::number,
                     is_inside ? target.image : 0, target.address});
            }
        }
    CallComparison result;
    result.calls.reserve(calls.size());
    for (auto &[key, call] : calls)
    {
        std::tie(call.site, call.target) = key;
        call.all = all[call.site];
        finish(call.sides, sides_);
        result.calls.push_back(call);
    }
    for (auto &[site, parts] : targets)
    {
        for (DistinctValues &part : parts)
            std::sort(part.values.begin(), part.values.end());
        result.targets.emplace(site, find_agreement(std::move(parts)));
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
                    Sum &sum = found[find_function(wanted, *invocation)];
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
                function.sides[side].add(part, sum.calls);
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

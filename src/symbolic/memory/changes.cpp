#include "changes.hpp"
#include "symbolic/terms/rules.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
namespace
{
// Choices between states of memory in each other, for `Changes::load`.
constexpr uint32_t most_depth = 40;
} // namespace

Changes::Changes(Terms &terms, Regions &regions) : terms_(terms), regions_(regions)
{
    terms_.find_older = [this](Term memory, Term address, uint32_t size)
    { return find_older(memory, address, size); };
}

Changes::~Changes() { terms_.find_older = nullptr; }

void Changes::add(Term memory, Change change) { changes_[memory] = std::move(change); }

const Change *Changes::find(Term memory) const
{
    const auto found = changes_.find(memory);
    return found == changes_.end() ? nullptr : &found->second;
}

Term Changes::find_older(Term memory, Term address, uint32_t size, Ranges *ranges)
{
    const auto found = changes_.find(memory);
    if (found == changes_.end())
        return nullptr;
    const Change &change = found->second;
    if (change.has_everything_else && !regions_.is_private(address, size, ranges))
        return nullptr;
    if (!std::all_of(
            change.places.begin(), change.places.end(), [&](const Change::Place &place)
            { return regions_.are_apart(address, size, place.address, place.size, ranges); }))
        return nullptr;
    if (change.has_everything_else)
    {
        // A pointer of somebody else could lead there after all.
        // The rules would find that both are the same.
        const auto load = [&](Term from)
        { return terms_.keep(Op::load, size * 8, {from, address}); };
        const std::optional<Location> location = regions_.locate(address, size, ranges);
        regions_.assume(Assumption::Kind::kept, location ? location->object : nullptr, memory,
                        {terms_.keep(Op::equal, 1, {load(memory), load(change.before)}),
                         ranges ? ranges->place() : Ranges::everywhere});
    }
    return change.before;
}

Term Changes::load(Term memory, Term address, uint32_t bits, Ranges &ranges)
{
    const uint32_t size = bits / 8;
    std::unordered_map<Term, Term> known;
    const std::function<Term(Term, uint32_t)> find = [&](Term start, uint32_t depth) -> Term
    {
        if (const auto found = known.find(start); found != known.end())
            return found->second;
        Term at = start;
        for (;;)
        {
            Term older = nullptr;
            if (at->op == Op::store &&
                regions_.are_apart(address, size, at->of[1], at->of[2]->bits / 8u, &ranges))
                older = at->of[0];
            else if (at->op == Op::memory)
                older = find_older(at, address, size, &ranges);
            if (!older)
                break;
            at = older;
        }
        const Term value = at->op == Op::choose && depth < most_depth
                               ? choose_loaded(terms_, at, address, find(at->of[1], depth + 1),
                                               find(at->of[2], depth + 1))
                               : terms_.load(at, address, bits);
        known[start] = value;
        return value;
    };
    return find(memory, 0);
}
} // namespace chernobog::symbolic

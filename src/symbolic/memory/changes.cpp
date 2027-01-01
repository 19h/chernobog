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

Changes::End Changes::follow(Term memory, Term address, uint32_t size)
{
    const auto find_end = [&](Term at) { return ends_.find({at, address, size}); };
    if (const auto found = find_end(memory); found != ends_.end())
        return found->second;
    // Both sides of a choice come before it.
    std::vector<Term> open{memory};
    while (!open.empty())
    {
        const Term start = open.back();
        if (find_end(start) != ends_.end())
        {
            open.pop_back();
            continue;
        }
        End end{start, false};
        for (;;)
        {
            const Term at = end.memory;
            if (const auto found = find_end(at); found != ends_.end())
            {
                end = found->second;
                break;
            }
            const auto compare = [&](Term place, uint32_t other)
            { return regions_.compare(address, size, place, other); };
            if (at->op == Op::store)
            {
                const Regions::Distance distance = compare(at->of[1], at->of[2]->bits / 8u);
                end.is_final = distance == Regions::Distance::together;
                if (distance != Regions::Distance::apart)
                    break;
                end.memory = at->of[0];
            }
            else if (at->op == Op::memory)
            {
                const Change *const change = this->find(at);
                end.is_final = !change;
                if (!change || change->has_everything_else ||
                    !std::all_of(
                        change->places.begin(), change->places.end(), [&](const Change::Place &each)
                        { return compare(each.address, each.size) == Regions::Distance::apart; }))
                    break;
                end.memory = change->before;
            }
            else
                break;
        }
        if (end.memory->op == Op::choose && end.memory != start &&
            find_end(end.memory) == ends_.end())
        {
            open.push_back(end.memory);
            continue;
        }
        if (end.memory == start && start->op == Op::choose)
        {
            const auto yes = find_end(start->of[1]), no = find_end(start->of[2]);
            if (yes == ends_.end() || no == ends_.end())
            {
                open.push_back(start->of[1]);
                open.push_back(start->of[2]);
                continue;
            }
            // What the ways have stored is somewhere else.
            if (yes->second.memory == no->second.memory)
                end = yes->second;
            else
                end.is_final = yes->second.is_final && no->second.is_final;
        }
        ends_[{start, address, size}] = end;
        open.pop_back();
    }
    return find_end(memory)->second;
}

Term Changes::load(Term memory, Term address, uint32_t bits, Ranges &ranges)
{
    const uint32_t size = bits / 8;
    std::unordered_map<Term, Term> known;
    const std::function<Term(Term, uint32_t)> find = [&](Term start, uint32_t depth) -> Term
    {
        if (const auto found = known.find(start); found != known.end())
            return found->second;
        End end;
        for (Term older = start; older;)
        {
            end = follow(older, address, size);
            const Term at = end.memory;
            older = nullptr;
            if (end.is_final)
                break;
            if (at->op == Op::store &&
                regions_.are_apart(address, size, at->of[1], at->of[2]->bits / 8u, &ranges))
                older = at->of[0];
            else if (at->op == Op::memory)
                older = find_older(at, address, size, &ranges);
        }
        const Term at = end.memory;
        Term value = nullptr;
        if (at->op == Op::choose && depth < most_depth && !end.is_final)
        {
            // One after the other, because both can add assumptions.
            const Term yes = find(at->of[1], depth + 1);
            value = choose_loaded(terms_, at, address, yes, find(at->of[2], depth + 1));
        }
        else
            value = terms_.load(at, address, bits);
        known[start] = value;
        return value;
    };
    return find(memory, 0);
}

bool Changes::has(Term memory, Term address, Term value, Ranges &ranges)
{
    if (value->op != Op::load || value->of[1] != address)
        return load(memory, address, value->bits, ranges) == value;
    // The value is what a state of memory has at this address. It is still there when every way
    // back leads to that state.
    const Term wanted = value->of[0];
    const uint32_t size = value->bits / 8u;
    std::vector<Term> open{memory};
    std::unordered_set<Term> seen;
    while (!open.empty())
    {
        Term at = open.back();
        open.pop_back();
        while (at && at != wanted)
        {
            const End end = follow(at, address, size);
            at = end.memory;
            if (at == wanted)
                break;
            if (end.is_final)
            {
                if (terms_.load(at, address, value->bits) != value)
                    return false;
                break;
            }
            // A state is newer than those that it was made of.
            if (at->number < wanted->number)
                return false;
            if (at->op == Op::choose)
            {
                if (seen.insert(at).second)
                    open.insert(open.end(), {at->of[1], at->of[2]});
                break;
            }
            at = at->op == Op::memory ? find_older(at, address, size, &ranges)
                 : regions_.are_apart(address, size, at->of[1], at->of[2]->bits / 8u, &ranges)
                     ? at->of[0]
                     : nullptr;
            if (!at)
                return false;
        }
    }
    return true;
}
} // namespace chernobog::symbolic

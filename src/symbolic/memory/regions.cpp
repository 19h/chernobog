#include "regions.hpp"
#include <algorithm>
#include <stdexcept>

namespace chernobog::symbolic
{
namespace
{
constexpr uint32_t most_objects = 63;
// How many stores `origins_of` looks at for a load. It takes the values of all others.
constexpr size_t most_stores = 64;
// Answers for the conditions of one place in the function.
constexpr size_t most_kept = 20000;

// How many of the lowest bits a mask such as 0xfffffff0 clears, or 0 for others.
uint32_t count_cleared(uint64_t mask, uint32_t bits)
{
    const uint64_t cleared = ~mask & mask_of(bits);
    if (cleared == 0 || (cleared & (cleared + 1)) != 0 || cleared == mask_of(bits))
        return 0;
    uint32_t count = 0;
    while (((cleared >> count) & 1) != 0)
        ++count;
    return count;
}
} // namespace

const char *name_of(Assumption::Kind kind)
{
    switch (kind)
    {
    case Assumption::Kind::outside:
        return "outside";
    case Assumption::Kind::inside:
        return "inside";
    case Assumption::Kind::registers:
        return "registers";
    default:
        return "kept";
    }
}

Term make_apart(Terms &t, Term a, uint32_t size_a, Term b, uint32_t size_b)
{
    const Term forward = t.subtract(a, b), back = t.subtract(b, a);
    return t.bit_and(t.bit_not(t.below(forward, t.number(a->bits, size_b))),
                     t.bit_not(t.below(back, t.number(a->bits, size_a))));
}

Regions::Regions(Terms &terms) : terms_(terms)
{
    terms_.are_apart = [this](Term a, uint32_t size_a, Term b, uint32_t size_b)
    { return are_apart(a, size_a, b, size_b); };
}

Regions::~Regions() { terms_.are_apart = nullptr; }

void Regions::add_object(Term address, uint64_t before, uint64_t after)
{
    objects_.push_back({address, before, after});
    origins_[address] = bit_of(address);
}

const Regions::Object &Regions::object_at(Term address) const
{
    return *std::find_if(objects_.begin(), objects_.end(),
                         [&](const Object &each) { return each.address == address; });
}

Regions::Origins Regions::bit_of(Term object) const
{
    for (size_t at = 0; at < objects_.size(); ++at)
        if (objects_[at].address == object)
            return Origins(1) << std::min<size_t>(at, most_objects);
    return 0;
}

void Regions::add_origin(Term input, const std::set<Term, IsOlder> &objects)
{
    Origins added = 0;
    for (Term object : objects)
        added |= bit_of(object);
    const auto [found, is_new] = origins_.emplace(input, added);
    // Other answers would depend on the old ones.
    if (!is_new && (added & ~found->second) != 0)
        throw std::logic_error("the origin of an input comes too late");
}

std::set<Term, IsOlder> Regions::list_objects(Origins origins) const
{
    std::set<Term, IsOlder> found;
    for (const Object &object : objects_)
        if ((origins & bit_of(object.address)) != 0)
            found.insert(object.address);
    return found;
}

Regions::Origins Regions::origins_of(Term term)
{
    if (const auto found = origins_.find(term); found != origins_.end())
        return found->second;
    // Only those below that are not known yet. The operands of each one come first.
    std::vector<Term> open{term};
    while (!open.empty())
    {
        const Term next = open.back();
        const size_t before = open.size();
        if (origins_.count(next) == 0)
            for (Term operand : next->of)
                if (origins_.count(operand) == 0)
                    open.push_back(operand);
        if (open.size() != before)
            continue;
        open.pop_back();
        if (origins_.count(next) == 0)
        {
            const Origins found = find(next);
            origins_[next] = found;
        }
    }
    return origins_.at(term);
}

// The operands are known.
Regions::Origins Regions::find(Term term)
{
    Origins all = 0;
    switch (term->op)
    {
    case Op::equal:
    case Op::below:
    case Op::less:
        // One bit has no address.
        return 0;
    case Op::store:
        return origins_.at(term->of[0]) | origins_.at(term->of[2]);
    case Op::choose:
        return origins_.at(term->of[1]) | origins_.at(term->of[2]);
    case Op::load:
    {
        const Term address = term->of[1];
        Term memory = term->of[0];
        // Most loads find nothing, and need no closer look.
        if (origins_.at(memory) == 0)
            return 0;
        for (size_t count = 0; memory->op == Op::store && count < most_stores; ++count)
        {
            const Term place = memory->of[1], value = memory->of[2];
            const Origins stored = origins_.at(value);
            if ((stored & ~all) != 0 &&
                !are_apart(address, term->bits / 8u, place, value->bits / 8u))
                all |= stored;
            memory = memory->of[0];
        }
        return all | origins_.at(memory);
    }
    default:
        for (Term operand : term->of)
            all |= origins_.at(operand);
        return all;
    }
}

// Masks that round an address down become differences, so that its origin is a summand.
const Sum &Regions::split(Term address)
{
    const auto found = parts_.find(address);
    return found != parts_.end() ? found->second
                                 : parts_.emplace(address, find_parts(address)).first->second;
}

Sum Regions::find_parts(Term address) const
{
    const uint32_t bits = address->bits;
    Sum sum(bits);
    sum.add(terms_, address);
    for (bool goes_on = true; goes_on;)
    {
        goes_on = false;
        for (const auto &[term, factor] : sum.factors)
        {
            if (factor.is_zero() || term->op != Op::bit_and || term->of.size() != 2 ||
                term->of[1]->op != Op::number)
                continue;
            const uint32_t cleared = count_cleared(term->of[1]->value, bits);
            if (cleared == 0)
                continue;
            const Term whole = term->of[0];
            const Number times = factor;
            sum.factors.erase(term);
            sum.add(terms_, whole, times);
            sum.add(terms_, terms_.resize(terms_.extract(whole, 0, cleared), bits), negate(times));
            goes_on = true;
            break;
        }
    }
    return sum;
}

std::optional<Location> Regions::locate(Term address, uint32_t size, Ranges *ranges)
{
    const uint32_t bits = address->bits;
    if (bits > 64)
        return std::nullopt;
    const Sum &parts = split(address);
    const uint64_t mask = mask_of(bits);
    for (const Object &object : objects_)
    {
        const auto found = parts.factors.find(object.address);
        if (found == parts.factors.end() || found->second != Number(bits, 1))
            continue;
        Sum sum = parts;
        sum.factors.erase(object.address);
        Location location;
        location.object = object.address;
        location.distance = (ranges ? *ranges : ranges_).range_of(sum);
        // Counted from the start of the object.
        const Range range = add(location.distance, Range::one(bits, object.before));
        const uint64_t end = object.before + object.after;
        location.is_inside = size <= end && range.is_within(0, end - size);
        location.is_outside = range.is_within(end, (0 - uint64_t(size)) & mask);
        return location;
    }
    return std::nullopt;
}

PlacePair Regions::sort(Term a, uint32_t size_a, Term b, uint32_t size_b)
{
    return IsOlder()(b, a) ? PlacePair{b, a, size_b, size_a} : PlacePair{a, b, size_a, size_b};
}

Sum Regions::subtract_places(Term a, Term b)
{
    Sum distance = split(a);
    const Sum &other = split(b);
    for (const auto &[term, factor] : other.factors)
        distance.add(terms_, term, negate(factor));
    distance.constant = subtract(distance.constant, other.constant);
    return distance;
}

Regions::Distance Regions::compare(Term a, uint32_t size_a, Term b, uint32_t size_b)
{
    const uint32_t bits = a->bits;
    if (bits > 64 || bits != b->bits || size_a == 0 || size_b == 0)
        return Distance::open;
    const PlacePair places = sort(a, size_a, b, size_b);
    if (const auto found = distances_.find(places); found != distances_.end())
        return found->second;
    const Range range = ranges_.range_of(subtract_places(places.a, places.b));
    // It leaves room for both.
    const bool are_apart =
        range.is_within(places.size_b, (0 - uint64_t(places.size_a)) & mask_of(bits));
    return distances_[places] = are_apart           ? Distance::apart
                                : range.length == 0 ? Distance::together
                                                    : Distance::open;
}

bool Regions::are_apart(Term a, uint32_t size_a, Term b, uint32_t size_b, Ranges *ranges)
{
    const Distance distance = compare(a, size_a, b, size_b);
    if (distance != Distance::open)
        return distance == Distance::apart;
    const PlacePair places = sort(a, size_a, b, size_b);
    Ranges &used = ranges ? *ranges : ranges_;
    if (ranges && used.are_apart.size() >= most_kept)
        used.are_apart.clear();
    // While this one is open, the answer is the careful one.
    const auto [found, is_new] = used.are_apart.try_emplace(places, false);
    if (!is_new)
        return found->second;
    const bool answer = decide(places.a, places.size_a, places.b, places.size_b, used);
    used.are_apart[places] = answer;
    return answer;
}

bool Regions::decide(Term a, uint32_t size_a, Term b, uint32_t size_b, Ranges &ranges)
{
    const uint32_t bits = a->bits;
    if (bits > 64 || bits != b->bits || size_a == 0 || size_b == 0)
        return false;
    // The distance is in a range that leaves room for both.
    if (&ranges != &ranges_ && ranges.range_of(subtract_places(a, b))
                                   .is_within(size_b, (0 - uint64_t(size_a)) & mask_of(bits)))
        return true;

    const std::optional<Location> first = locate(a, size_a, &ranges);
    const std::optional<Location> second = locate(b, size_b, &ranges);
    if ((!first && !second) || (first && second && first->object == second->object) ||
        (first && first->is_outside) || (second && second->is_outside))
        return false;
    // Each object is apart from everything with another origin.
    const auto is_separate = [&](const std::optional<Location> &location, Term pointer)
    { return location && (origins_of(pointer) & bit_of(location->object)) == 0; };
    const bool is_first = is_separate(first, b), is_second = is_separate(second, a);
    if (!is_first && !is_second)
        return false;
    const Assumption::Condition condition{make_apart(terms_, a, size_a, b, size_b), ranges.place()};
    const auto use = [&](const Location &location, Term own, Term pointer)
    {
        assume(Assumption::Kind::outside, location.object, pointer, condition);
        if (!location.is_inside)
            assume(Assumption::Kind::inside, location.object, own, condition);
    };
    if (is_first && (first->is_inside || !is_second || !second->is_inside))
        use(*first, a, b);
    else
        use(*second, b, a);
    return true;
}

bool Regions::is_private(Term address, uint32_t size, Ranges *ranges)
{
    const std::optional<Location> location = locate(address, size, ranges);
    if (!location || location->is_outside)
        return false;
    if (!location->is_inside)
        assume(Assumption::Kind::inside, location->object, address,
               {make_inside(address, size, object_at(location->object)),
                ranges ? ranges->place() : Ranges::everywhere});
    return true;
}

Term Regions::make_inside(Term address, uint32_t size, const Object &object)
{
    // Above the address of the frame is what the caller has put there, and no array.
    const uint64_t end = object.before != 0 ? object.before : object.after;
    const Term start = terms_.subtract(object.address, terms_.number(address->bits, object.before));
    return terms_.below(terms_.subtract(address, start),
                        terms_.number(address->bits, end - size + 1));
}

void Regions::assume(Assumption::Kind kind, Term object, Term pointer,
                     Assumption::Condition condition)
{
    // The number does not matter.
    if (pointer->bits != 0)
    {
        Sum sum(pointer->bits);
        sum.add(terms_, pointer);
        if (std::any_of(sum.factors.begin(), sum.factors.end(),
                        [](const auto &each) { return !each.second.is_zero(); }))
            sum.constant = Number(pointer->bits);
        pointer = sum.build(terms_);
    }
    auto found = std::find_if(
        assumptions_.begin(), assumptions_.end(), [&](const Assumption &each)
        { return each.kind == kind && each.object == object && each.pointer == pointer; });
    if (found == assumptions_.end())
        found = assumptions_.insert(found, {kind, object, pointer, {}});
    if (std::none_of(found->conditions.begin(), found->conditions.end(),
                     [&](const Assumption::Condition &each)
                     {
                         return each.term == condition.term &&
                                (each.place == condition.place || each.place == Ranges::everywhere);
                     }))
        found->conditions.push_back(condition);
}
} // namespace chernobog::symbolic

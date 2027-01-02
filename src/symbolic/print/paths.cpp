#include "paths.hpp"
#include "symbolic/terms/rules.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
namespace
{
// Pointers that are loaded through other pointers.
constexpr uint32_t most_depth = 60;
// Types go from one variable to the next, once in each round.
constexpr size_t most_rounds = 8;

int64_t signed_of(const Number &value)
{
    return value.bits() == 32 ? int64_t(int32_t(uint32_t(value.low()))) : int64_t(value.low());
}
} // namespace

Paths::Paths(Outline &outline, const Signature &signature, const Names &names)
    : outline_(outline), t_(*outline.terms), names_(names), bits_(outline.stack->bits)
{
    if (!names.types.empty())
        find_variables(signature);
}

void Paths::find_variables(const Signature &signature)
{
    const auto set = [&](Term to, uint32_t target)
    { return target != Type::none && to->bits == bits_ && variables_.emplace(to, target).second; };
    for (const Outline::Variable &variable : outline_.variables)
        if (variable.kind == Outline::Variable::Kind::parameter)
            for (const Signature::Parameter &each : signature.parameters)
                if (is_same(each, variable))
                    set(variable.term, names_.target_of(each.type));
    bool is_changed = true;
    for (size_t round = 0; round < most_rounds && is_changed; ++round)
    {
        is_changed = false;
        targets_.clear();
        for (const Outline::Node &node : outline_.nodes)
        {
            for (const Outline::Statement &statement : node.statements)
            {
                if (statement.to.empty() || variables_.count(statement.to[0]) != 0)
                    continue;
                if (statement.kind == Outline::Statement::Kind::assign)
                    is_changed |= set(statement.to[0], find_target(statement.value));
                else if (statement.target && statement.target->op == Op::address)
                    if (const auto found = names_.find(statement.target->value))
                        if (const Type *const type = names_.find_type(found->item->type);
                            type && type->kind == Type::Kind::function)
                            is_changed |= set(statement.to[0], names_.target_of(type->of));
            }
            for (const Outline::Way &way : node.ways)
                for (const Outline::Given &each : way.values)
                    if (variables_.count(each.to) == 0)
                        is_changed |= set(each.to, find_target(each.value));
        }
    }
    targets_.clear();
}

uint32_t Paths::find_target(Term value)
{
    if (names_.types.empty() || value->bits != bits_ || depth_ > most_depth)
        return Type::none;
    if (const auto found = targets_.find(value); found != targets_.end())
        return found->second;
    ++depth_;
    const uint32_t target = calculate_target(value);
    --depth_;
    targets_[value] = target;
    return target;
}

uint32_t Paths::calculate_target(Term value)
{
    switch (value->op)
    {
    case Op::input:
        if (const auto found = variables_.find(value); found != variables_.end())
            return found->second;
        if (value != outline_.stack)
            return Type::none;
        [[fallthrough]];
    case Op::add:
    case Op::address:
        if (const std::optional<Path> path = find(value, 0))
            return names_.enter_arrays(path->type);
        return Type::none;
    case Op::load:
        if (const std::optional<Path> path = find(value->of[1], bits_ / 8))
            return names_.target_of(path->type);
        return Type::none;
    case Op::choose:
    {
        const uint32_t target = find_target(value->of[1]);
        return target != Type::none ? target : find_target(value->of[2]);
    }
    default:
        return Type::none;
    }
}

std::optional<Path> Paths::find(Term address, uint64_t size)
{
    if (address->bits != bits_)
        return std::nullopt;
    const Number one(bits_, 1);
    Sum sum(bits_);
    sum.add(t_, address);
    const Term program = t_.address(bits_, 0);
    const int64_t constant = signed_of(sum.constant);
    std::vector<Part> parts;
    for (const auto &[term, factor] : sum.factors)
        parts.push_back({term, signed_of(factor)});
    const auto without = [&](size_t at)
    {
        std::vector<Part> rest = parts;
        rest.erase(rest.begin() + ptrdiff_t(at));
        return rest;
    };
    for (size_t at = 0; at < parts.size(); ++at)
    {
        const bool is_program = parts[at].term == program;
        if (parts[at].factor != 1 || (!is_program && parts[at].term != outline_.stack))
            continue;
        const std::vector<Part> rest = without(at);
        // The code can have the address before or behind an array when an index begins with
        // another number than 0.
        std::vector<int64_t> places{constant};
        for (const Part &part : rest)
            for (int64_t each : {part.factor, -part.factor})
                places.push_back(constant + each);
        for (int64_t place : places)
        {
            const auto found = is_program ? names_.find(uint64_t(place) & mask_of(bits_))
                                          : names_.find_slot(place);
            if (!found)
                continue;
            if (std::optional<Path> path =
                    find_in_item(found, int64_t(found->distance) + constant - place, rest, size))
            {
                if (is_program)
                    path->address = (uint64_t(place) - found->distance) & mask_of(bits_);
                return path;
            }
        }
        return std::nullopt;
    }
    // The address itself has no shorter form.
    if (size == 0 && parts.size() < 2 && constant == 0)
        return std::nullopt;
    for (size_t at = 0; at < parts.size(); ++at)
    {
        if (parts[at].factor != 1)
            continue;
        const uint32_t type = find_target(parts[at].term);
        const Type *const target = names_.find_type(type);
        // `a1 + 4` is as good as `&a1[4]` when there are only bytes.
        if (!target || (size == 0 && target->size == 1))
            continue;
        Path path;
        path.base = parts[at].term;
        if (enter(type, 0, constant, without(at), size, path))
            return path;
    }
    return std::nullopt;
}

std::optional<Path> Paths::find_in_item(const std::optional<Names::Found> &found, int64_t distance,
                                        const std::vector<Part> &parts, uint64_t size)
{
    Path path;
    path.item = found->item;
    const bool is_whole = distance == 0 && parts.empty();
    if (is_whole && size == 0)
    {
        path.type = found->item->type;
        return path;
    }
    if (walk(found->item->type, distance, parts, size, path))
        return path;
    path.steps.clear();
    if (!is_whole || size != found->item->size)
        return std::nullopt;
    path.type = found->item->type;
    return path;
}

bool Paths::walk(uint32_t type, int64_t distance, const std::vector<Part> &parts, uint64_t size,
                 Path &path)
{
    const Type *const here = names_.find_type(type);
    if (!here)
        return false;
    if (distance == 0 && parts.empty() &&
        (size == 0 ? !path.steps.empty()
                   : here->size == size &&
                         (here->kind == Type::Kind::value || here->kind == Type::Kind::pointer)))
    {
        path.type = type;
        return true;
    }
    const size_t count = path.steps.size();
    if (here->kind == Type::Kind::array)
    {
        const Type *const element = names_.find_type(here->of);
        if (element && element->size != 0 &&
            enter(here->of, std::max<uint64_t>(here->size / element->size, here->size != 0),
                  distance, parts, size, path))
            return true;
    }
    else if (here->kind == Type::Kind::structure)
        for (const Type::Field &field : here->fields)
        {
            const Type *const part = names_.find_type(field.type);
            const int64_t rest = distance - int64_t(field.distance);
            if (!part || rest < 0 || (part->size != 0 && uint64_t(rest) >= part->size))
                continue;
            path.steps.push_back({&field, nullptr});
            if (walk(field.type, rest, parts, size, path))
                return true;
            path.steps.resize(count);
        }
    path.steps.resize(count);
    return false;
}

bool Paths::enter(uint32_t type, uint64_t count, int64_t distance, const std::vector<Part> &parts,
                  uint64_t size, Path &path)
{
    const Type *const element = names_.find_type(type);
    if (!element || element->size == 0 || element->size > uint64_t(1) << 32)
        return false;
    const int64_t width = int64_t(element->size);
    int64_t number = distance / width, rest = distance % width;
    if (rest < 0)
    {
        rest += width;
        --number;
    }
    std::vector<Part> others;
    Sum index(bits_);
    for (const Part &part : parts)
        if (part.factor % width == 0)
            index.add(t_, part.term, Number(bits_, uint64_t(part.factor / width)));
        else
            others.push_back(part);
    // Without an index that changes, the element has to be there.
    if (index.factors.empty() && (number < 0 || (count != 0 && uint64_t(number) >= count)))
        return false;
    index.constant = add(index.constant, Number(bits_, uint64_t(number)));
    path.steps.push_back({nullptr, index.build(t_)});
    return walk(type, rest, others, size, path);
}
} // namespace chernobog::symbolic

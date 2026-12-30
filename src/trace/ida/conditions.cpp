#include "conditions.hpp"
#include "instructions.hpp"
#include "../../common/warn_off.h"
#include <bytes.hpp>
#include "../../common/warn_on.h"
#include <algorithm>

namespace chernobog::trace::ida
{
namespace
{
// How many instructions a path can have.
constexpr size_t longest_path = 256;

// How many comparisons a condition has at least. Zero when it has parts that
// are no conditions of the statement.
size_t count_parts(const cexpr_t &condition)
{
    switch (condition.op)
    {
    case cot_land:
    case cot_lor:
    {
        const size_t left = count_parts(*condition.x), right = count_parts(*condition.y);
        return left && right ? left + right : 0;
    }
    case cot_lnot:
    case cot_cast:
        return count_parts(*condition.x);
    case cot_comma:
        return has_decision(*condition.x) ? 0 : count_parts(*condition.y);
    default:
        return has_decision(condition) ? 0 : 1;
    }
}

const cexpr_t *find_condition(const cinsn_t &statement)
{
    switch (statement.op)
    {
    case cit_if:
        return &statement.cif->expr;
    case cit_while:
        return &statement.cwhile->expr;
    case cit_do:
        return &statement.cdo->expr;
    case cit_for:
        // Their jumps would look like those of the condition.
        if (has_decision(statement.cfor->init) || has_decision(statement.cfor->step))
            return nullptr;
        return &statement.cfor->expr;
    default:
        return nullptr;
    }
}

bool repeats(ctype_t type) { return type == cit_while || type == cit_do || type == cit_for; }

const cinsn_t *body_of(const cinsn_t &loop)
{
    return loop.op == cit_while ? loop.cwhile->body
           : loop.op == cit_do  ? loop.cdo->body
                                : loop.cfor->body;
}

// Whether a jump leads to another one of the same condition before anything is
// decided.
template <typename Exits> bool leads_to(const Exits &exits, ea_t from, ea_t to)
{
    std::vector<ea_t> reached = {from};
    for (size_t at = 0; at < reached.size(); ++at)
        for (const auto &exit : exits)
        {
            if (exit.jump != reached[at] || !exit.path.is_undecided())
                continue;
            if (exit.path.jump == to)
                return true;
            if (std::find(reached.begin(), reached.end(), exit.path.jump) == reached.end())
                reached.push_back(exit.path.jump);
        }
    return false;
}
} // namespace

bool has_decision(const cexpr_t &expression)
{
    if (expression.op == cot_empty)
        return false;
    constexpr ctype_t decisions[] = {cot_tern, cot_land, cot_lor};
    return std::any_of(std::begin(decisions), std::end(decisions), [&](ctype_t type)
                       { return expression.op == type || expression.contains_operator(type); });
}

struct ConditionReader::Collector : public ctree_visitor_t
{
    std::vector<Node> nodes;
    // Positions of the statements around the current one.
    std::vector<size_t> around;

    Collector() : ctree_visitor_t(CV_INSNS | CV_POST) {}

    int idaapi visit_insn(cinsn_t *statement) override
    {
        const size_t parent = around.empty() ? 0 : around.back();
        around.push_back(nodes.size());
        nodes.push_back({statement, 0, parent, false});
        return 0;
    }
    int idaapi leave_insn(cinsn_t *) override
    {
        nodes[around.back()].end = nodes.size();
        around.pop_back();
        return 0;
    }
};

ConditionReader::ConditionReader(cfunc_t &function, const StatementRanges &ranges) : ranges_(ranges)
{
    Collector collector;
    collector.apply_to(&function.body, nullptr);
    nodes_ = std::move(collector.nodes);
    for (size_t number = 0; number < nodes_.size(); ++number)
    {
        Node &node = nodes_[number];
        numbers_[node.statement] = number;
        const std::vector<AddressRange> *code = ranges.find(node.statement);
        if (code == nullptr || ranges.is_copy(node.statement))
            continue;
        node.has_code = true;
        for (const AddressRange &range : *code)
            for (ea_t address = ea_t(range.first); address <= range.last;
                 address = get_item_end(address))
                owners_[address].push_back(number);
    }
}

ConditionReader::Region ConditionReader::region_of(const cinsn_t *statement) const
{
    const auto found = numbers_.find(statement);
    if (found == numbers_.end())
        return {};
    return {found->second, nodes_[found->second].end};
}

ConditionReader::Branch ConditionReader::make_branch(const Region &region) const
{
    const auto begin = nodes_.begin() + ptrdiff_t(region.begin);
    const auto end = nodes_.begin() + ptrdiff_t(region.end);
    const auto label =
        std::find_if(begin, end, [](const Node &node) { return node.statement->label_num != -1; });
    return {region, size_t(label - nodes_.begin()),
            std::any_of(begin, end, [](const Node &node) { return node.has_code; })};
}

bool ConditionReader::can_go_to(const Region &from, int label) const
{
    return label != -1 &&
           std::any_of(nodes_.begin() + ptrdiff_t(from.begin), nodes_.begin() + ptrdiff_t(from.end),
                       [&](const Node &node)
                       {
                           return node.statement->op == cit_goto &&
                                  node.statement->cgoto->label_num == label;
                       });
}

ConditionReader::Branch ConditionReader::find_continuation(size_t node) const
{
    // Statements up to the first label. The first one can have one.
    const auto collect = [&](size_t begin, size_t end)
    {
        Branch branch = make_branch({begin + 1, end});
        branch.all = {begin, branch.label};
        branch.has_code = make_branch(branch.all).has_code;
        return branch;
    };
    for (size_t inside = node; inside; inside = nodes_[inside].parent)
    {
        const size_t parent = nodes_[inside].parent;
        const ctype_t type = nodes_[parent].statement->op;
        if (type == cit_block)
        {
            if (nodes_[inside].end < nodes_[parent].end)
                return collect(nodes_[inside].end, nodes_[parent].end);
        }
        else if (repeats(type))
        {
            // The condition, or the start of a loop that has none.
            if (nodes_[parent].has_code)
                return collect(parent, parent + 1);
            size_t last = node;
            const size_t body = region_of(body_of(*nodes_[parent].statement)).begin;
            while (last && nodes_[last].parent != body)
                last = nodes_[last].parent;
            return last > body + 1 ? collect(body + 1, last) : Branch{};
        }
        else if (type != cit_if)
            break;
    }
    return {};
}

std::optional<ConditionReader::Branches>
ConditionReader::find_branches(const cinsn_t &statement) const
{
    Branches branches;
    branches.node = numbers_.at(&statement);
    if (statement.op != cit_if)
    {
        branches.when_true = make_branch(region_of(body_of(statement)));
        return branches;
    }
    const cinsn_t *when_true = statement.cif->ithen, *when_false = statement.cif->ielse;
    branches.when_true = make_branch(region_of(when_true));
    if (when_false != nullptr)
        branches.when_false = make_branch(region_of(when_false));
    else if (when_true != nullptr && !when_true->is_ordinary_flow())
    {
        // What follows only runs when the condition is false.
        const Branch next = find_continuation(branches.node);
        if (next.all.end &&
            !can_go_to(branches.when_true.all, nodes_[next.all.begin].statement->label_num))
            branches.when_false = next;
    }
    if (!branches.when_true.has_code && !branches.when_false.has_code)
        return std::nullopt;
    return branches;
}

void ConditionReader::look_at(ea_t address, const Branches &branches, Path &path) const
{
    const auto found = owners_.find(address);
    if (found == owners_.end() || path.result)
        return;
    const std::vector<size_t> &owners = found->second;
    const auto are_in = [&](size_t begin, size_t end)
    {
        return std::all_of(owners.begin(), owners.end(),
                           [&](size_t owner) { return owner >= begin && owner < end; });
    };
    for (const bool result : {true, false})
    {
        const Branch &branch = result ? branches.when_true : branches.when_false;
        if (!are_in(branch.all.begin, branch.all.end))
            continue;
        // Other code can have jumped to the label.
        if (path.is_foreign && !are_in(branch.all.begin, branch.label))
            path.is_unclear = true;
        else if (!path.is_unclear)
            path.result = result;
        return;
    }
    path.is_foreign |= std::find(owners.begin(), owners.end(), branches.node) == owners.end();
}

ConditionReader::Path ConditionReader::follow(ea_t address, const Branches &branches,
                                              const std::vector<ea_t> &jumps) const
{
    Path path;
    for (size_t step = 0; step < longest_path; ++step)
    {
        if (std::find(jumps.begin(), jumps.end(), address) != jumps.end())
        {
            path.jump = address;
            return path;
        }
        look_at(address, branches, path);
        const std::optional<insn_t> instruction = decode(address);
        const std::optional<ea_t> next =
            instruction ? find_successor(*instruction) : std::optional<ea_t>();
        if (!next)
            return path;
        // A jump of a loop around it need not belong to a statement.
        path.is_foreign |= !owners_.count(address) && *next != address + instruction->size;
        address = *next;
    }
    path.is_unclear |= !path.result;
    return path;
}

std::vector<ConditionReader::Exit> ConditionReader::find_exits(const Branches &branches,
                                                               size_t parts) const
{
    std::vector<ConditionalJump> jumps;
    for (const AddressRange &range : *ranges_.find(nodes_[branches.node].statement))
        for (ea_t address = ea_t(range.first); address <= range.last;
             address = get_item_end(address))
        {
            const std::optional<insn_t> instruction = decode(address);
            if (!instruction)
                continue;
            if (const std::optional<ConditionalJump> jump = read_conditional_jump(*instruction))
                jumps.push_back(*jump);
            else if (is_predicated(*instruction))
                return {};
        }
    if (jumps.size() < parts)
        return {};
    std::vector<ea_t> addresses;
    for (const ConditionalJump &jump : jumps)
        addresses.push_back(jump.address);
    std::vector<Exit> exits;
    for (const ConditionalJump &jump : jumps)
        for (const ea_t target : {jump.target, jump.next})
            exits.push_back({jump.address, target, follow(target, branches, addresses)});
    return exits;
}

bool ConditionReader::decide_one(std::vector<Exit> &exits, const Branches &branches)
{
    std::optional<bool> &first = exits[0].path.result, &second = exits[1].path.result;
    if (!first && !second)
    {
        // A loop without code runs its condition again.
        if (branches.when_true.has_code || branches.when_false.has_code ||
            exits[0].path.is_undecided() == exits[1].path.is_undecided())
            return false;
        first = exits[0].path.is_undecided();
    }
    // One of both goes to each branch.
    if (!first)
        first = !*second;
    else if (!second)
        second = !*first;
    return *first != *second;
}

bool ConditionReader::decide_several(std::vector<Exit> &exits, const Branches &branches)
{
    const auto has_result = [&](bool result)
    {
        return std::any_of(exits.begin(), exits.end(),
                           [&](const Exit &exit) { return exit.path.result == result; });
    };
    const bool is_ever_true = has_result(true), is_ever_false = has_result(false);
    for (Exit &exit : exits)
    {
        Path &path = exit.path;
        if (path.is_undecided())
            continue;
        // When it leads to an earlier jump, this is a loop. Otherwise its code
        // was only moved in front of the next part of the condition.
        if (path.is_unclear || (path.jump != BADADDR && path.jump != exit.jump &&
                                !leads_to(exits, path.jump, exit.jump)))
            return false;
        if (path.result)
            continue;
        // It is not the branch whose code others lead to, so it must be the
        // other one. This needs one that has code, and only one.
        if (is_ever_true == is_ever_false ||
            (is_ever_true ? branches.when_false : branches.when_true).has_code)
            return false;
        path.result = is_ever_false;
    }
    return has_result(true) && has_result(false);
}

std::vector<Site::Way> ConditionReader::read(const cinsn_t &statement) const
{
    const cexpr_t *condition = find_condition(statement);
    if (condition == nullptr || condition->op == cot_empty || condition->op == cot_num ||
        !numbers_.count(&statement) || !nodes_[numbers_.at(&statement)].has_code)
        return {};
    const size_t parts = count_parts(*condition);
    const std::optional<Branches> branches = find_branches(statement);
    if (!parts || !branches)
        return {};
    std::vector<Exit> exits = find_exits(*branches, parts);
    if (exits.empty() ||
        !(exits.size() == 2 ? decide_one(exits, *branches) : decide_several(exits, *branches)))
        return {};
    std::vector<Site::Way> ways;
    for (const Exit &exit : exits)
        if (exit.path.result)
            ways.push_back({uint64_t(exit.jump), uint64_t(exit.target), *exit.path.result});
    return ways;
}
} // namespace chernobog::trace::ida

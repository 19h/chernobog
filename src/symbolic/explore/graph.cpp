#include "graph.hpp"
#include <algorithm>
#include <set>

namespace chernobog::symbolic
{
Graph::Graph(std::vector<std::vector<uint32_t>> next, bool has_cuts) : next_(std::move(next))
{
    before_.resize(next_.size());
    place_.assign(next_.size(), none);
    dominator_.assign(next_.size(), none);
    is_head_.assign(next_.size(), false);
    find_order();
    for (uint32_t node : order_)
        for (uint32_t to : next_[node])
        {
            if (std::find(before_[to].begin(), before_[to].end(), node) == before_[to].end())
                before_[to].push_back(node);
            if (goes_back(node, to))
                is_head_[to] = true;
        }
    find_dominators();
    is_ambiguous_.assign(next_.size(), false);
    if (has_cuts)
    {
        for (size_t at = 1; at < order_.size(); ++at)
            is_ambiguous_[order_[at]] = before_[order_[at]].size() > 1;
        return;
    }
    // Loops that have a way around their start.
    std::vector<bool> is_irregular(next_.size(), false);
    bool has_any = false;
    for (uint32_t node : order_)
        for (uint32_t to : next_[node])
            if (goes_back(node, to) && !dominates(to, node))
                is_irregular[to] = has_any = true;
    if (!has_any)
        return;
    for (size_t at = 1; at < order_.size(); ++at)
    {
        const uint32_t node = order_[at];
        is_ambiguous_[node] = is_irregular[node];
        if (!is_irregular[node])
            visit_between(node,
                          [&](uint32_t each)
                          {
                              is_ambiguous_[node] = is_irregular[each];
                              return !is_irregular[each];
                          });
    }
}

bool Graph::dominates(uint32_t other, uint32_t node) const
{
    // Dominators come earlier in the order.
    while (node != none && place_[node] > place_[other])
        node = dominator_[node];
    return node == other;
}

void Graph::find_order()
{
    if (next_.empty())
        return;
    std::vector<bool> seen(next_.size(), false);
    std::vector<std::pair<uint32_t, size_t>> open{{0, 0}};
    seen[0] = true;
    while (!open.empty())
    {
        const uint32_t node = open.back().first;
        if (open.back().second == next_[node].size())
        {
            order_.push_back(node);
            open.pop_back();
            continue;
        }
        const uint32_t to = next_[node][open.back().second++];
        if (seen[to])
            continue;
        seen[to] = true;
        open.emplace_back(to, 0);
    }
    std::reverse(order_.begin(), order_.end());
    for (uint32_t at = 0; at < order_.size(); ++at)
        place_[order_[at]] = at;
}

void Graph::find_dominators()
{
    if (order_.empty())
        return;
    // As in "A Simple, Fast Dominance Algorithm" by Cooper, Harvey and Kennedy.
    dominator_[order_[0]] = order_[0];
    for (bool has_changed = true; has_changed;)
    {
        has_changed = false;
        for (size_t at = 1; at < order_.size(); ++at)
        {
            const uint32_t node = order_[at];
            uint32_t found = none;
            for (uint32_t from : before_[node])
            {
                if (dominator_[from] == none)
                    continue;
                if (found == none)
                {
                    found = from;
                    continue;
                }
                uint32_t other = from;
                while (found != other)
                {
                    while (place_[found] > place_[other])
                        found = dominator_[found];
                    while (place_[other] > place_[found])
                        other = dominator_[other];
                }
            }
            if (dominator_[node] != found)
            {
                dominator_[node] = found;
                has_changed = true;
            }
        }
    }
    dominator_[order_[0]] = none;
}

std::vector<uint32_t> Graph::list_loop(uint32_t node) const
{
    // Backwards from the edges to it. The start of the loop, or the dominator, is on every way.
    std::vector<bool> seen(next_.size(), false);
    std::vector<uint32_t> found{node}, open;
    seen[node] = true;
    if (is_ambiguous(node))
        seen[dominator_[node]] = true;
    const auto visit = [&](uint32_t from)
    {
        if (!seen[from])
        {
            seen[from] = true;
            open.push_back(from);
        }
    };
    for (uint32_t from : before_[node])
        if (is_ambiguous(node) || goes_back(from, node))
            visit(from);
    while (!open.empty())
    {
        const uint32_t next = open.back();
        open.pop_back();
        found.push_back(next);
        for (uint32_t from : before_[next])
            visit(from);
    }
    return found;
}

template <typename Visit> void Graph::visit_between(uint32_t node, const Visit &visit) const
{
    std::vector<bool> seen(next_.size(), false);
    std::vector<uint32_t> open;
    const uint32_t start = dominator_[node];
    seen[start] = seen[node] = true;
    const auto add = [&](uint32_t from)
    {
        if (!seen[from])
        {
            seen[from] = true;
            open.push_back(from);
        }
    };
    for (uint32_t from : before_[node])
        if (!goes_back(from, node))
            add(from);
    while (!open.empty())
    {
        const uint32_t next = open.back();
        open.pop_back();
        if (!visit(next))
            return;
        for (uint32_t from : before_[next])
            add(from);
    }
}

std::vector<uint32_t> Graph::list_between(uint32_t node) const
{
    std::vector<uint32_t> found;
    visit_between(node,
                  [&](uint32_t each)
                  {
                      found.push_back(each);
                      return true;
                  });
    std::sort(found.begin(), found.end(),
              [&](uint32_t a, uint32_t b) { return place_[a] < place_[b]; });
    return found;
}

std::vector<std::vector<uint32_t>>
Graph::find_meetings(const std::vector<std::vector<uint32_t>> &lists) const
{
    // The dominance frontier of each node: where ways around it meet the ways from it.
    std::vector<std::vector<uint32_t>> frontiers(next_.size());
    for (uint32_t node : order_)
        if (before_[node].size() > 1)
            for (uint32_t from : before_[node])
                for (; from != none && from != dominator_[node]; from = dominator_[from])
                    if (frontiers[from].empty() || frontiers[from].back() != node)
                        frontiers[from].push_back(node);
    std::vector<std::vector<uint32_t>> found(lists.size());
    for (size_t at = 0; at < lists.size(); ++at)
    {
        std::vector<bool> is_found(next_.size(), false);
        std::vector<uint32_t> open = lists[at];
        while (!open.empty())
        {
            const uint32_t node = open.back();
            open.pop_back();
            for (uint32_t each : frontiers[node])
                if (!is_found[each])
                {
                    is_found[each] = true;
                    found[at].push_back(each);
                    open.push_back(each);
                }
        }
    }
    return found;
}

Graph make_graph(const Code &code, bool has_cuts)
{
    std::vector<std::vector<uint32_t>> next;
    for (const Block &block : code.blocks)
    {
        next.emplace_back();
        for (const Block::Target &target : block.targets)
            if (!target.is_impossible)
                next.back().push_back(target.block);
    }
    return Graph(std::move(next), has_cuts);
}

std::vector<std::vector<bool>> find_live_bytes(const Code &code)
{
    const size_t count = code.blocks.size();
    // One bit for each byte.
    using Bytes = std::vector<uint64_t>;
    const Bytes none((code.register_bytes + 63) / 64, 0);
    const auto has = [](const Bytes &bytes, uint64_t at)
    { return ((bytes[at / 64] >> at % 64) & 1) != 0; };
    const auto set = [](Bytes &bytes, uint64_t at) { bytes[at / 64] |= uint64_t(1) << at % 64; };
    std::vector<Bytes> used(count, none), written = used;
    Bytes at_end(none.size(), ~uint64_t(0));
    for (const Register &each : code.registers)
        if (each.is_temporary)
            for (uint32_t at = each.place.offset; at < each.place.end(); ++at)
                at_end[at / 64] &= ~(uint64_t(1) << at % 64);
    std::vector<std::set<uint32_t>> before(count);
    for (uint32_t number = 0; number < count; ++number)
    {
        const Block &block = code.blocks[number];
        const auto write = [&](Place place)
        {
            for (uint32_t at = place.offset; at < place.end(); ++at)
                set(written[number], at);
        };
        for (const Step &step : block.steps)
            if (step.op == Op::read)
            {
                for (uint64_t at = step.value; at < step.value + step.bits / 8u; ++at)
                    if (!has(written[number], at))
                        set(used[number], at);
            }
            else if (step.op == Op::write)
                write({uint32_t(step.value), block.steps[step.of[0]].bits / 8u});
            else if (step.op == Op::call)
            {
                const Call &call = code.calls[size_t(step.value)];
                // The function can read arguments of which the database knows nothing.
                for (const Place &place : list_argument_registers(code, call))
                    for (uint32_t at = place.offset; at < place.end(); ++at)
                        if (!has(written[number], at))
                            set(used[number], at);
                std::for_each(call.results.begin(), call.results.end(), write);
                std::for_each(call.spoiled.begin(), call.spoiled.end(), write);
            }
        for (const Block::Target &target : block.targets)
            if (!target.is_impossible)
                before[target.block].insert(number);
    }
    std::vector<Bytes> live(count, none);
    std::vector<uint32_t> open(count);
    for (uint32_t number = 0; number < count; ++number)
        open[number] = number;
    std::vector<bool> is_open(count, true);
    while (!open.empty())
    {
        const uint32_t number = open.back();
        open.pop_back();
        is_open[number] = false;
        const Block &block = code.blocks[number];
        Bytes now = none;
        if ((block.end == Block::End::computed && !block.has_all_targets) ||
            block.end == Block::End::stop)
            now = at_end;
        for (const Block::Target &target : block.targets)
            for (size_t at = 0; at < now.size() && !target.is_impossible; ++at)
                now[at] |= live[target.block][at];
        for (size_t at = 0; at < now.size(); ++at)
            now[at] = used[number][at] | (now[at] & ~written[number][at]);
        if (now == live[number])
            continue;
        live[number] = std::move(now);
        for (uint32_t from : before[number])
            if (!is_open[from])
            {
                is_open[from] = true;
                open.push_back(from);
            }
    }
    std::vector<std::vector<bool>> result(count, std::vector<bool>(code.register_bytes, false));
    for (uint32_t number = 0; number < count; ++number)
        for (uint32_t at = 0; at < code.register_bytes; ++at)
            result[number][at] = has(live[number], at);
    return result;
}
} // namespace chernobog::symbolic

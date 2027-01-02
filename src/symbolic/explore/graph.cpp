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

namespace
{
// Of the file of all registers, with one bit for each byte.
class Bytes
{
  public:
    explicit Bytes(const Code &code)
        : count_(code.register_bytes), words_((code.register_bytes + 63) / 64, 0)
    {
    }

    bool has(uint64_t at) const { return ((words_[at / 64] >> at % 64) & 1) != 0; }
    std::vector<bool> list() const
    {
        std::vector<bool> all(count_);
        for (uint32_t at = 0; at < count_; ++at)
            all[at] = has(at);
        return all;
    }
    bool has_any(Place place) const
    {
        for (uint32_t at = place.offset; at < place.end(); ++at)
            if (has(at))
                return true;
        return false;
    }
    void add(Place place)
    {
        for (uint32_t at = place.offset; at < place.end(); ++at)
            words_[at / 64] |= uint64_t(1) << at % 64;
    }
    void remove(Place place)
    {
        for (uint32_t at = place.offset; at < place.end(); ++at)
            words_[at / 64] &= ~(uint64_t(1) << at % 64);
    }
    void add(const Bytes &others)
    {
        for (size_t at = 0; at < words_.size(); ++at)
            words_[at] |= others.words_[at];
    }
    void remove(const Bytes &others)
    {
        for (size_t at = 0; at < words_.size(); ++at)
            words_[at] &= ~others.words_[at];
    }
    bool operator==(const Bytes &other) const { return words_ == other.words_; }

  private:
    uint32_t count_;
    std::vector<uint64_t> words_;
};

Place place_of(const Block &block, const Step &write)
{
    return {uint32_t(write.value), block.steps[write.of[0]].bits / 8u};
}

// What is live at the start of each block. `pass(number, bytes)` takes the bytes that are live at
// the end of a block to its start.
template <typename Pass>
std::vector<Bytes> find_live(const Code &code, const Bytes &at_end, const Bytes &at_stop,
                             const Pass &pass)
{
    const size_t count = code.blocks.size();
    std::vector<std::set<uint32_t>> before(count);
    for (uint32_t number = 0; number < count; ++number)
        for (const Block::Target &target : code.blocks[number].targets)
            if (!target.is_impossible)
                before[target.block].insert(number);
    std::vector<Bytes> live(count, Bytes(code));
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
        Bytes now(code);
        if (block.end == Block::End::computed && !block.has_all_targets)
            now = at_end;
        else if (block.end == Block::End::stop)
            now = at_stop;
        for (const Block::Target &target : block.targets)
            if (!target.is_impossible)
                now.add(live[target.block]);
        pass(number, now);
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
    return live;
}
} // namespace

std::vector<std::vector<bool>> find_live_bytes(const Code &code)
{
    const size_t count = code.blocks.size();
    std::vector<Bytes> used(count, Bytes(code)), written = used;
    for (uint32_t number = 0; number < count; ++number)
    {
        const Block &block = code.blocks[number];
        const auto read = [&](Place place)
        {
            for (uint32_t at = place.offset; at < place.end(); ++at)
                if (!written[number].has(at))
                    used[number].add(Place{at, 1});
        };
        const auto write = [&](Place place) { written[number].add(place); };
        for (const Step &step : block.steps)
            if (step.op == Op::read)
                read({uint32_t(step.value), step.bits / 8u});
            else if (step.op == Op::write)
                write(place_of(block, step));
            else if (step.op == Op::call)
            {
                const Call &call = code.calls[size_t(step.value)];
                // The function can read arguments of which the database knows nothing.
                for (const Place &place : list_argument_registers(code, call))
                    read(place);
                std::for_each(call.results.begin(), call.results.end(), write);
                std::for_each(call.spoiled.begin(), call.spoiled.end(), write);
            }
    }
    Bytes at_end(code);
    at_end.add(Place{0, code.register_bytes});
    for (const Register &each : code.registers)
        if (each.is_temporary)
            at_end.remove(each.place);
    const std::vector<Bytes> live = find_live(code, at_end, at_end,
                                              [&](uint32_t number, Bytes &bytes)
                                              {
                                                  bytes.remove(written[number]);
                                                  bytes.add(used[number]);
                                              });
    std::vector<std::vector<bool>> result;
    for (const Bytes &bytes : live)
        result.push_back(bytes.list());
    return result;
}

NeededRegisters find_needed_registers(const Code &code, const std::vector<Place> &at_end)
{
    std::vector<Bytes> kept(code.calls.size(), Bytes(code)), after(code.blocks.size(), Bytes(code));
    // Steps whose result nothing uses do not count, such as those that read DS for an address.
    const auto pass = [&](uint32_t number, Bytes &bytes)
    {
        const Block &block = code.blocks[number];
        after[number] = bytes;
        std::vector<bool> is_used(block.steps.size(), false);
        const auto use = [&](uint32_t step)
        {
            if (step != Step::none)
                is_used[step] = true;
        };
        use(block.value);
        for (size_t at = block.steps.size(); at-- != 0;)
        {
            const Step &step = block.steps[at];
            if (step.op == Op::call)
            {
                const Call &call = code.calls[size_t(step.value)];
                for (const auto *places : {&call.results, &call.spoiled})
                    for (const Place &place : *places)
                        bytes.remove(place);
                kept[size_t(step.value)].add(bytes);
                use(call.target);
                for (const Call::Argument &argument : call.arguments)
                    use(argument.value);
                for (const Place &place : list_argument_registers(code, call))
                    bytes.add(place);
            }
            else if (step.op == Op::write)
            {
                const Place place = place_of(block, step);
                if (!bytes.has_any(place))
                    continue;
                bytes.remove(place);
                use(step.of[0]);
            }
            else if (step.op == Op::store || is_used[at])
            {
                if (step.op == Op::read)
                    bytes.add(Place{uint32_t(step.value), step.bits / 8u});
                for (const uint32_t each : step.of)
                    use(each);
                if (step.op == Op::named || step.op == Op::outside)
                    for (const uint32_t each : code.names[size_t(step.value)].of)
                        use(each);
            }
        }
    };
    Bytes read(code);
    for (const Place &place : at_end)
        read.add(place);
    find_live(code, read, Bytes(code), pass);
    NeededRegisters result;
    result.kept.resize(code.calls.size());
    for (size_t call = 0; call < kept.size(); ++call)
        for (const Register &each : code.registers)
            if (!each.is_temporary && kept[call].has_any(each.place))
                result.kept[call].push_back(each.place);
    for (const Bytes &bytes : after)
        result.after.push_back(bytes.list());
    return result;
}
} // namespace chernobog::symbolic

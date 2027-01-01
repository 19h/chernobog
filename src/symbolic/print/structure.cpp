#include "structure.hpp"
#include "symbolic/explore/graph.hpp"
#include <algorithm>
#include <map>
#include <tuple>

namespace chernobog::symbolic
{
namespace
{
constexpr uint32_t none = Graph::none;

Graph make_graph_of(const std::vector<std::vector<NodeWay>> &ways)
{
    std::vector<std::vector<uint32_t>> next(ways.size());
    for (size_t node = 0; node < ways.size(); ++node)
        for (const NodeWay &way : ways[node])
            if (way.target != NodeWay::outside &&
                std::find(next[node].begin(), next[node].end(), way.target) == next[node].end())
                next[node].push_back(way.target);
    return Graph(std::move(next));
}

// Every node has one place:
// - Behind a loop, when its dominator is a part of the loop, and the node is not, but reads best
//   there. That is one node for each loop.
// - Where the only way to it is, when there is only one.
// - Otherwise behind its dominator with all that belongs to it. Several nodes with the same
//   dominator follow each other in the order of execution.
class Writer
{
  public:
    explicit Writer(const std::vector<std::vector<NodeWay>> &ways)
        : ways_(ways), graph_(make_graph_of(ways)), loops_(ways.size()), behind_(ways.size()),
          behind_loop_(ways.size()), is_placed_(ways.size()), goes_on_(ways.size()),
          sizes_(ways.size(), 1)
    {
        if (graph_.order().empty())
            return;
        find_loops();
        find_out_what_goes_on();
        find_places();
    }

    Structure run()
    {
        if (graph_.order().empty())
            return std::move(result_);
        write(0, {}, result_.shapes, 0, false);
        // Those that would have been too deep.
        for (size_t at = 0; at < late_.size(); ++at)
            write(late_[at], {}, result_.shapes, 0, false);
        return std::move(result_);
    }

  private:
    // What comes after the end of a list, and where the innermost loop goes.
    struct Around
    {
        uint32_t next = none;
        uint32_t head = none, after = none;
    };
    // The ways of a node to the same target.
    struct Target
    {
        uint32_t node = 0;
        std::vector<uint32_t> ways;
    };

    // Only loops with one entry become loops. Others have `go`.
    void find_loops()
    {
        for (uint32_t node : graph_.order())
        {
            if (!graph_.is_head(node) || loops_[node].size() >= most_loops)
                continue;
            const std::vector<uint32_t> nodes = graph_.list_loop(node);
            if (!std::all_of(nodes.begin(), nodes.end(),
                             [&](uint32_t each) { return graph_.dominates(node, each); }))
                continue;
            // The outer ones come first.
            for (uint32_t each : nodes)
                loops_[each].push_back(node);
        }
    }
    bool is_loop(uint32_t node) const
    {
        return !loops_[node].empty() && loops_[node].back() == node;
    }
    bool is_in_loop(uint32_t node, uint32_t head) const
    {
        return std::find(loops_[node].begin(), loops_[node].end(), head) != loops_[node].end();
    }

    void find_places()
    {
        const std::vector<uint32_t> &order = graph_.order();
        // For each loop, the nodes that are no part of it, although their dominator is.
        std::map<uint32_t, std::vector<uint32_t>> around;
        for (size_t at = 1; at < order.size(); ++at)
            for (uint32_t head : loops_[graph_.dominator(order[at])])
                if (!is_in_loop(order[at], head))
                    around[head].push_back(order[at]);
        // The outer ones come first.
        for (uint32_t head : order)
            if (const auto found = around.find(head); found != around.end())
                if (const uint32_t end = find_end(head, found->second); end != none)
                {
                    behind_loop_[head].push_back(end);
                    is_placed_[end] = true;
                }
        for (size_t at = 1; at < order.size(); ++at)
            if (!is_placed_[order[at]] && is_meeting(order[at]))
            {
                behind_[graph_.dominator(order[at])].push_back(order[at]);
                is_placed_[order[at]] = true;
            }
    }

    // Whether several nodes lead to it, apart from those that go back.
    bool is_meeting(uint32_t node) const
    {
        const std::vector<uint32_t> &before = graph_.before(node);
        return std::count_if(before.begin(), before.end(),
                             [&](uint32_t from) { return !graph_.goes_back(from, node); }) > 1;
    }

    // Whether execution can come from a node, and from what belongs to it, to another one.
    void find_out_what_goes_on()
    {
        const std::vector<uint32_t> &order = graph_.order();
        std::vector<uint32_t> depth(ways_.size(), 0), lowest(ways_.size(), none);
        for (size_t at = 1; at < order.size(); ++at)
            depth[order[at]] = depth[graph_.dominator(order[at])] + 1;
        for (size_t at = order.size(); at-- > 0;)
        {
            const uint32_t node = order[at];
            // The dominator of a node is on every way to it. So where an edge leads is a part of
            // everything that its dominator is a part of, and of nothing else.
            for (uint32_t to : graph_.next(node))
                lowest[node] =
                    std::min(lowest[node], graph_.dominates(to, node) ? depth[to] : depth[to] - 1);
            goes_on_[node] = lowest[node] < depth[node];
            if (at == 0)
                continue;
            const uint32_t dominator = graph_.dominator(node);
            lowest[dominator] = std::min(lowest[dominator], lowest[node]);
            sizes_[dominator] += sizes_[node];
        }
    }

    // The one of these nodes that reads best behind a loop, or nothing.
    uint32_t find_end(uint32_t head, const std::vector<uint32_t> &nodes) const
    {
        // Those that lead to another one. They can be a part of the last round.
        std::set<uint32_t> is_earlier;
        for (uint32_t node : nodes)
            for (uint32_t from : graph_.before(node))
            {
                uint32_t last = none;
                for (uint32_t at = from; !graph_.goes_back(from, node) && !is_in_loop(at, head);
                     at = graph_.dominator(at))
                    last = at;
                if (last != none)
                    is_earlier.insert(last);
            }
        // Mostly, a loop ends where its start leads, or its last node.
        const auto is_regular = [&](uint32_t node)
        {
            const uint32_t from = graph_.dominator(node);
            const std::vector<uint32_t> &next = graph_.next(from);
            return from == head || std::find(next.begin(), next.end(), head) != next.end();
        };
        uint32_t best = none;
        std::tuple<bool, bool, bool, bool> best_rank;
        for (uint32_t node : nodes)
        {
            const std::tuple rank(is_earlier.count(node) == 0, bool(goes_on_[node]),
                                  is_meeting(node), is_regular(node));
            if (!is_placed_[node] && (best == none || rank > best_rank))
            {
                best = node;
                best_rank = rank;
            }
        }
        // A loop without an end can have several ways out of the function.
        const bool has_no_end =
            nodes.size() > 1 && best_rank == std::tuple(true, false, false, false);
        return has_no_end ? none : best;
    }

    static Shape make(Shape::Kind kind, uint32_t node)
    {
        Shape shape;
        shape.kind = kind;
        shape.node = node;
        return shape;
    }

    // A node with everything that has its place inside or behind it. Returns whether execution
    // can come to the end of the list. `is_body` says that the loop around the node is there
    // already.
    bool write(uint32_t node, Around around, std::vector<Shape> &out, size_t depth, bool is_body)
    {
        // Nodes that have to follow, and what is around them. Long functions have thousands of
        // them one after the other, so this is no recursion.
        struct Rest
        {
            const std::vector<uint32_t> *nodes = nullptr;
            size_t at = 0;
            Around around;
        };
        std::vector<Rest> rests;
        for (;;)
        {
            const bool has_loop = is_loop(node) && !is_body;
            is_body = false;
            const std::vector<uint32_t> &behind = has_loop ? behind_loop_[node] : behind_[node];
            if (!behind.empty())
            {
                rests.push_back({&behind, 0, around});
                around.next = behind[0];
            }
            uint32_t inside = none;
            const bool goes_on = has_loop ? write_loop(node, around, out, depth)
                                          : write_node(node, around, out, depth, inside);
            if (inside != none)
            {
                node = inside;
                continue;
            }
            if (rests.empty())
                return goes_on;
            Rest &rest = rests.back();
            node = (*rest.nodes)[rest.at++];
            around = rest.around;
            if (rest.at < rest.nodes->size())
                around.next = (*rest.nodes)[rest.at];
            else
                rests.pop_back();
        }
    }

    bool write_loop(uint32_t node, const Around &around, std::vector<Shape> &out, size_t depth)
    {
        Shape loop = make(Shape::Kind::loop, node);
        loop.parts.emplace_back();
        write(node, {node, node, around.next}, loop.parts[0], depth + 1, true);
        out.push_back(std::move(loop));
        return left_.count(node) != 0;
    }

    // The node itself, and its ways. `inside` is a node that has its place at the end of the
    // list, if there is one.
    bool write_node(uint32_t node, const Around &around, std::vector<Shape> &out, size_t depth,
                    uint32_t &inside)
    {
        out.push_back(make(Shape::Kind::node, node));
        std::vector<Target> targets;
        for (const NodeWay &way : ways_[node])
        {
            // Two ways out of the function can do different things.
            const auto found =
                std::find_if(targets.begin(), targets.end(), [&](const Target &each)
                             { return each.node == way.target && way.target != NodeWay::outside; });
            if (found != targets.end())
                found->ways.push_back(way.way);
            else
                targets.push_back({way.target, {way.way}});
        }
        if (targets.empty())
        {
            out.push_back(make(Shape::Kind::stop, node));
            return false;
        }
        size_t last = 0;
        if (targets.size() > 1)
        {
            // When no other part comes to its end, the last one can follow in this list. That is
            // the one from which execution goes on, or else the largest one.
            const auto rank = [&](const Target &each)
            {
                return is_inside(node, each.node)
                           ? std::pair(bool(goes_on_[each.node]), sizes_[each.node])
                           : std::pair(each.node == around.next, size_t(0));
            };
            for (size_t at = 1; at < targets.size(); ++at)
                if (rank(targets[at]) > rank(targets[last]))
                    last = at;
            Shape choice = make(Shape::Kind::choice, node);
            bool goes_on = false;
            for (size_t at = 0; at < targets.size(); ++at)
            {
                choice.ways.push_back(targets[at].ways);
                choice.parts.emplace_back();
                if (at != last)
                    goes_on |= write_way(node, targets[at], around, choice.parts[at], depth + 1);
            }
            if (goes_on)
                write_way(node, targets[last], around, choice.parts[last], depth + 1);
            out.push_back(std::move(choice));
            if (goes_on)
                return true;
        }
        if (!is_inside(node, targets[last].node))
            return write_way(node, targets[last], around, out, depth);
        add_way(node, targets[last], out);
        inside = targets[last].node;
        return false;
    }

    // Whether the place of a node is where this way to it is.
    bool is_inside(uint32_t from, uint32_t to) const
    {
        return to != NodeWay::outside && !is_placed_[to] && !graph_.goes_back(from, to);
    }

    void add_way(uint32_t node, const Target &target, std::vector<Shape> &out)
    {
        Shape way = make(Shape::Kind::way, node);
        way.ways = {target.ways};
        out.push_back(std::move(way));
    }

    bool write_way(uint32_t node, const Target &target, const Around &around,
                   std::vector<Shape> &out, size_t depth)
    {
        const uint32_t to = target.node;
        if (to == NodeWay::outside)
        {
            Shape leave = make(Shape::Kind::leave, node);
            leave.ways = {target.ways};
            out.push_back(std::move(leave));
            return false;
        }
        add_way(node, target, out);
        if (is_inside(node, to))
        {
            if (depth < most_depth)
                return write(to, around, out, depth, false);
            late_.push_back(to);
        }
        else if (to == around.next)
            return true;
        else if (to == around.head)
        {
            out.push_back(make(Shape::Kind::again, to));
            return false;
        }
        else if (to == around.after && around.head != none)
        {
            left_.insert(around.head);
            out.push_back(make(Shape::Kind::leave_loop, around.head));
            return false;
        }
        out.push_back(make(Shape::Kind::go, to));
        result_.named.insert(to);
        return false;
    }

    // Deeper ones are hard to read, and every level needs memory of the thread.
    static constexpr size_t most_depth = 60, most_loops = 30;

    const std::vector<std::vector<NodeWay>> &ways_;
    const Graph graph_;
    // The loops that have each node, by their first one.
    std::vector<std::vector<uint32_t>> loops_;
    // What comes after each node, and after the loop that begins with it.
    std::vector<std::vector<uint32_t>> behind_, behind_loop_;
    // Whether it is in one of these lists.
    std::vector<bool> is_placed_;
    // Whether execution can come from what each one dominates, with itself, to another node.
    std::vector<bool> goes_on_;
    // How many nodes each one dominates, with itself.
    std::vector<size_t> sizes_;
    std::vector<uint32_t> late_;
    // The loops after which something goes on.
    std::set<uint32_t> left_;
    Structure result_;
};
} // namespace

Structure make_structure(const std::vector<std::vector<NodeWay>> &ways)
{
    return Writer(ways).run();
}
} // namespace chernobog::symbolic

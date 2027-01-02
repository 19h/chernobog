#pragma once
#include "symbolic/code/code.hpp"

// The order in which blocks are executed, and which registers matter between them.
namespace chernobog::symbolic
{
// Execution begins in the first node.
class Graph
{
  public:
    static constexpr uint32_t none = ~uint32_t(0);

    // With `has_cuts`, each node where ways meet is ambiguous.
    explicit Graph(std::vector<std::vector<uint32_t>> next, bool has_cuts = false);

    size_t size() const { return next_.size(); }
    const std::vector<uint32_t> &next(uint32_t node) const { return next_[node]; }
    const std::vector<uint32_t> &before(uint32_t node) const { return before_[node]; }
    // The nodes that can be reached. Each one comes after those that lead to it, apart from
    // edges that go back.
    const std::vector<uint32_t> &order() const { return order_; }
    bool is_reached(uint32_t node) const { return place_[node] != none; }
    // The last node that every way to this one goes through, or nothing for the first.
    uint32_t dominator(uint32_t node) const { return dominator_[node]; }
    // Every cycle has such an edge.
    bool goes_back(uint32_t from, uint32_t to) const { return place_[to] <= place_[from]; }
    // Whether an edge goes back to it.
    bool is_head(uint32_t node) const { return is_head_[node]; }
    // Whether every way to `node` goes through `other`, which can be the same.
    bool dominates(uint32_t other, uint32_t node) const;
    // Whether the conditions on the way from the dominator do not tell by which edge execution
    // came to a node, because a loop there can be entered at more than one place. Such a node
    // begins anew, like the start of a loop.
    bool is_ambiguous(uint32_t node) const { return is_ambiguous_[node]; }
    // The nodes that can be executed between two visits of the start of a loop, and itself. For
    // an ambiguous node, between the last visit of its dominator and its own.
    std::vector<uint32_t> list_loop(uint32_t node) const;
    // The nodes on ways from the dominator of a node to it without edges back to it. Both are
    // left out. In the order of execution.
    std::vector<uint32_t> list_between(uint32_t node) const;
    // For each list of nodes: where ways meet on which something from before one of them, and
    // something from it, can arrive.
    std::vector<std::vector<uint32_t>>
    find_meetings(const std::vector<std::vector<uint32_t>> &lists) const;

  private:
    void find_order();
    void find_dominators();
    // Those of `list_between` in any order, until the function returns false.
    template <typename Visit> void visit_between(uint32_t node, const Visit &visit) const;

    std::vector<std::vector<uint32_t>> next_, before_;
    std::vector<uint32_t> order_, place_, dominator_;
    std::vector<bool> is_head_, is_ambiguous_;
};

// The blocks of a function, without the ways that are impossible.
Graph make_graph(const Code &code, bool has_cuts = false);

// For the start of each block: the bytes of registers that something can read before they are
// written. At the end of the function, all but temporary ones count as read.
std::vector<std::vector<bool>> find_live_bytes(const Code &code);

// Registers on which something depends that others can see: what the function stores, its calls,
// its ways, and `at_end`, which somebody reads at the end of the function.
struct NeededRegisters
{
    // For each of `Code::calls`: those that the called function must not change, although nothing
    // says that it does not. They are neither results nor registers that every function can change.
    std::vector<std::vector<Place>> kept;
    // Their bytes at the end of each block.
    std::vector<std::vector<bool>> after;
};
NeededRegisters find_needed_registers(const Code &code, const std::vector<Place> &at_end = {});
} // namespace chernobog::symbolic

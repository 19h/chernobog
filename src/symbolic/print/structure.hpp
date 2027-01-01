#pragma once
#include <cstdint>
#include <set>
#include <vector>

// Writes the ways between the nodes of a function as people do: with conditions and loops in
// each other. That works for every graph, because `go` leads to any node.
namespace chernobog::symbolic
{
// Something that is executed, or that decides what comes next. After the last one of a list, the
// list around it goes on.
struct Shape
{
    enum class Kind : uint8_t
    {
        // What the node does, apart from where it goes.
        node,
        // One of `parts` is executed, for the way that execution takes out of the node. Each of
        // `ways` belongs to the part with the same number. There are two parts or more.
        choice,
        // Execution takes one of these ways to another node. What follows is the node, or
        // `again`, `leave_loop` or `go`, or the end of the list.
        way,
        // The only part is repeated until something leaves it.
        loop,
        // The next round of the innermost loop.
        again,
        // Goes on after the innermost loop.
        leave_loop,
        // Goes on at the node, which has a name then.
        go,
        // Out of the function.
        leave,
        // The node is the last one that is executed.
        stop
    };

    Kind kind = Kind::node;
    // For `way`, `choice` and `leave`, where it comes from. For `go`, where it leads to. For
    // the others with a loop, the first one in it.
    uint32_t node = 0;
    // For `way` and `leave`, there is one list. Each way out of the function is alone.
    std::vector<std::vector<uint32_t>> ways;
    std::vector<std::vector<Shape>> parts;
};

struct Structure
{
    std::vector<Shape> shapes;
    // The nodes to which `go` leads.
    std::set<uint32_t> named;
};

// A way out of a node.
struct NodeWay
{
    // As in `Ways::Way`.
    uint32_t way = 0;
    static constexpr uint32_t outside = ~uint32_t(0);
    // Another node, or `outside`.
    uint32_t target = outside;
};

// `ways` has those of each node. Execution begins in the first one, and only nodes that can be
// reached are in the result, each one once.
Structure make_structure(const std::vector<std::vector<NodeWay>> &ways);
} // namespace chernobog::symbolic

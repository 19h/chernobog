#include "describe.hpp"

namespace chernobog::symbolic
{
namespace
{
// The ways of the model that have a condition, with what Z3 says, and those that it leaves out
// because the rules show that they are impossible.
std::map<Ways::Way, Answer> list_answers(const Model &model, const Ways &ways)
{
    std::map<Ways::Way, Answer> found = ways.answers();
    for (uint32_t number = 0; number < model.nodes.size(); ++number)
    {
        const ModelNode &node = model.nodes[number];
        if (!node.is_reached)
            continue;
        std::set<uint32_t> known;
        for (const auto *each : {&node.edges, &node.impossible})
            for (const ModelEdge &edge : *each)
                known.insert(edge.way);
        const Block &block = model.code->blocks[number];
        for (uint32_t way = 0; way < block.targets.size(); ++way)
            if (known.count(way) == 0)
                found.emplace(Ways::Way{number, way}, Answer::impossible);
        if (block.end == Block::End::computed && !block.targets.empty() && !node.leave_condition)
            found.emplace(Ways::Way{number, Ways::Way::leaves}, Answer::impossible);
    }
    return found;
}

struct Changed
{
    bool has_more = false, has_less = false;
};
// Marks what is impossible now, and takes back what has no proof anymore. `refused` has the
// ways that lost their proof.
Changed mark_impossible(Code &code, const std::map<Ways::Way, Answer> &answers,
                        std::set<Ways::Way> &refused)
{
    Changed changed;
    for (const auto &[way, answer] : answers)
    {
        Block &block = code.blocks[way.node];
        const bool is_marked = way.way == Ways::Way::leaves ? block.has_all_targets
                                                            : block.targets[way.way].is_impossible;
        const bool is_impossible = answer == Answer::impossible && refused.count(way) == 0;
        if (is_marked == is_impossible)
            continue;
        if (way.way == Ways::Way::leaves)
            block.has_all_targets = is_impossible;
        else
            block.targets[way.way].is_impossible = is_impossible;
        if (is_marked)
            refused.insert(way);
        (is_impossible ? changed.has_more : changed.has_less) = true;
    }
    return changed;
}

Description settle(Code code, Ways &ways, const DescribeOptions &options)
{
    std::set<Ways::Way> refused;
    // The last one that has a proof for everything that it leaves out.
    std::optional<Description> last;
    try
    {
        for (;;)
        {
            Description result;
            result.code = std::make_unique<const Code>(code);
            result.model = explore(*result.code, options.explore);
            ways.ask(*result.model);
            const Changed changed =
                mark_impossible(code, list_answers(*result.model, ways), refused);
            if (!changed.has_less)
            {
                result.answers = ways.answers();
                result.is_complete = !options.deadline.is_over();
                last = std::move(result);
            }
            if (!changed.has_less && !changed.has_more)
                return std::move(*last);
        }
    }
    catch (const OutOfTime &stop)
    {
        if (!last || stop.is_cancelled)
            throw;
        last->is_complete = false;
        return std::move(*last);
    }
}
} // namespace

Description describe(Code code, const DescribeOptions &given)
{
    DescribeOptions options = given;
    options.explore.deadline = options.deadline;
    Ways ways(options.ways);
    Description result = settle(std::move(code), ways, options);
    for (uint32_t block = 0; block < result.code->blocks.size(); ++block)
        result.origins.push_back(block);
    // The starts of loops that cannot be split, or that are left from one that was.
    std::set<uint32_t> refused;
    for (uint32_t round = 0; round < options.most_splits;)
    {
        std::optional<Split> split;
        Description next;
        try
        {
            split = split_loops(*result.code, *result.model, refused, options.split);
            if (!split)
                break;
            next = settle(std::move(split->code), ways, options);
        }
        catch (const OutOfTime &stop)
        {
            if (stop.is_cancelled)
                throw;
            result.is_complete = false;
            break;
        }
        bool has_all = true;
        for (const auto &[old, rest] : split->rest)
            if (next.model->nodes[rest].is_reached)
            {
                if (options.split.explain)
                    options.split.explain("loop " + std::to_string(old) +
                                          " can have a number that is not in the list");
                refused.insert(old);
                has_all = false;
            }
        if (!has_all)
            continue;
        ++round;
        std::set<uint32_t> still_refused;
        for (uint32_t block = 0; block < split->origins.size(); ++block)
        {
            const uint32_t origin = split->origins[block];
            if (refused.count(origin) != 0)
                still_refused.insert(block);
            next.origins.push_back(origin == Split::none ? origin : result.origins[origin]);
        }
        for (const auto &[old, rest] : split->rest)
            still_refused.insert(rest);
        next.splits = result.splits + split->rest.size();
        refused = std::move(still_refused);
        result = std::move(next);
    }
    result.questions = ways.count();
    // What comes next has a deadline of its own.
    result.model->terms.deadline = options.deadline.without_end();
    return result;
}
} // namespace chernobog::symbolic

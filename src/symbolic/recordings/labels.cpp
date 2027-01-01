#include "labels.hpp"

namespace chernobog::symbolic
{
const char *name_of(Label label)
{
    switch (label)
    {
    case Label::recorded:
        return "recorded";
    case Label::proved:
        return "proved";
    case Label::unknown:
        return "unknown";
    case Label::impossible:
        return "impossible";
    }
    return "";
}

Labels label_ways(const Description &description, const std::vector<Evidence> &evidence,
                  WitnessOptions options)
{
    const Model &model = *description.model;
    Labels labels;
    const auto add_way = [&](const Ways::Way &way)
    {
        LabelledWay &entry = labels.ways[way];
        entry.is_exact = true;
        for (size_t number = 0; number < evidence.size(); ++number)
        {
            const Seen *best = nullptr;
            const auto take = [&](const std::map<Ways::Way, Seen> &all)
            {
                const auto found = all.find(way);
                if (found != all.end() && (!best || found->second.count > best->count))
                    best = &found->second;
                return found != all.end();
            };
            const Evidence &each = evidence[number];
            const bool is_exact = each.ways && take(each.ways->ways);
            if (!is_exact && each.check)
                take(each.check->ways);
            const bool is_uncertain = each.ways && each.ways->uncertain.count(way) != 0;
            entry.is_exact &= is_exact || (!best && !is_uncertain);
            entry.is_uncertain |= is_uncertain && !best;
            if (!best)
                continue;
            if (entry.count == 0)
            {
                entry.recording = number;
                entry.event = best->first;
            }
            entry.count += best->count;
        }
        if (entry.count == 0 && !description.is_impossible(way))
            return;
        entry.label = entry.count != 0 ? Label::recorded : Label::impossible;
        entry.is_uncertain = false;
        options.known.insert(way);
    };
    options.known.clear();
    for (uint32_t number = 0; number < model.nodes.size(); ++number)
    {
        const ModelNode &node = model.nodes[number];
        if (!node.is_reached)
            continue;
        for (const ModelEdge &edge : node.edges)
            add_way({number, edge.way});
        if (node.leave != ModelNode::Leave::no)
            add_way({number, Ways::Way::leaves});
    }
    const Witnesses witnesses = find_witnesses(description, options);
    labels.questions = witnesses.questions;
    for (auto &[way, entry] : labels.ways)
    {
        if (options.known.count(way) != 0)
            continue;
        entry.is_exact = false;
        if (const auto found = witnesses.found.find(way); found != witnesses.found.end())
        {
            entry.label = Label::proved;
            entry.witness = found->second;
        }
        else
            entry.reason = witnesses.open.at(way);
    }
    labels.nodes.assign(model.nodes.size(), Label::impossible);
    if (!labels.nodes.empty())
    {
        labels.nodes[0] = Label::proved;
        for (const Evidence &each : evidence)
            if (each.check && each.check->calls != 0)
                labels.nodes[0] = Label::recorded;
    }
    for (const auto &[way, entry] : labels.ways)
        if (way.way != Ways::Way::leaves)
        {
            Label &label = labels.nodes[model.code->blocks[way.node].targets[way.way].block];
            label = std::min(label, entry.label);
        }
    return labels;
}
} // namespace chernobog::symbolic

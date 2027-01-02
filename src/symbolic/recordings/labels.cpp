#include "labels.hpp"

namespace chernobog::symbolic
{
namespace
{
Labelled label_way(const Ways::Way &way, const Description &description,
                   const std::vector<Evidence> &evidence)
{
    Labelled result;
    result.is_exact = true;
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
        result.is_exact &= is_exact || (!best && !is_uncertain);
        result.is_uncertain |= is_uncertain && !best;
        if (!best)
            continue;
        if (result.count == 0)
        {
            result.recording = number;
            result.event = best->first;
        }
        result.count += best->count;
    }
    if (result.count != 0)
        result.label = Label::recorded;
    else if (description.is_impossible(way))
        result.label = Label::impossible;
    if (result.label != Label::recorded)
        result.is_exact = false;
    if (result.label != Label::unknown)
        result.is_uncertain = false;
    return result;
}

Labelled label_start(const std::vector<Evidence> &evidence)
{
    Labelled start;
    start.label = Label::proved;
    bool has_all = true;
    for (size_t number = 0; number < evidence.size(); ++number)
    {
        const FunctionCheck *check = evidence[number].check;
        has_all &= check ? check->has_all_calls : !evidence[number].ways;
        if (!check || check->calls == 0)
            continue;
        if (start.count == 0)
        {
            start.recording = number;
            start.event = check->first;
        }
        start.label = Label::recorded;
        start.count += check->calls;
    }
    start.is_exact = start.count != 0 && has_all;
    start.is_uncertain = start.count == 0 && !has_all;
    return start;
}

void label_nodes(Labels &labels, const Model &model)
{
    std::vector<std::vector<const Labelled *>> to(model.nodes.size());
    if (!to.empty())
        to[0].push_back(&labels.start);
    for (const auto &[way, entry] : labels.ways)
        if (way.way != Ways::Way::leaves)
            to[model.code->blocks[way.node].targets[way.way].block].push_back(&entry);
    labels.nodes.clear();
    for (const std::vector<const Labelled *> &ways : to)
        labels.nodes.push_back(join_labels(ways));
}
} // namespace

Labels label_recorded(const Description &description, const std::vector<Evidence> &evidence)
{
    const Model &model = *description.model;
    Labels labels;
    labels.start = label_start(evidence);
    for (uint32_t number = 0; number < model.nodes.size(); ++number)
    {
        const ModelNode &node = model.nodes[number];
        if (!node.is_reached)
            continue;
        const auto add = [&](uint32_t way)
        {
            const Ways::Way whole{number, way};
            labels.ways.emplace(whole, label_way(whole, description, evidence));
        };
        for (const ModelEdge &edge : node.edges)
            add(edge.way);
        if (node.leave != ModelNode::Leave::no)
            add(Ways::Way::leaves);
    }
    label_nodes(labels, model);
    return labels;
}

void find_inputs(Labels &labels, const Description &description, WitnessOptions options)
{
    options.known.clear();
    for (const auto &[way, entry] : labels.ways)
        if (entry.label != Label::unknown)
            options.known.insert(way);
    const Witnesses witnesses = find_witnesses(description, options);
    labels.questions = witnesses.questions;
    for (auto &[way, entry] : labels.ways)
    {
        if (entry.label != Label::unknown)
            continue;
        if (const auto found = witnesses.found.find(way); found != witnesses.found.end())
        {
            entry.label = Label::proved;
            entry.witness = found->second;
        }
        else
            entry.reason = witnesses.open.at(way);
    }
    label_nodes(labels, *description.model);
}

Labels label_ways(const Description &description, const std::vector<Evidence> &evidence,
                  const WitnessOptions &options)
{
    Labels labels = label_recorded(description, evidence);
    find_inputs(labels, description, options);
    return labels;
}
} // namespace chernobog::symbolic

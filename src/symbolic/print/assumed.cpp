#include "assumed.hpp"
#include "symbolic/explore/graph.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
namespace
{
// A comment tells the rest as a number.
constexpr size_t most_things = 6;
// Of a pointer.
constexpr uint32_t most_depth = 30;

std::string list(const std::vector<std::string> &things, size_t most = most_things)
{
    std::string text;
    const size_t count = std::min(things.size(), most), rest = things.size() - count;
    for (size_t at = 0; at < count; ++at)
        text += (at == 0 ? "" : at + 1 == count && rest == 0 ? " and " : ", ") + things[at];
    return rest == 0 ? text : text + " and " + std::to_string(rest) + " more";
}

std::string write_sentence(Assumption::Kind kind, const std::vector<std::string> &things,
                           const std::vector<uint64_t> &addresses)
{
    const bool is_one = things.size() == 1;
    if (kind == Assumption::Kind::outside)
        return list(things) + (is_one ? " does" : " do") + " not point into the frame";
    if (kind == Assumption::Kind::kept)
        return list(things) +
               (is_one ? " changes the frame only where it has"
                       : " change the frame only where they have") +
               " an address of it";
    // The last ones can be the most unusual ones.
    if (kind == Assumption::Kind::registers)
        return "called functions keep " + list(things, things.size());
    std::vector<std::string> places;
    for (const uint64_t address : addresses)
        places.push_back("0x" + to_hexadecimal(address));
    return "a calculated address in the frame stays there" +
           (places.empty() ? "" : ", at " + list(places));
}

class Words
{
  public:
    Words(Model &model, const Outline &outline, const Text &text)
        : model_(model), t_(model.terms), text_(text), graph_(make_graph(*model.code))
    {
        for (const Outline::Variable &each : outline.variables)
            if (each.kind == Outline::Variable::Kind::parameter)
                for (const auto &[name, term] : text.variables)
                    if (term == each.term)
                        parameters_.emplace(each.name, name);
    }

    void add(const Assumption &assumption)
    {
        places_.clear();
        is_everywhere_ = false;
        for (const Assumption::Condition &each : assumption.conditions)
            if (each.place < model_.nodes.size())
                places_.insert(address_of(each.place));
            else
                is_everywhere_ = true;
        if (assumption.kind == Assumption::Kind::outside)
            add_origins(assumption.pointer);
        else if (assumption.kind == Assumption::Kind::kept)
            add_changes(assumption.pointer);
        else
            note(Assumption::Kind::inside, Order::named, "");
    }

    // What the text shows at its end counts, too.
    void add_kept_registers(const Outline &outline)
    {
        const Code &code = *model_.code;
        const std::vector<std::vector<Place>> kept =
            find_needed_registers(code, list_results(outline)).kept;
        is_everywhere_ = false;
        for (const uint32_t block : graph_.order())
            for (const Step &step : code.blocks[block].steps)
                if (step.op == Op::call &&
                    code.calls[size_t(step.value)].kind == Call::Kind::function)
                    for (const Place &place : kept[size_t(step.value)])
                        if (place.offset != code.stack_pointer)
                        {
                            places_ = {address_of(block)};
                            note(Assumption::Kind::registers, Order::named, code.name_of(place));
                        }
    }

    std::vector<Assumed> list() const
    {
        std::vector<Assumed> result;
        for (const auto &[key, places] : found_)
            result.push_back({std::get<0>(key), std::get<2>(key),
                              places.is_everywhere
                                  ? std::vector<uint64_t>{}
                                  : std::vector<uint64_t>(places.all.begin(), places.all.end())});
        return result;
    }

  private:
    // Names come first.
    enum class Order : uint8_t
    {
        named,
        result,
        other
    };
    struct Places
    {
        bool is_everywhere = false;
        std::set<uint64_t> all;
    };

    void note(Assumption::Kind kind, Order order, const std::string &thing)
    {
        Places &places = found_[{kind, order, thing}];
        places.is_everywhere = places.is_everywhere || is_everywhere_;
        places.all.insert(places_.begin(), places_.end());
    }

    uint64_t address_of(uint32_t block) const
    {
        const std::vector<Mark> &marks = model_.code->blocks[block].marks;
        return marks.empty() ? model_.code->start : marks[0].address;
    }

    // Where a pointer comes from, without the numbers that are added to it.
    void add_origins(Term pointer)
    {
        const auto before = origins_;
        origins_.clear();
        seen_.clear();
        follow(pointer, 0);
        if (origins_.empty())
            origins_.emplace(Order::other, "a calculated number");
        for (const auto &[order, thing] : origins_)
            note(Assumption::Kind::outside, order, thing);
        origins_ = before;
    }
    void follow(Term pointer, uint32_t depth)
    {
        if (!seen_.insert(pointer).second)
            return;
        if (depth > most_depth)
        {
            origins_.emplace(Order::other, "another pointer");
            return;
        }
        switch (pointer->op)
        {
        case Op::address:
            origins_.emplace(Order::other, "an address of the program");
            break;
        case Op::load:
            origins_.emplace(Order::other, "a pointer from memory");
            break;
        case Op::input:
            follow_input(pointer, depth);
            break;
        case Op::choose:
            follow(pointer->of[1], depth + 1);
            follow(pointer->of[2], depth + 1);
            break;
        case Op::add:
        case Op::bit_and:
            for (Term each : pointer->of)
                follow(each, depth + 1);
            break;
        default:
            break;
        }
    }
    void follow_input(Term input, uint32_t depth)
    {
        const std::string &name = t_.name_of(input);
        const auto defined = model_.defined_in.find(input);
        if (defined == model_.defined_in.end())
        {
            const auto found = parameters_.find(name);
            origins_.emplace(Order::named, found == parameters_.end() ? name : found->second);
            return;
        }
        const ModelNode &node = model_.nodes[defined->second];
        for (size_t number = 0; number < node.variables.size(); ++number)
            if (node.variables[number].term == input)
            {
                // Others are numbers.
                if (node.variables[number].kind == Variable::Kind::value)
                    for (const ModelNode &from : model_.nodes)
                        for (const ModelEdge &edge : from.edges)
                            if (edge.target == defined->second && number < edge.values.size())
                                follow(edge.values[number], depth + 1);
                return;
            }
        for (const Effect &effect : node.effects)
            for (const auto &[place, value] : effect.results)
                if (value == input)
                {
                    const std::vector<Place> &results = effect.call->results;
                    const bool is_result =
                        std::any_of(results.begin(), results.end(), [all = place](const Place &each)
                                    { return each.overlaps(all); });
                    origins_.emplace(Order::result, is_result
                                                        ? "the result of " + name_of(effect)
                                                        : "a register after " + name_of(effect));
                    return;
                }
        origins_.emplace(Order::result, "the result of " + name.substr(0, name.find('@')));
    }

    std::string name_of(const Effect &effect) const
    {
        if (effect.target && effect.target->op == Op::address)
            if (const auto found = text_.names.find(effect.target->value))
                return found->item->name;
        return effect.call->name.empty() ? "a function" : effect.call->name;
    }

    // What can have left `memory` like that. When a store does not change the frame, its address
    // does not point there.
    void add_changes(Term memory)
    {
        const auto found = model_.defined_in.find(memory);
        bool is_known = false;
        const auto add_change = [&](const Effect &effect)
        {
            if (effect.kind == Effect::Kind::store)
                add_origins(effect.address);
            else if (effect.call->writes_memory)
                note(Assumption::Kind::kept, Order::named, name_of(effect));
            else
                return;
            is_known = true;
        };
        if (found != model_.defined_in.end())
        {
            const std::vector<Effect> &effects = model_.nodes[found->second].effects;
            const auto own = std::find_if(effects.begin(), effects.end(),
                                          [&](const Effect &each) { return each.after == memory; });
            if (own != effects.end())
                add_change(*own);
            else
                for (const uint32_t node : graph_.list_loop(found->second))
                    for (const Effect &each : model_.nodes[node].effects)
                        if (each.kind == Effect::Kind::call ||
                            model_.regions.find_origins(each.address).count(model_.stack) == 0)
                            add_change(each);
        }
        if (!is_known)
            note(Assumption::Kind::kept, Order::other, "another function");
    }

    Model &model_;
    const Terms &t_;
    const Text &text_;
    const Graph graph_;
    // By the name of the register at the start.
    std::map<std::string, std::string> parameters_;
    std::map<std::tuple<Assumption::Kind, Order, std::string>, Places> found_;
    // Of the assumption that is added now.
    std::set<uint64_t> places_;
    bool is_everywhere_ = false;
    std::set<std::pair<Order, std::string>> origins_;
    std::set<Term, IsOlder> seen_;
};
} // namespace

std::vector<Assumed> list_assumptions(Model &model, const Outline &outline, const Text &text)
{
    Words words(model, outline, text);
    for (const Assumption &each : model.regions.assumptions())
        words.add(each);
    words.add_kept_registers(outline);
    return words.list();
}

std::string to_text(const Assumed &assumed)
{
    return write_sentence(assumed.kind, {assumed.thing}, assumed.addresses);
}

std::vector<Line> write_assumptions(const std::vector<Assumed> &all)
{
    std::vector<Line> lines;
    for (const Assumption::Kind kind : {Assumption::Kind::outside, Assumption::Kind::kept,
                                        Assumption::Kind::inside, Assumption::Kind::registers})
    {
        std::vector<std::string> things;
        std::set<uint64_t> addresses;
        for (const Assumed &each : all)
            if (each.kind == kind)
            {
                things.push_back(each.thing);
                addresses.insert(each.addresses.begin(), each.addresses.end());
            }
        if (!things.empty())
            lines.emplace_back().tokens.push_back(
                {Token::Kind::comment,
                 "// Assumed: " +
                     write_sentence(kind, things, {addresses.begin(), addresses.end()}) + "."});
    }
    return lines;
}
} // namespace chernobog::symbolic

#include "split.hpp"
#include "cases.hpp"
#include "graph.hpp"
#include "symbolic/code/builder.hpp"
#include <algorithm>
#include <deque>
#include <tuple>

namespace chernobog::symbolic
{
namespace
{
constexpr uint32_t none = Split::none;
// A number that is compared with fewer others does not choose between parts of a function. It
// tells when a loop ends.
constexpr size_t least_tests = 2;
// The values that a register or place can have at the end of one way.
constexpr size_t most_values = 64;
// How often the states of one loop are listed, each time for other registers and places.
constexpr size_t most_tries = 16;

// A register or a place in the frame that belongs to the number of the loop.
struct Part
{
    // The place in `ModelNode::variables`.
    size_t variable = 0;
    Term term = nullptr;
    Place place;
    // For a place in the frame: the distance from the stack pointer.
    std::optional<int64_t> slot;
    std::unordered_set<Term> tests;
    bool chooses_target = false;
};

// What the conditions of a node depend on.
struct Tests
{
    std::vector<Term> inputs;
    // Inputs, and what they, or something that is calculated with them, are compared with.
    std::vector<std::pair<Term, Term>> numbers;
};

// A loop that can be split.
struct Key
{
    uint32_t head = 0;
    std::unordered_set<uint32_t> loop;
    std::vector<Part> parts;
    // What the parts can have at the start of a round: numbers and addresses.
    std::vector<std::vector<Term>> states;
    // A way out of a block in one of the states, or from outside of the loop with `none`.
    using Way = std::tuple<uint32_t, uint32_t, uint32_t>;
    // The states after the ways to the start of the loop.
    std::map<Way, std::vector<uint32_t>> next;
    // The other ways that execution can take.
    std::set<Way> taken;
    size_t copies = 0;
};

// For each node. Long conditions do not choose between the parts of a function.
std::vector<Tests> list_tests(const Model &model)
{
    constexpr size_t most_terms = 2000, most_compared = 200;
    std::vector<Tests> result(model.nodes.size());
    for (size_t number = 0; number < model.nodes.size(); ++number)
    {
        std::vector<Term> conditions;
        for (const ModelEdge &edge : model.nodes[number].edges)
            conditions.push_back(edge.condition);
        for (Term term : list_terms(conditions, most_terms))
        {
            if (term->op == Op::input)
                result[number].inputs.push_back(term);
            if ((term->op == Op::equal || term->op == Op::below || term->op == Op::less) &&
                is_constant(term->of[1]))
                for (Term inner : list_terms({term->of[0]}, most_compared))
                    if (inner->op == Op::input)
                        result[number].numbers.emplace_back(inner, term->of[1]);
        }
    }
    return result;
}

// The blocks that do more than to choose the next one.
std::vector<bool> find_acting(const Code &code)
{
    const std::vector<std::vector<bool>> live = find_live_bytes(code);
    std::vector<bool> result;
    for (const Block &block : code.blocks)
    {
        const auto acts = [&](const Step &step)
        {
            if (step.op != Op::write)
                return step.op == Op::store || step.op == Op::call;
            const uint64_t size = block.steps[step.of[0]].bits / 8u;
            // Such as flags that nobody reads.
            return std::any_of(block.targets.begin(), block.targets.end(),
                               [&](const Block::Target &target)
                               {
                                   const auto first = live[target.block].begin();
                                   const auto from = first + ptrdiff_t(step.value);
                                   return !target.is_impossible &&
                                          std::find(from, from + ptrdiff_t(size), true) !=
                                              from + ptrdiff_t(size);
                               });
        };
        const bool is_end = block.end == Block::End::stop ||
                            (block.end == Block::End::computed && !block.has_all_targets);
        result.push_back(is_end || std::any_of(block.steps.begin(), block.steps.end(), acts));
    }
    return result;
}

class Finder
{
  public:
    Finder(const Code &code, Model &model, const Graph &graph, const std::vector<bool> &acting,
           const std::vector<Tests> &tests, const SplitOptions &options, size_t copies)
        : code_(code), model_(model), t_(model.terms), graph_(graph), acting_(acting),
          tests_(tests), options_(options), most_copies_(options.most_blocks - copies)
    {
    }

    std::optional<Key> find(uint32_t head)
    {
        key_ = {};
        key_.head = head;
        const std::vector<uint32_t> loop = graph_.list_loop(head);
        key_.loop.insert(loop.begin(), loop.end());
        ways_.clear();
        for (uint32_t before :
             std::set<uint32_t>(graph_.before(head).begin(), graph_.before(head).end()))
            for (const ModelEdge &edge : model_.nodes[before].edges)
                if (edge.target == head)
                    ways_.push_back({before, &edge});
        // When there are too many states, the loop is tried again without one of the parts.
        std::set<std::vector<Term>> seen;
        std::deque<std::set<size_t>> open{{}};
        for (size_t tries = 0; !open.empty() && tries < most_tries;)
        {
            left_out_ = std::move(open.front());
            open.pop_front();
            find_parts();
            find_tests();
            if (std::none_of(key_.parts.begin(), key_.parts.end(), decides))
                continue;
            keep_finite();
            find_tests();
            keep_deciding();
            std::vector<Term> parts;
            for (const Part &part : key_.parts)
                parts.push_back(part.term);
            if (parts.empty() || !seen.insert(parts).second)
                continue;
            ++tries;
            const bool has_all = find_states();
            explain(has_all);
            if (has_all && key_.states.size() > 1)
                return std::move(key_);
            for (size_t at : has_all ? std::vector<size_t>{} : list_worst())
            {
                open.push_back(left_out_);
                open.back().insert(key_.parts[at].variable);
            }
        }
        return std::nullopt;
    }

  private:
    struct WayIn
    {
        uint32_t block = 0;
        const ModelEdge *edge = nullptr;
    };

    void explain(bool has_all) const
    {
        if (!options_.explain)
            return;
        std::string line = "loop " + std::to_string(key_.head) + " depends on";
        for (const Part &part : key_.parts)
            line += " " + to_text(t_, part.term);
        line += ": " + std::to_string(key_.states.size()) + " states, " +
                std::to_string(key_.copies) + " blocks";
        if (unknown_)
            line += ", one value is not known";
        else if (!has_all)
            line += ", too many";
        options_.explain(line);
    }

    // The part that has a value that is not known, or all of them, first those with the most
    // values.
    std::vector<size_t> list_worst() const
    {
        if (unknown_)
            return {*unknown_};
        std::vector<std::pair<size_t, size_t>> counts;
        for (size_t at = 0; at < key_.parts.size(); ++at)
        {
            std::unordered_set<Term> values;
            for (const std::vector<Term> &state : key_.states)
                values.insert(state[at]);
            counts.push_back({values.size(), at});
        }
        std::sort(counts.rbegin(), counts.rend());
        std::vector<size_t> result;
        for (const auto &[count, at] : counts)
            result.push_back(at);
        return result;
    }

    std::optional<int64_t> find_distance(Term address)
    {
        const std::optional<Location> found = model_.regions.locate(address, 1);
        if (!found || found->object != model_.stack || !found->is_inside ||
            found->distance.length != 0)
            return std::nullopt;
        const uint32_t unused = 64 - code_.address_bits;
        return int64_t(found->distance.start << unused) >> unused;
    }

    // All variables of the loop that have at most 64 bits, and a place that is always the same.
    void find_parts()
    {
        const Place stack{code_.stack_pointer, code_.address_bits / 8};
        std::optional<int64_t> top;
        for (const WayIn &way : ways_)
        {
            const std::optional<int64_t> here =
                find_distance(model_.nodes[way.block].end->read(stack));
            if (!here || (top && *top != *here))
            {
                top.reset();
                break;
            }
            top = here;
        }
        const std::vector<Variable> &variables = model_.nodes[key_.head].variables;
        key_.parts.clear();
        for (size_t number = 0; number < variables.size(); ++number)
        {
            const Variable &variable = variables[number];
            if (variable.kind != Variable::Kind::value || variable.place->size > 8 ||
                left_out_.count(number) != 0)
                continue;
            Part part;
            part.variable = number;
            part.term = variable.term;
            part.place = *variable.place;
            if (variable.address)
            {
                const std::optional<int64_t> at = find_distance(variable.address);
                if (!at || !top)
                    continue;
                part.slot = *at - *top;
            }
            key_.parts.push_back(std::move(part));
        }
        number_parts();
    }

    // The part with this term.
    Part *find_part(Term term)
    {
        const auto found = part_numbers_.find(term);
        return found == part_numbers_.end() ? nullptr : &key_.parts[found->second];
    }
    void number_parts()
    {
        part_numbers_.clear();
        for (size_t number = 0; number < key_.parts.size(); ++number)
            part_numbers_[key_.parts[number].term] = number;
    }
    static bool decides(const Part &part)
    {
        return part.chooses_target || part.tests.size() >= least_tests;
    }

    // Leaves out what can get a value that does not follow from the others.
    void keep_finite()
    {
        for (size_t before = key_.parts.size() + 1; key_.parts.size() < before;)
        {
            before = key_.parts.size();
            std::unordered_map<Term, bool> known;
            const auto has_others = [&](const Part &part)
            {
                return !std::all_of(ways_.begin(), ways_.end(), [&](const WayIn &way)
                                    { return is_finite(value_of(way, part), known); });
            };
            key_.parts.erase(std::remove_if(key_.parts.begin(), key_.parts.end(), has_others),
                             key_.parts.end());
            number_parts();
        }
    }
    static Term value_of(const WayIn &way, const Part &part)
    {
        return way.edge->values.at(part.variable);
    }
    bool is_finite(Term root, std::unordered_map<Term, bool> &known)
    {
        // Each term is looked at once, after its operands.
        std::vector<std::pair<Term, size_t>> open{{root, 0}};
        while (!open.empty())
        {
            auto &[term, next] = open.back();
            if (next == 0 && known.count(term) != 0)
                open.pop_back();
            else if (next < term->of.size())
            {
                const Term operand = term->of[next++];
                open.emplace_back(operand, 0);
            }
            else
            {
                known[term] = is_finite_with(term, known);
                open.pop_back();
            }
        }
        return known.at(root);
    }
    bool is_finite_with(Term term, const std::unordered_map<Term, bool> &known)
    {
        const auto is_known = [&](Term operand) { return known.at(operand); };
        if (is_constant(term) || term->bits == 1 || find_part(term))
            return true;
        switch (term->op)
        {
        case Op::input:
        case Op::memory:
        case Op::store:
        case Op::named:
            break;
        case Op::choose:
            return is_known(term->of[1]) && is_known(term->of[2]);
        case Op::load:
            // The number of the loop can be the index of a table. When there is no index, the
            // place is not constant, because the load would be a number.
            return !is_constant(term->of[1]) && is_known(term->of[1]);
        default:
            if (std::all_of(term->of.begin(), term->of.end(), is_known))
                return true;
            break;
        }
        return term->bits != 0 && term->bits <= 64 &&
               model_.regions.ranges().range_of(term).length < 16;
    }

    // What the conditions in the loop, and after it, compare the parts with.
    void find_tests()
    {
        choosers_.clear();
        for (uint32_t number = 0; number < model_.nodes.size(); ++number)
        {
            const ModelNode &node = model_.nodes[number];
            const Block &block = code_.blocks[number];
            if (!node.is_reached)
                continue;
            const bool is_table =
                block.end == Block::End::table || block.end == Block::End::computed;
            for (Term input : tests_[number].inputs)
                if (Part *const part = find_part(input))
                {
                    part->chooses_target |= is_table && node.edges.size() >= least_tests;
                    choosers_.insert(number);
                }
            for (const auto &[input, compared] : tests_[number].numbers)
                if (Part *const part = find_part(input))
                    part->tests.insert(compared);
        }
    }

    // Leaves out what neither chooses the next part of the function nor changes what does.
    void keep_deciding()
    {
        std::vector<Term> open;
        for (const Part &part : key_.parts)
            if (decides(part))
                open.push_back(part.term);
        std::unordered_set<Term> used(open.begin(), open.end());
        while (!open.empty())
        {
            const Part &part = *find_part(open.back());
            open.pop_back();
            for (const WayIn &way : ways_)
                for (Term term : list_terms({value_of(way, part)}))
                    if (find_part(term) && used.insert(term).second)
                        open.push_back(term);
        }
        key_.parts.erase(std::remove_if(key_.parts.begin(), key_.parts.end(), [&](const Part &part)
                                        { return used.count(part.term) == 0; }),
                         key_.parts.end());
        number_parts();
    }

    // What the parts can have after a way. Nothing when that is not known.
    std::vector<uint32_t> list_next(const WayIn &way, const std::vector<Term> *state)
    {
        std::vector<std::vector<Term>> all{{}};
        for (const Part &part : key_.parts)
        {
            Term value = value_of(way, part);
            if (state)
                value = function_of(value)(*state);
            std::vector<std::vector<Term>> longer;
            for (const Case &each : list_cases(t_, model_.regions.ranges(), value, most_values))
            {
                if (each.value->op != Op::number && part.place.size * 8 != code_.address_bits)
                {
                    longer.clear();
                    break;
                }
                for (std::vector<Term> values : all)
                {
                    values.push_back(each.value);
                    longer.push_back(std::move(values));
                }
            }
            all = std::move(longer);
            if (all.empty() || all.size() > most_values)
            {
                unknown_ = size_t(&part - key_.parts.data());
                return {};
            }
        }
        std::vector<uint32_t> found;
        for (std::vector<Term> &values : all)
        {
            const auto [known, is_new] = numbers_.emplace(values, uint32_t(key_.states.size()));
            if (is_new)
                key_.states.push_back(std::move(values));
            found.push_back(known->second);
        }
        return found;
    }
    const Function &function_of(Term term)
    {
        const auto found = functions_.find(term);
        if (found != functions_.end())
            return found->second;
        std::vector<Term> parts;
        for (const Part &part : key_.parts)
            parts.push_back(part.term);
        return functions_.emplace(term, Function(t_, term, std::move(parts))).first->second;
    }

    // Returns whether these are all states, and not too many.
    bool find_states()
    {
        numbers_.clear();
        functions_.clear();
        unknown_.reset();
        copied_.clear();
        copies_that_act_ = 0;
        key_.states.clear();
        key_.next.clear();
        key_.taken.clear();
        key_.copies = 0;
        // When a round calculates the next number from the last one, there could be one for
        // each round.
        size_t most_states = 16;
        for (const Part &part : key_.parts)
            most_states = part.chooses_target ? most_copies_ : most_states + 4 * part.tests.size();
        for (const WayIn &way : ways_)
            if (key_.loop.count(way.block) == 0)
            {
                std::vector<uint32_t> next = list_next(way, nullptr);
                if (unknown_)
                    return false;
                key_.next[{none, way.block, way.edge->way}] = std::move(next);
            }
        for (uint32_t state = 0; state < key_.states.size(); ++state)
            if (key_.states.size() > most_states || !follow(state))
                return false;
        return !has_too_many(copied_.size());
    }

    // Whether there are too many copies of this many blocks that do something.
    bool has_too_many(size_t blocks) const
    {
        return copies_that_act_ * 100 > (100 + options_.most_growth) * blocks;
    }

    // Everything that execution can reach in one round that begins in a state.
    bool follow(uint32_t number)
    {
        const std::vector<Term> state = key_.states[number];
        std::vector<uint32_t> open{key_.head};
        std::unordered_set<uint32_t> seen{key_.head};
        while (!open.empty())
        {
            const uint32_t block = open.back();
            open.pop_back();
            if (++key_.copies > most_copies_)
                return false;
            if (acting_[block] && choosers_.count(block) == 0)
            {
                copied_.insert(block);
                ++copies_that_act_;
                if (has_too_many(key_.loop.size()))
                    return false;
            }
            for (const ModelEdge &edge : model_.nodes[block].edges)
            {
                const Term condition = function_of(edge.condition)(state);
                if (condition->op == Op::number && condition->value == 0)
                    continue;
                const Key::Way way{number, block, edge.way};
                if (edge.target == key_.head)
                {
                    std::vector<uint32_t> next = list_next({block, &edge}, &state);
                    if (unknown_)
                        return false;
                    key_.next[way] = std::move(next);
                    continue;
                }
                key_.taken.insert(way);
                if (key_.loop.count(edge.target) != 0 && seen.insert(edge.target).second)
                    open.push_back(edge.target);
            }
        }
        return true;
    }

    const Code &code_;
    Model &model_;
    Terms &t_;
    const Graph &graph_;
    const std::vector<bool> &acting_;
    const std::vector<Tests> &tests_;
    const SplitOptions &options_;
    size_t most_copies_;
    Key key_;
    // The places in `Key::parts`.
    std::unordered_map<Term, size_t> part_numbers_;
    std::vector<WayIn> ways_;
    // Variables that have too many values.
    std::set<size_t> left_out_;
    // Blocks whose next one depends on a part.
    std::unordered_set<uint32_t> choosers_;

    // For the states.
    std::map<std::vector<Term>, uint32_t> numbers_;
    std::unordered_map<Term, Function> functions_;
    // The part that has a value that is not known.
    std::optional<size_t> unknown_;
    // The blocks that do something, and how many copies there are of all of them.
    std::unordered_set<uint32_t> copied_;
    size_t copies_that_act_ = 0;
};

class Copies
{
  public:
    Copies(const Code &code, const std::vector<Key> &keys) : code_(code), keys_(keys)
    {
        result_.code = code;
        result_.code.blocks.clear();
    }

    Split run()
    {
        find(Copy{0, none, none, false});
        for (size_t number = 0; number < copies_.size(); ++number)
            if (const std::optional<Copy> copy = copies_[number])
                fill(uint32_t(number), *copy);
        for (const Key &key : keys_)
            if (const auto found = numbers_.find(Copy{key.head, none, none, false});
                found != numbers_.end())
                result_.rest.emplace(key.head, found->second);
        check_code(result_.code);
        return std::move(result_);
    }

  private:
    // A block in one state of a loop, or for every number.
    struct Copy
    {
        uint32_t block = 0, key = none, state = none;
        // It only stands for a target that is impossible.
        bool is_dead = false;

        bool operator<(const Copy &other) const
        {
            return std::tie(block, key, state, is_dead) <
                   std::tie(other.block, other.key, other.state, other.is_dead);
        }
    };

    uint32_t add(Block block, std::optional<Copy> copy)
    {
        result_.code.blocks.push_back(std::move(block));
        result_.origins.push_back(copy ? copy->block : none);
        copies_.push_back(copy);
        return uint32_t(copies_.size() - 1);
    }
    uint32_t find(const Copy &copy)
    {
        const auto found = numbers_.find(copy);
        if (found != numbers_.end())
            return found->second;
        const uint32_t number = add({}, copy);
        numbers_.emplace(copy, number);
        return number;
    }

    void fill(uint32_t number, const Copy &copy)
    {
        Block block = code_.blocks[copy.block];
        if (copy.is_dead)
        {
            block = begin(copy.block);
        }
        else
            for (uint32_t way = 0; way < block.targets.size(); ++way)
                block.targets[way].block = lead(copy, way);
        result_.code.blocks[number] = std::move(block);
    }

    // Where a way of a copy goes.
    uint32_t lead(const Copy &from, uint32_t way)
    {
        const Block::Target &old = code_.blocks[from.block].targets[way];
        if (old.is_impossible)
            return find({old.block, none, none, true});
        for (uint32_t number = 0; number < keys_.size(); ++number)
        {
            const Key &key = keys_[number];
            if (key.head != old.block)
                continue;
            const uint32_t state = from.key == number ? from.state : none;
            const auto next = key.next.find({state, from.block, way});
            return next == key.next.end() ? find({old.block, none, none, false})
                                          : choose(number, next->second, 0);
        }
        const bool stays = from.key != none && keys_[from.key].loop.count(old.block) != 0 &&
                           keys_[from.key].taken.count({from.state, from.block, way}) != 0;
        return stays ? find({old.block, from.key, from.state, false})
                     : find({old.block, none, none, false});
    }

    // A block without an instruction, at the address of another one.
    Block begin(uint32_t block) const
    {
        Block result;
        if (!code_.blocks[block].marks.empty())
            result.marks.push_back({code_.blocks[block].marks[0].address, 0, 0});
        return result;
    }

    // Compares one part after the other, and goes to the copy for the state, or to the loop as
    // it was.
    uint32_t choose(uint32_t number, const std::vector<uint32_t> &states, size_t at)
    {
        const Key &key = keys_[number];
        if (at == key.parts.size())
            return enter(number, states.at(0));
        const Part &part = key.parts[at];
        std::vector<std::pair<Term, std::vector<uint32_t>>> groups;
        for (uint32_t state : states)
        {
            const Term value = key.states[state][at];
            const auto found = std::find_if(groups.begin(), groups.end(), [&](const auto &group)
                                            { return group.first == value; });
            if (found == groups.end())
                groups.push_back({value, {state}});
            else
                found->second.push_back(state);
        }
        uint32_t next = find({key.head, none, none, false});
        Block table = begin(key.head);
        for (const auto &[value, group] : groups)
        {
            const uint32_t target = choose(number, group, at + 1);
            if (value->op == Op::number)
            {
                table.targets.push_back({target, {value->value}});
                continue;
            }
            Block block = begin(key.head);
            Builder b(result_.code, block);
            block.value = b.calculate(Op::equal, read(b, part), write(b, part, value));
            block.end = Block::End::branch;
            block.targets = {{target, {}}, {next, {}}};
            next = add(std::move(block), std::nullopt);
        }
        if (table.targets.empty())
            return next;
        Builder b(result_.code, table);
        table.value = read(b, part);
        table.end = Block::End::table;
        table.targets.push_back({next, {}});
        return add(std::move(table), std::nullopt);
    }

    // The parts have the numbers of the state here. To write them again changes nothing, and
    // shows what they are.
    uint32_t enter(uint32_t number, uint32_t state)
    {
        const auto known = entries_.find({number, state});
        if (known != entries_.end())
            return known->second;
        const Key &key = keys_[number];
        Block block = begin(key.head);
        Builder b(result_.code, block);
        for (size_t at = 0; at < key.parts.size(); ++at)
        {
            const Part &part = key.parts[at];
            const uint32_t value = write(b, part, key.states[state][at]);
            if (part.slot)
                b.store(find_slot(b, part), value);
            else
                b.write(part.place.offset, value);
        }
        block.end = Block::End::go;
        block.targets = {{find({key.head, number, state, false}), {}}};
        const uint32_t result = add(std::move(block), std::nullopt);
        entries_.emplace(std::pair(number, state), result);
        return result;
    }

    uint32_t find_slot(Builder &b, const Part &part) const
    {
        return b.move(b.read({code_.stack_pointer, code_.address_bits / 8}), uint64_t(*part.slot));
    }
    uint32_t read(Builder &b, const Part &part) const
    {
        return part.slot ? b.load(find_slot(b, part), part.place.size * 8) : b.read(part.place);
    }
    static uint32_t write(Builder &b, const Part &part, Term value)
    {
        const uint32_t bits = part.place.size * 8;
        if (value->op == Op::number)
            return b.number(bits, value->value);
        return b.address(value->op == Op::address ? value->value
                                                  : value->of[0]->value + value->of[1]->value);
    }

    const Code &code_;
    const std::vector<Key> &keys_;
    Split result_;
    std::map<Copy, uint32_t> numbers_;
    // By their number. Blocks that only compare are no copies.
    std::vector<std::optional<Copy>> copies_;
    std::map<std::pair<uint32_t, uint32_t>, uint32_t> entries_;
};
} // namespace

std::optional<Split> split_loops(const Code &code, Model &model, const std::set<uint32_t> &refused,
                                 const SplitOptions &options)
{
    const Graph graph = make_graph(code);
    const std::vector<bool> acting = find_acting(code);
    const std::vector<Tests> tests = list_tests(model);
    std::vector<Key> keys;
    size_t copies = code.blocks.size();
    for (uint32_t node : graph.order())
    {
        // The outer one of two loops comes first. The other one has its turn next time.
        const auto touches = [&](const Key &key) { return key.loop.count(node) != 0; };
        if (!model.nodes[node].is_reached || !graph.is_head(node) || graph.is_ambiguous(node) ||
            refused.count(node) != 0 || std::any_of(keys.begin(), keys.end(), touches) ||
            copies >= options.most_blocks)
            continue;
        model.terms.deadline.check();
        std::optional<Key> key =
            Finder(code, model, graph, acting, tests, options, copies).find(node);
        if (!key || std::any_of(keys.begin(), keys.end(),
                                [&](const Key &other) { return key->loop.count(other.head) != 0; }))
            continue;
        copies += key->copies;
        keys.push_back(std::move(*key));
    }
    if (keys.empty())
        return std::nullopt;
    return Copies(code, keys).run();
}
} // namespace chernobog::symbolic

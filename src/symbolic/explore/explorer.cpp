#include "explorer.hpp"
#include "cases.hpp"
#include "graph.hpp"
#include <algorithm>
#include <limits>
#include <stdexcept>
#include <tuple>

namespace chernobog::symbolic
{
namespace
{
// The bytes below the address of a frame that belong to it. There are more when the function uses
// more. What is further below can be anything, such as the memory of another thread.
constexpr uint64_t least_frame = 4096, most_frame = uint64_t(1) << 30;
// Somebody else has an address in an object, and nobody knows which.
constexpr int64_t anywhere = std::numeric_limits<int64_t>::min();

// How the value of a register or a place in memory changes from round to round.
struct Shape
{
    Variable::Kind kind = Variable::Kind::value;
    // For `rounds`: what each round adds.
    uint64_t step = 0;
    // For `distance`: the object, by its name.
    std::string object;
    // For `value`: the number of bits that can be something else than zero, how many of the
    // lowest ones cannot, and the objects it can point to.
    uint32_t width = 0, aligned = 0;
    std::set<std::string> origins;
    // For `value`: where all numbers are, when that is known and more than the bits tell, and
    // how often that has changed. The comparison leaves both out.
    std::optional<Range> range;
    uint32_t range_changes = 0;

    bool operator==(const Shape &other) const
    {
        return kind == other.kind && step == other.step && object == other.object &&
               width == other.width && aligned == other.aligned && origins == other.origins;
    }
};

std::string to_text(const Shape &shape)
{
    switch (shape.kind)
    {
    case Variable::Kind::rounds:
        return std::to_string(int64_t(shape.step)) + " for each round";
    case Variable::Kind::distance:
        return "a distance to " + shape.object;
    default:
        return "a value of " + std::to_string(shape.width) + " bits, " +
               std::to_string(shape.aligned) + " of them zero, with pointers to " +
               std::to_string(shape.origins.size()) + " objects" +
               (shape.range ? ", from " + std::to_string(shape.range->start) + " to " +
                                  std::to_string(shape.range->last())
                            : "");
    }
}

struct Slot
{
    Change::Place place;
    Shape shape;
};

// What a loop changes, as far as it is known. It only grows.
struct Head
{
    // By the first byte of the register, with the number of bytes.
    std::map<uint32_t, std::pair<uint32_t, Shape>> registers;
    // Places of the function alone, which have a variable, and other ones.
    std::vector<Slot> slots;
    std::vector<Change::Place> places;
    // How often one of them became larger.
    uint32_t growth = 0;
    bool has_everything_else = false;
    std::set<std::string> memory_origins;
    // The most rounds before one, when a condition tells.
    std::optional<uint64_t> limit;
    bool has_no_limit = false;
};

// The bytes of an object whose address can have been given away at once. A value that is there is
// no register that the function has saved.
struct Given
{
    std::string object;
    int64_t first = 0, last = 0;

    bool operator<(const Given &other) const
    {
        return std::tie(object, first, last) < std::tie(other.object, other.first, other.last);
    }
};

// What all passes know together. Addresses are terms of the model of the last pass.
struct Knowledge
{
    std::map<uint32_t, Head> heads;
    // The lowest byte of an object that somebody else can have the address of. Those above it
    // belong to it, too.
    std::map<std::string, int64_t> escaped;
    std::set<Given> given;
    // Variables that somebody else gets, with a number that is added to them. Each address that
    // such a variable has on the way to its node is given away.
    std::set<std::pair<std::string, uint64_t>> given_variables;
    uint64_t frame = least_frame;
    // Nodes that only edges back lead to.
    std::set<uint32_t> entered;
    // Take no more chances: loops change everything.
    bool is_coarse = false;
    bool has_changed = false;
};

// The same term with inputs of the same names.
class Copier
{
  public:
    Copier(Terms &to, const Terms &from) : to_(to), from_(from) {}

    const Terms &from() const { return from_; }
    Term copy(Term root)
    {
        for (Term term : list_terms({root}))
            if (copied_.count(term) == 0)
                copied_.emplace(term, copy_one(term));
        return copied_.at(root);
    }

  private:
    Term copy_one(Term term)
    {
        std::vector<Term> of;
        for (Term operand : term->of)
            of.push_back(copied_.at(operand));
        switch (term->op)
        {
        case Op::number:
            return to_.number(from_.number_of(term));
        case Op::input:
            return to_.input(from_.name_of(term), term->bits);
        case Op::memory:
            return to_.memory(from_.name_of(term));
        case Op::named:
            return to_.named(from_.name_of(term), term->bits, std::move(of));
        default:
            return to_.make(term->op, term->bits, std::move(of), term->value);
        }
    }

    Terms &to_;
    const Terms &from_;
    std::unordered_map<Term, Term> copied_;
};

// Executes the function once with what is known, and adds what is new to it.
class Pass : public Effects
{
  public:
    Pass(const Code &code, const ExploreOptions &options, const Graph &graph,
         const std::vector<std::vector<bool>> &live, Knowledge &known, const Model *last)
        : code_(code), options_(options), graph_(graph), live_(live), known_(known),
          registers_(list_large_registers(code)), model_(std::make_unique<Model>(code)),
          t_(model_->terms), work_(code.blocks.size()), frame_(known.frame)
    {
        t_.deadline = options.deadline;
        model_->regions.add_object(model_->stack, frame_, code.address_bits / 8);
        if (last)
            copier_.emplace(t_, last->terms);
    }

    std::unique_ptr<Model> run()
    {
        known_.has_changed = false;
        for (uint32_t node : graph_.order())
            if (enter(node))
            {
                const Block &block = code_.blocks[node];
                ModelNode &entry = model_->nodes[node];
                entry.start = entry.end;
                State state = *entry.end;
                StepTerms steps(code_, block, state, *this);
                steps.run();
                entry.end = state;
                for (Reading &each : entry.readings)
                    if (const Step &step = block.steps[each.step]; step.op == Op::outside)
                        for (uint32_t operand : code_.names[size_t(step.value)].of)
                            each.of.push_back(steps.value_of(operand));
                for (uint32_t at = 0; at < block.steps.size(); ++at)
                    if (const Step &step = block.steps[at]; step.op == Op::write)
                    {
                        const Term value = steps.value_of(step.of[0]);
                        const Place place{uint32_t(step.value), value->bits / 8u};
                        entry.writings.push_back({at, place, value});
                    }
                leave(block, steps);
                if (work_[node].ranges)
                    work_[node].ranges->forget();
            }
        give_variables();
        // Nothing leads there at the moment, and the terms of the last pass are gone after this one.
        for (auto &[node, head] : known_.heads)
            if (!work_[node].start)
            {
                head.slots.clear();
                head.places.clear();
            }
        std::vector<uint32_t> heads;
        for (uint32_t node : graph_.order())
        {
            if (!model_->nodes[node].is_reached)
                continue;
            if (begins_anew(node))
                heads.push_back(node);
            // Only edges back can lead to a node that nothing else has reached before.
            for (const ModelEdge &edge : model_->nodes[node].edges)
                if (!model_->nodes[edge.target].is_reached && edge.goes_back &&
                    known_.entered.insert(edge.target).second)
                    learn("node " + std::to_string(edge.target) + " is reached");
        }
        for (uint32_t node : heads)
            compare(node);
        // Limits follow from everything else.
        if (!known_.has_changed)
            for (uint32_t node : heads)
                compare_limit(node);
        // Another pass begins from the start.
        if (known_.has_changed)
            return std::move(model_);
        for (uint32_t node : graph_.order())
            if (model_->nodes[node].is_reached)
            {
                // A node that was not reached has facts that cannot hold together.
                std::vector<ModelEdge> &edges = model_->nodes[node].edges;
                edges.erase(std::remove_if(edges.begin(), edges.end(), [&](const ModelEdge &edge)
                                           { return !model_->nodes[edge.target].is_reached; }),
                            edges.end());
                for (ModelEdge &edge : edges)
                    finish(node, edge);
            }
        return std::move(model_);
    }

    Term load(uint32_t step, State &state, Term address, uint32_t bits) override
    {
        // No store and no call changes a constant place.
        const bool is_constant = is_constant_place(address, bits / 8);
        const Term value = is_constant
                               ? t_.load(model_->start.memory, address, bits)
                               : model_->changes.load(state.memory, address, bits, ranges());
        ModelNode &entry = model_->nodes[node_];
        entry.readings.push_back(
            {step, uint32_t(entry.effects.size()), value, address, {}, is_constant});
        return value;
    }

    void store(uint32_t step, State &state, Term address, Term value) override
    {
        const uint32_t size = value->bits / 8u;
        Effect effect;
        effect.step = step;
        effect.address = address;
        effect.value = value;
        effect.before = state.memory;
        state.memory = t_.store(state.memory, address, value);
        effect.after = state.memory;
        model_->nodes[node_].effects.push_back(std::move(effect));

        find_overwritten(step, address, size);

        Write write;
        write.place = {address, size};
        use_frame(address);
        write.own = find_own_place(address, size);
        if (!write.own)
            for (Term object : model_->regions.find_origins(address))
            {
                const int64_t from = find_reached(address, object);
                write.reached.push_back({address_in(object, from), uint32_t(-from)});
            }
        work_[node_].writes.push_back(write);
        // Whoever can read the place knows the address.
        const std::set<Term, IsOlder> origins = model_->regions.find_origins(value);
        if (!origins.empty() && (!write.own || is_escaped(*write.own)))
            escape(value);
        // Others keep what is in registers for the caller.
        const std::optional<int64_t> place = write.own ? find_lowest(address) : std::nullopt;
        if (value->op == Op::input && model_->defined_in.count(value) == 0 && place &&
            *place % (code_.address_bits / 8) == 0)
            saved_.push_back({address, size, value});
    }

    void call(uint32_t step, State &state, const Call &called, Term target,
              const std::vector<Term> &arguments) override
    {
        Effect effect;
        effect.kind = Effect::Kind::call;
        effect.step = step;
        effect.call = &called;
        effect.target = target;
        effect.arguments = arguments;
        effect.before = state.memory;
        for (Term argument : arguments)
            escape(argument);
        for (const Place &place : called.more)
        {
            effect.more.emplace_back(place, state.read(place));
            escape(effect.more.back().second);
        }
        const auto is_known = [&](const Place &place)
        {
            return std::any_of(called.more.begin(), called.more.end(),
                               [&](const Place &other) { return other.contains(place); });
        };
        for (const Place &place : list_argument_registers(code_, called))
            if (const Term value = state.read(place);
                !is_known(place) && model_->regions.find_origins(value).count(model_->stack) != 0 &&
                std::find(arguments.begin(), arguments.end(), value) == arguments.end())
            {
                escape(value);
                effect.others.emplace_back(place, value);
            }
        std::set<Term, IsOlder> origins;
        for (const auto &[name, lowest] : known_.escaped)
            origins.insert(t_.input(name, code_.address_bits));
        if (called.writes_memory)
            change_by_call(step, state, called, origins);
        effect.after = state.memory;
        const auto forget = [&](Place place, const char *what)
        {
            // No number has more bits.
            for (uint32_t at = 0; at < place.size; at += Number::most_bits / 8)
            {
                const uint32_t size = std::min(place.size - at, Number::most_bits / 8);
                const Term result =
                    define(what + std::to_string(place.offset + at) + at_step(step), size * 8);
                model_->regions.add_origin(result, origins);
                results_.insert(result);
                state.write(place.offset + at, result);
                effect.results.push_back({{place.offset + at, size}, result});
            }
        };
        for (const Place &place : called.results)
            forget(place, "result");
        for (const Place &place : called.spoiled)
            forget(place, "spoiled");
        model_->nodes[node_].effects.push_back(std::move(effect));
    }

    Term invent(uint32_t step, State &, const std::string &name, uint32_t bits) override
    {
        const Term value = define(name + at_step(step), bits);
        ModelNode &entry = model_->nodes[node_];
        entry.readings.push_back({step, uint32_t(entry.effects.size()), value, nullptr, {}, false});
        return value;
    }

  private:
    // A store or a call.
    struct Write
    {
        Change::Place place;
        // Where it is when it belongs to the function alone, with a number for the address.
        std::optional<Change::Place> own;
        // Otherwise, the parts of objects that the address can lead to.
        std::vector<Change::Place> reached;
        // A call can write to everything else, too.
        bool has_everything_else = false;
    };
    struct Saved
    {
        Term address = nullptr;
        uint32_t size = 0;
        Term value = nullptr;
    };
    struct Work
    {
        std::vector<Write> writes;
        std::unordered_set<Term> given;
        std::unique_ptr<Ranges> ranges;
        // For the start of a loop: the state without what the loop changes, and with it.
        std::optional<State> outside, start;
        // For each of `registers_`, when somebody has asked: the objects to which the value at the
        // end can point.
        std::vector<std::optional<Regions::Origins>> origins;
    };

    // Another pass has to use this.
    void learn(const std::string &what)
    {
        known_.has_changed = true;
        if (options_.explain)
            options_.explain(what);
    }
    std::string at_step(uint32_t step) const
    {
        return "@" + std::to_string(node_) + "." + std::to_string(step);
    }
    Term define(const std::string &name, uint32_t bits, uint64_t zeros = 0, uint64_t ones = 0)
    {
        const Term term = t_.input(name, bits, zeros, ones);
        model_->defined_in[term] = node_;
        return term;
    }
    Ranges &ranges() { return ranges_at(node_); }
    // Under all facts of a node. Those of its dominators have their own already, or get them.
    Ranges &ranges_at(uint32_t node)
    {
        std::vector<uint32_t> open;
        for (uint32_t at = node; at != ModelNode::none && !work_[at].ranges;
             at = model_->nodes[at].dominator)
            open.push_back(at);
        for (size_t number = open.size(); number-- != 0;)
        {
            const ModelNode &entry = model_->nodes[open[number]];
            const Ranges *before =
                entry.dominator == ModelNode::none ? nullptr : work_[entry.dominator].ranges.get();
            const bool tells =
                !entry.facts.empty() || (before && before->place() != Ranges::everywhere);
            work_[open[number]].ranges = std::make_unique<Ranges>(
                entry.facts, before, tells ? open[number] : Ranges::everywhere);
        }
        return *work_[node].ranges;
    }
    Term address_in(Term object, int64_t distance) { return t_.add(object, uint64_t(distance)); }

    // The addresses of the database that one in the program can be, when something limits them.
    std::optional<Range> find_in_program(Term address)
    {
        Sum distance(address->bits);
        distance.add(t_, address);
        const auto base =
            std::find_if(distance.factors.begin(), distance.factors.end(),
                         [](const auto &each) { return each.first->op == Op::address; });
        if (base == distance.factors.end() || base->second != Number(address->bits, 1))
            return std::nullopt;
        distance.factors.erase(base);
        const Range range = ranges().range_of(distance);
        return range.wraps() || range.length >= mask_of(32) ? std::nullopt : std::optional(range);
    }
    // Whether all bytes that an address can reach never change.
    bool is_constant_place(Term address, uint32_t size)
    {
        if (code_.constants.empty())
            return false;
        const std::optional<Range> range = find_in_program(address);
        return range && code_.find_constant(range->start, range->length + size);
    }
    // Somebody has said that a place always has the same value, and the function can change it.
    void find_overwritten(uint32_t step, Term address, uint32_t size)
    {
        if (code_.fixed.empty() || model_->overwritten)
            return;
        const std::optional<Range> range = find_in_program(address);
        for (const Fixed &each : code_.fixed)
            if (each.kind == Fixed::Kind::constant && range &&
                range->start < each.address + each.size() && each.address < range->last() + size)
                model_->overwritten = Model::Overwritten{node_, step, each.address};
    }

    // Memory that belongs to the function alone.

    // The bytes that an address can reach. Without a limit, they are the whole object.
    std::optional<Change::Place> find_own_place(Term address, uint32_t size)
    {
        if (!model_->regions.is_private(address, size, &ranges()))
            return std::nullopt;
        const Location location = *model_->regions.locate(address, size, &ranges());
        if (location.is_inside)
            return Change::Place{t_.add(location.object, location.distance.start),
                                 uint32_t(location.distance.length + size)};
        return Change::Place{address_in(location.object, -int64_t(frame_)), uint32_t(frame_)};
    }
    // The next pass counts all bytes from here as part of the frame.
    void use_frame(Term address)
    {
        const std::optional<Location> location = model_->regions.locate(address, 1, &ranges());
        if (!location || location->object != model_->stack || location->distance.length > frame_)
            return;
        const uint32_t unused = 64 - code_.address_bits;
        const int64_t lowest = int64_t(location->distance.start << unused) >> unused;
        if (lowest >= -int64_t(known_.frame) || lowest < -int64_t(most_frame))
            return;
        while (lowest < -int64_t(known_.frame))
            known_.frame *= 2;
        learn("the frame has " + std::to_string(known_.frame) + " bytes");
    }
    std::optional<int64_t> find_lowest(Term address)
    {
        const std::optional<Location> location = model_->regions.locate(address, 1, &ranges());
        if (!location || !location->is_inside)
            return std::nullopt;
        const uint32_t unused = 64 - code_.address_bits;
        return int64_t(location->distance.start << unused) >> unused;
    }
    bool is_escaped(const Change::Place &own)
    {
        const std::optional<Location> location = model_->regions.locate(own.address, own.size);
        const auto found = known_.escaped.find(t_.name_of(location->object));
        return found != known_.escaped.end() &&
               *find_lowest(own.address) + int64_t(own.size) > found->second;
    }
    // Somebody else gets the value.
    void escape(Term value)
    {
        // What this node has given away already is in many choices.
        if (!work_[node_].given.insert(value).second || model_->regions.find_origins(value).empty())
            return;
        if (value->op == Op::choose)
        {
            escape(value->of[1]);
            escape(value->of[2]);
            return;
        }
        const bool has_number =
            value->op == Op::add && value->of.size() == 2 && value->of.back()->op == Op::number;
        if (const Term variable = has_number ? value->of[0] : value;
            variable->op == Op::input && model_->defined_in.count(variable) != 0 &&
            results_.count(variable) == 0)
            known_.given_variables.emplace(t_.name_of(variable),
                                           has_number ? value->of.back()->value : 0);
        const std::optional<int64_t> lowest = find_lowest(value);
        const uint64_t length =
            lowest ? model_->regions.locate(value, 1, &ranges())->distance.length : 0;
        for (Term object : model_->regions.find_origins(value))
        {
            const int64_t from = lowest ? *lowest : anywhere;
            const auto [found, is_new] = known_.escaped.emplace(t_.name_of(object), from);
            const bool is_exact =
                lowest &&
                known_.given.insert({t_.name_of(object), from, from + int64_t(length)}).second;
            if (!is_new && !is_exact && from >= found->second)
                continue;
            found->second = std::min(from, found->second);
            learn("node " + std::to_string(node_) + " gives away " + t_.name_of(object) +
                  (from == anywhere ? "" : " from " + std::to_string(from)));
        }
    }

    // The addresses that variables have when somebody else gets them. One that a loop has changed
    // is not among them, because it can be any.
    void give_variables()
    {
        // One of them can get the value of another one.
        for (size_t count = 0; count != known_.given_variables.size();)
        {
            count = known_.given_variables.size();
            for (uint32_t node : graph_.order())
                for (const ModelEdge &edge : model_->nodes[node].edges)
                    for (const Variable &variable : model_->nodes[edge.target].variables)
                        if (variable.kind == Variable::Kind::value)
                            give_variable(node, variable);
        }
    }
    void give_variable(uint32_t node, const Variable &variable)
    {
        const std::string name = t_.name_of(variable.term);
        auto at = known_.given_variables.lower_bound({name, 0});
        if (at == known_.given_variables.end() || at->first != name)
            return;
        node_ = node;
        const Term value = value_at_end(variable);
        if (value->op != Op::input && !find_lowest(value))
            return;
        for (; at != known_.given_variables.end() && at->first == name; ++at)
            escape(t_.add(value, at->second));
    }
    // What a variable gets from the node that was executed.
    Term value_at_end(const Variable &variable)
    {
        const State &end = *model_->nodes[node_].end;
        return variable.address ? t_.load(end.memory, variable.address, variable.place->size * 8)
                                : end.read(*variable.place);
    }

    // The lowest byte of an object that a store through this address can change, below the
    // address of the object. What came from a call knows only what was given away.
    int64_t find_reached(Term address, Term object)
    {
        const std::optional<Location> location = model_->regions.locate(address, 1, &ranges());
        if (location && location->object == object && location->is_inside)
            return std::min<int64_t>(*find_lowest(address), -1);
        const auto found = known_.escaped.find(t_.name_of(object));
        if (results_.count(address) == 0 || found == known_.escaped.end())
            return -int64_t(frame_);
        return std::clamp<int64_t>(found->second, -int64_t(frame_), -1);
    }

    // Whether somebody else got the address of one of these bytes.
    bool is_given(Term object, int64_t from, uint32_t size) const
    {
        return std::any_of(known_.given.begin(), known_.given.end(),
                           [&](const Given &given)
                           {
                               return given.object == t_.name_of(object) && given.last >= from &&
                                      given.first < from + int64_t(size);
                           });
    }

    // Whether a call leaves alone the register that had this value at the start.
    bool keeps(const Call &called, Term value) const
    {
        for (const Register *each : registers_)
            if (model_->start.read(each->place) == value)
            {
                const auto touches = [&](const Place &place)
                { return place.overlaps(each->place); };
                return std::none_of(called.results.begin(), called.results.end(), touches) &&
                       std::none_of(called.spoiled.begin(), called.spoiled.end(), touches);
            }
        return false;
    }

    void change_by_call(uint32_t step, State &state, const Call &called,
                        const std::set<Term, IsOlder> &escaped)
    {
        Change change;
        change.before = state.memory;
        change.has_everything_else = change.is_call = true;
        const int64_t frame = int64_t(frame_);
        const auto add = [&](Term object, int64_t from, int64_t to)
        {
            if (from < to)
                change.places.push_back({address_in(object, from), uint32_t(to - from)});
        };
        // The frame of the other function is below.
        const Term stack = state.read({code_.stack_pointer, code_.address_bits / 8});
        use_frame(stack);
        int64_t top = 0;
        if (const std::optional<Location> found = model_->regions.locate(stack, 1, &ranges());
            found && found->object == model_->stack && found->is_inside)
        {
            const uint32_t unused = 64 - code_.address_bits;
            top = int64_t(found->distance.last() << unused) >> unused;
        }
        add(model_->stack, -frame, top);
        for (Term object : escaped)
        {
            int64_t from = std::max(known_.escaped.at(t_.name_of(object)), -frame);
            if (object == model_->stack)
                from = std::max(from, top);
            // It leaves alone what this function has saved for its caller.
            std::map<int64_t, uint32_t> kept;
            for (const Saved &saved : saved_)
            {
                if (!keeps(called, saved.value))
                    continue;
                const std::optional<Location> place =
                    model_->regions.locate(saved.address, saved.size);
                if (place && place->object == object && place->is_inside &&
                    place->distance.length == 0 &&
                    !is_given(object, *find_lowest(saved.address), saved.size) &&
                    t_.load(state.memory, saved.address, saved.size * 8) == saved.value)
                    kept[*find_lowest(saved.address)] = saved.size;
            }
            for (const auto &[at, size] : kept)
            {
                add(object, from, std::min<int64_t>(at, 0));
                from = std::max(from, at + int64_t(size));
            }
            add(object, from, 0);
        }
        const Term after = t_.memory("memory" + at_step(step));
        model_->defined_in[after] = node_;
        std::set<Term, IsOlder> origins = model_->regions.find_origins(state.memory);
        origins.insert(escaped.begin(), escaped.end());
        model_->regions.add_origin(after, origins);
        for (const Change::Place &place : change.places)
            work_[node_].writes.push_back({place, place, {}, false});
        Write others;
        others.has_everything_else = true;
        work_[node_].writes.push_back(others);
        model_->changes.add(after, std::move(change));
        state.memory = after;
    }

    // Ways through the function.

    const std::vector<uint32_t> &list_between(uint32_t node)
    {
        const auto found = between_.find(node);
        return found != between_.end()
                   ? found->second
                   : between_.emplace(node, graph_.list_between(node)).first->second;
    }

    // The values that a function has at the edges to a node, as one value for the node: the
    // conditions on the way from its dominator decide. Edges that go elsewhere have `other`,
    // or do not matter when that is nothing. A fact also has what was proved about the way.
    Term choose_by_way(uint32_t node, const std::function<Term(uint32_t, const ModelEdge &)> &value,
                       Term other, bool is_fact = false)
    {
        const std::vector<uint32_t> &between = list_between(node);
        std::unordered_map<uint32_t, Term> results;
        const auto decide = [&](uint32_t at)
        {
            Term result = other;
            const std::vector<ModelEdge> &edges = model_->nodes[at].edges;
            for (size_t number = edges.size(); number-- != 0;)
            {
                const ModelEdge &edge = edges[number];
                Term here = other;
                if (edge.target == node && !edge.goes_back)
                    here = value(at, edge);
                else if (!edge.goes_back)
                    if (const auto next = results.find(edge.target); next != results.end())
                        here = next->second;
                if (!here)
                    continue;
                if (is_fact && edge.proved)
                    here = t_.bit_and(edge.proved, here);
                result = result ? t_.choose(edge.condition, here, result) : here;
            }
            return result;
        };
        for (size_t number = between.size(); number-- != 0;)
            if (model_->nodes[between[number]].is_reached)
                results[between[number]] = decide(between[number]);
        return decide(graph_.dominator(node));
    }

    // Whether a node has variables: the start of a loop, and where conditions do not tell which
    // way execution came. There, every edge counts as one that goes back to the state that the
    // dominator has left.
    bool begins_anew(uint32_t node) const
    {
        return graph_.is_head(node) || graph_.is_ambiguous(node);
    }

    // The state at the start of a node. Returns whether anything leads there.
    bool enter(uint32_t node)
    {
        t_.deadline.check();
        node_ = node;
        ModelNode &entry = model_->nodes[node];
        entry.dominator = graph_.dominator(node);
        std::vector<uint32_t> from;
        if (node == graph_.order().front())
            entry.end = model_->start;
        else if (graph_.is_ambiguous(node))
        {
            // An earlier pass can have reached it, when less was known.
            if (!model_->nodes[entry.dominator].is_reached)
                return false;
            const std::vector<uint32_t> &before = graph_.before(node);
            if (known_.entered.count(node) == 0 &&
                std::none_of(before.begin(), before.end(),
                             [&](uint32_t each) { return leads_to(each, node); }))
                return false;
            entry.end = model_->nodes[entry.dominator].end;
        }
        else
        {
            for (uint32_t each : graph_.before(node))
                if (!graph_.goes_back(each, node) && leads_to(each, node))
                    from.push_back(each);
            if (from.empty())
                return false;
            // With many ways, a condition is long and tells little.
            const bool is_short = list_between(node).size() <= most_nodes_of_facts;
            const Term reached = is_short ? choose_by_way(
                                                node, [&](uint32_t, const ModelEdge &)
                                                { return t_.truth(true); }, t_.truth(false), true)
                                          : t_.truth(true);
            if (reached->op == Op::number && reached->value == 0)
                return false;
            if (reached->op != Op::number && reached->depth < most_depth_of_facts)
            {
                entry.facts.push_back(reached);
                work_[node].ranges.reset();
            }
            entry.end = *model_->nodes[from[0]].end;
            if (from.size() > 1)
                merge(node, from, *entry.end);
        }
        entry.is_reached = true;
        if (begins_anew(node))
            begin_loop(node, *entry.end);
        return true;
    }

    // Nobody asks for this register before it changes.
    void drop(uint32_t node, State &state, const Place &place)
    {
        state.write(place.offset,
                    define("unused" + std::to_string(place.offset) + "@" + std::to_string(node),
                           place.size * 8));
    }

    void merge(uint32_t node, const std::vector<uint32_t> &from, State &state)
    {
        const auto end_of = [&](uint32_t each) -> const State &
        { return *model_->nodes[each].end; };
        const State first = state;
        for (const Register *each : registers_)
        {
            const Place &place = each->place;
            if (std::all_of(from.begin(), from.end(),
                            [&](uint32_t other) { return first.shares(place, end_of(other)); }))
                continue;
            if (is_live(node, place))
                state.write(place.offset, choose_by_way(
                                              node, [&](uint32_t at, const ModelEdge &)
                                              { return end_of(at).read(place); }, nullptr));
            else
                drop(node, state, place);
        }
        if (std::any_of(from.begin(), from.end(),
                        [&](uint32_t other) { return end_of(other).memory != first.memory; }))
            state.memory = choose_by_way(
                node, [&](uint32_t at, const ModelEdge &) { return end_of(at).memory; }, nullptr);
    }

    bool is_live(uint32_t node, Place place) const
    {
        const auto first = live_[node].begin() + place.offset;
        return std::find(first, first + place.size, true) != first + place.size;
    }

    void leave(const Block &block, const StepTerms &steps)
    {
        const Term value = block.value == Step::none ? nullptr : steps.value_of(block.value);
        switch (block.end)
        {
        case Block::End::go:
            add_edge(block, 0, t_.truth(true));
            break;
        case Block::End::branch:
            add_edge(block, 0, value);
            add_edge(block, 1, t_.bit_not(value));
            break;
        case Block::End::table:
        {
            std::vector<Term> others;
            for (uint32_t way = 0; way + 1 < block.targets.size(); ++way)
            {
                std::vector<Term> none;
                for (uint64_t each : block.targets[way].values)
                    none.push_back(t_.bit_not(t_.equal(value, t_.number(value->bits, each))));
                others.insert(others.end(), none.begin(), none.end());
                add_edge(block, way, t_.bit_not(all_of(std::move(none))));
            }
            add_edge(block, uint32_t(block.targets.size() - 1), all_of(std::move(others)));
            break;
        }
        case Block::End::computed:
            jump(block, value);
            break;
        case Block::End::stop:
            break;
        }
        ModelNode &entry = model_->nodes[node_];
        // Nothing else is possible.
        if (entry.edges.size() == 1 && entry.leave == ModelNode::Leave::no)
        {
            ModelEdge &only = entry.edges[0];
            if (!entry.impossible.empty() || entry.leave_condition)
                only.proved = only.condition;
            only.condition = t_.truth(true);
        }
    }

    void add_edge(const Block &block, uint32_t way, Term condition)
    {
        condition = decide(condition);
        if (condition->op == Op::number && condition->value == 0)
            return;
        const Block::Target &target = block.targets.at(way);
        ModelEdge edge;
        edge.target = target.block;
        edge.way = way;
        edge.condition = condition;
        ModelNode &entry = model_->nodes[node_];
        if (target.is_impossible)
        {
            entry.impossible.push_back(std::move(edge));
            return;
        }
        edge.goes_back = graph_.goes_back(node_, target.block);
        entry.edges.push_back(std::move(edge));
    }

    void jump(const Block &block, Term value)
    {
        // The numbers of an index tell where a table leads.
        std::unordered_map<Term, Term> cases;
        if (!block.targets.empty())
            for (const Case &each : list_cases(t_, ranges(), value, most_cases))
                cases[each.value] = each.condition;
        const bool has_cases = !cases.empty();
        std::vector<Term> none;
        for (uint32_t way = 0; way < block.targets.size(); ++way)
        {
            const Block &target = code_.blocks[block.targets[way].block];
            const Term start = t_.address(value->bits, target.marks.at(0).address);
            Term condition = has_cases ? t_.truth(false) : t_.equal(value, start);
            if (const auto found = cases.find(start); found != cases.end())
            {
                condition = found->second;
                cases.erase(found);
            }
            add_edge(block, way, condition);
            none.push_back(t_.bit_not(condition));
        }
        const Term others = decide(all_of(std::move(none)));
        if ((has_cases && cases.empty()) || (others->op == Op::number && others->value == 0))
            return;
        ModelNode &entry = model_->nodes[node_];
        entry.leave_condition = others;
        if (block.has_all_targets)
            return;
        entry.leave =
            value == model_->return_address ? ModelNode::Leave::returns : ModelNode::Leave::jumps;
        entry.leave_target = value;
    }

    Term all_of(std::vector<Term> conditions)
    {
        if (conditions.empty())
            return t_.truth(true);
        return conditions.size() == 1 ? conditions[0]
                                      : t_.make(Op::bit_and, 1, std::move(conditions));
    }

    // A number when the facts tell the condition.
    Term decide(Term condition)
    {
        if (condition->op == Op::number)
            return condition;
        const Range range = ranges().range_of(condition);
        return range.length == 0 ? t_.truth(range.start != 0) : condition;
    }

    // Loops.

    void begin_loop(uint32_t node, State &state)
    {
        ModelNode &entry = model_->nodes[node];
        for (const Register *each : registers_)
            if (!is_live(node, each->place))
                drop(node, state, each->place);
        work_[node].outside = state;
        const std::string at = "@" + std::to_string(node);
        const auto found = known_.heads.find(node);
        if (found == known_.heads.end())
        {
            work_[node].start = state;
            return;
        }
        Head &head = found->second;
        // The addresses are terms of the last pass, and can depend on what an outer loop had
        // there. This pass compares what is written anyway.
        const auto is_gone = [&](Change::Place &place)
        {
            place.address = exists(place.address) ? copier_->copy(place.address) : nullptr;
            return !place.address;
        };
        head.slots.erase(std::remove_if(head.slots.begin(), head.slots.end(),
                                        [&](Slot &slot) { return is_gone(slot.place); }),
                         head.slots.end());
        head.places.erase(std::remove_if(head.places.begin(), head.places.end(), is_gone),
                          head.places.end());
        const auto build =
            [&](const Shape &shape, const std::string &name, Term old, Variable variable)
        {
            const Term value = make_value(shape, name, old, variable);
            entry.variables.push_back(variable);
            return value;
        };
        for (const auto &[offset, about] : head.registers)
        {
            Variable variable;
            variable.place = Place{offset, about.first};
            state.write(offset, build(about.second, "register" + std::to_string(offset) + at,
                                      state.read(*variable.place), variable));
        }
        if (!head.slots.empty() || !head.places.empty() || head.has_everything_else)
        {
            const Term before = state.memory, memory = t_.memory("memory" + at);
            model_->defined_in[memory] = node;
            entry.memory = memory;
            Change change;
            change.before = before;
            change.places = head.places;
            change.has_everything_else = head.has_everything_else;
            for (const Slot &slot : head.slots)
                change.places.push_back(slot.place);
            model_->regions.add_origin(memory, find_objects(head.memory_origins));
            model_->changes.add(memory, std::move(change));
            state.memory = memory;
            for (size_t number = 0; number < head.slots.size(); ++number)
            {
                const Slot &slot = head.slots[number];
                Variable variable;
                variable.address = slot.place.address;
                variable.place = Place{0, slot.place.size};
                const Term old =
                    model_->changes.load(before, slot.place.address, slot.place.size * 8, ranges());
                const Term value =
                    build(slot.shape, "slot" + std::to_string(number) + at, old, variable);
                state.memory = t_.store(state.memory, slot.place.address, value);
            }
        }
        // One variable for the rounds is enough.
        auto &variables = entry.variables;
        std::stable_partition(variables.begin(), variables.end(), [](const Variable &each)
                              { return each.kind != Variable::Kind::rounds; });
        const auto rounds =
            std::find_if(variables.begin(), variables.end(),
                         [](const Variable &each) { return each.kind == Variable::Kind::rounds; });
        if (rounds != variables.end())
        {
            variables.erase(rounds + 1, variables.end());
            if (head.limit)
            {
                entry.facts.push_back(
                    t_.bit_not(t_.below(t_.number(64, *head.limit), variables.back().term)));
                work_[node].ranges.reset();
            }
        }
        work_[node].start = state;
    }

    // Whether all inputs in a term of the last pass have a value here. Before that, nobody may
    // ask where they come from.
    bool exists(Term term)
    {
        for (Term each : list_terms({term}))
        {
            if (each->op != Op::input && each->op != Op::memory)
                continue;
            const std::string &name = copier_->from().name_of(each);
            const Term here = each->op == Op::input ? t_.input(name, each->bits) : t_.memory(name);
            if (name.find('@') != std::string::npos && model_->defined_in.count(here) == 0)
                return false;
        }
        return true;
    }

    std::set<Term, IsOlder> find_objects(const std::set<std::string> &names)
    {
        std::set<Term, IsOlder> found;
        for (const std::string &name : names)
            found.insert(t_.input(name, code_.address_bits));
        return found;
    }

    Term make_value(const Shape &shape, const std::string &name, Term old, Variable &variable)
    {
        const uint32_t bits = old->bits;
        variable.kind = shape.kind;
        if (shape.kind == Variable::Kind::rounds)
        {
            const Head &head = known_.heads.at(node_);
            uint64_t zeros = 0;
            if (head.limit)
                for (uint32_t bit = 63; bit != 0 && *head.limit >> bit == 0; --bit)
                    zeros |= uint64_t(1) << bit;
            variable.term = define("rounds@" + std::to_string(node_), 64, zeros);
            variable.place.reset();
            variable.address = nullptr;
            return t_.add(old, t_.multiply(t_.resize(variable.term, bits),
                                           t_.number(bits, shape.step & mask_of(bits))));
        }
        if (shape.kind == Variable::Kind::distance)
        {
            variable.term = define(name, bits);
            variable.object = t_.input(shape.object, bits);
            return t_.add(variable.object, variable.term);
        }
        variable.term = define(name, shape.width, mask_of(shape.aligned) & mask_of(shape.width));
        model_->regions.add_origin(variable.term, find_objects(shape.origins));
        if (shape.range)
        {
            const Term distance =
                t_.subtract(variable.term, t_.number(shape.width, shape.range->start));
            model_->nodes[node_].facts.push_back(
                t_.below(distance, t_.number(shape.width, shape.range->length + 1)));
            work_[node_].ranges.reset();
        }
        return t_.resize(variable.term, bits);
    }

    // What holds when execution takes an edge.
    static Term fact_of(const ModelEdge &edge)
    {
        return edge.proved ? edge.proved : edge.condition;
    }

    // The numbers that a term can have when execution goes from a node to this loop.
    Range range_before_loop(uint32_t from, Term term)
    {
        const auto [found, is_new] = before_loop_.try_emplace(from);
        if (is_new)
            for (const ModelEdge &edge : model_->nodes[from].edges)
                if (edge.target == node_)
                    found->second.push_back(Ranges({fact_of(edge)}, &ranges_at(from)));
        std::optional<Range> all;
        for (Ranges &each : found->second)
        {
            const Range one = range_with_tables(term, each);
            all = all ? symbolic::unite(*all, one) : one;
        }
        return all ? *all : Range::all(term->bits);
    }
    // The same as the range of a term, but a number from a table is one of those in it.
    Range range_with_tables(Term term, Ranges &ranges, uint32_t depth = 0)
    {
        constexpr uint32_t most_depth = 6;
        constexpr size_t most_entries = 256;
        const Range simple = ranges.range_of(term);
        if (depth >= most_depth)
            return simple;
        if (term->op == Op::zero_extend)
        {
            const Range inner = range_with_tables(term->of[0], ranges, depth + 1);
            return inner.wraps() || inner.length >= simple.length
                       ? simple
                       : Range{term->bits, inner.start, inner.length};
        }
        std::optional<Range> all;
        if (term->op == Op::choose)
            all = symbolic::unite(range_with_tables(term->of[1], ranges, depth + 1),
                                  range_with_tables(term->of[2], ranges, depth + 1));
        else if (term->op == Op::load && term->of[0] == model_->start.memory)
            for (const Case &each : list_cases(t_, ranges, term, most_entries))
            {
                if (each.value->op != Op::number)
                    return simple;
                const Range one = Range::one(term->bits, each.value->value);
                all = all ? symbolic::unite(*all, one) : one;
            }
        return all && all->length < simple.length ? *all : simple;
    }

    // Compares where a value is at the start of the first round, and at the end of all rounds, with
    // what is known.
    void compare_range(Shape &shape, const std::vector<uint32_t> &from, const std::string &name,
                       Term old, const std::function<Term(uint32_t)> &end_of)
    {
        // Ranges are for the indexes of tables and small numbers. Beyond that, they take many
        // passes and help nobody.
        constexpr uint64_t most_length = 4096;
        constexpr uint32_t most_changes = 2;
        constexpr size_t most_quick_ways = 16;
        if (shape.kind != Variable::Kind::value || shape.width == 1 || shape.width > 64 ||
            shape.range_changes > most_changes ||
            (options_.is_quick && from.size() > most_quick_ways))
            return;
        std::optional<Range> found;
        if (!known_.is_coarse)
        {
            const uint64_t most = mask_of(shape.width);
            // The bits that are always zero have no place in the variable.
            const auto fits = [&](const Range &range)
            {
                return range.length <= std::min(most_length, most - 1) &&
                       (range.bits == shape.width || range.is_within(0, most));
            };
            Range all = range_with_tables(old, ranges_at(node_));
            for (uint32_t each : from)
                if (fits(all))
                    all = symbolic::unite(all, range_before_loop(each, end_of(each)));
            if (fits(all))
                found = Range{shape.width, all.start, all.length};
        }
        if (found && shape.range)
            found = symbolic::unite(*found, *shape.range);
        // Both together can be all numbers, which is no fact.
        if (found && found->is_all())
            found.reset();
        if (found.has_value() == shape.range.has_value() &&
            (!found ||
             (found->start == shape.range->start && found->length == shape.range->length)))
            return;
        if (++shape.range_changes > most_changes)
            found.reset();
        if (!found && !shape.range)
            return;
        shape.range = found;
        learn("loop " + std::to_string(node_) + " changes " + name + " as " + to_text(shape));
    }

    // The bits of a term that can be something else than zero, as one of a few numbers: exact
    // ones would change with many passes.
    static uint32_t find_width(Term term)
    {
        if (term->bits <= 64)
            for (uint32_t each : {1u, 8u, 16u, 32u})
                if (each < term->bits && (~term->zeros & mask_of(term->bits) & ~mask_of(each)) == 0)
                    return each;
        return term->bits;
    }
    static uint32_t count_low_zeros(Term term)
    {
        uint32_t count = 0;
        while (term->bits <= 64 && count < std::min(6u, term->bits - 1u) &&
               ((term->zeros >> count) & 1) != 0)
            ++count;
        return count;
    }

    // What a register or place has at the start of a round, and at the end of it. Returns
    // nothing when both are the same.
    std::optional<Shape> compare(const std::optional<Shape> &known, Term old, Term start, Term end)
    {
        const auto locate = [&](Term term)
        {
            const std::optional<Location> found =
                term->bits == code_.address_bits ? model_->regions.locate(term, 1) : std::nullopt;
            return found ? found->object : nullptr;
        };
        const std::optional<Number> distance =
            end->bits <= 64 ? find_difference(t_, end, start) : std::nullopt;
        if (!known && start == end)
            return std::nullopt;
        if (!known_.is_coarse)
        {
            if (known && known->kind == Variable::Kind::rounds && distance &&
                distance->low() == known->step)
                return known;
            if (!known && distance && !graph_.is_ambiguous(node_))
            {
                Shape shape;
                shape.kind = Variable::Kind::rounds;
                shape.step = distance->low();
                return shape;
            }
            if ((!known || known->kind != Variable::Kind::value) && locate(end) && locate(old) &&
                locate(end) == locate(old))
            {
                Shape shape;
                shape.kind = Variable::Kind::distance;
                shape.object = t_.name_of(locate(end));
                return shape;
            }
        }
        Shape shape;
        shape.width = std::max(find_width(old), find_width(end));
        shape.aligned = std::min(count_low_zeros(old), count_low_zeros(end));
        for (Term each : {old, end})
            for (Term object : model_->regions.find_origins(each))
                shape.origins.insert(t_.name_of(object));
        if (known && known->kind == Variable::Kind::value)
        {
            shape.width = std::max(shape.width, known->width);
            shape.aligned = std::min(shape.aligned, known->aligned);
            shape.origins.insert(known->origins.begin(), known->origins.end());
            shape.range = known->range;
            shape.range_changes = known->range_changes;
            // With more bits, the largest number and 0 are not neighbours anymore.
            if (shape.range && shape.width != known->width && shape.range->wraps())
                shape.range.reset();
            if (shape.range)
                shape.range->bits = shape.width;
        }
        return shape;
    }

    // Adds what the rounds of a loop change and nobody knew.
    void compare(uint32_t node)
    {
        t_.deadline.check();
        node_ = node;
        const std::vector<uint32_t> from = list_last(node);
        if (from.empty())
            return;
        const Work &work = work_[node];
        Head &head = known_.heads[node];
        before_loop_.clear();
        for (size_t number = 0; number < registers_.size(); ++number)
        {
            const Place &place = registers_[number]->place;
            if (!is_live(node, place))
                continue;
            const auto known = head.registers.find(place.offset);
            if (known != head.registers.end() && has_all_bits(known->second, place.size))
            {
                // Only the objects to which the value can point are open. There can be very many
                // ways to a node, and most of the ways from one place are ways to all others.
                Regions::Origins origins = model_->regions.origins_of(work.outside->read(place));
                for (uint32_t each : from)
                    origins |= origins_at_end(each, number);
                Shape &shape = known->second.second;
                if (add_objects(shape.origins, origins))
                    learn("loop " + std::to_string(node) + " changes register " +
                          std::to_string(place.offset) + " as " + to_text(shape));
                continue;
            }
            for (uint32_t each : from)
                // What one round changes can stay the same in another one.
                if (const State &end = *model_->nodes[each].end;
                    head.registers.count(place.offset) != 0 || !work.start->shares(place, end))
                    compare_register(head, place, end);
        }
        std::vector<Change::Place> own, others, reached;
        bool has_everything_else = false;
        for (const Slot &slot : head.slots)
            own.push_back(slot.place);
        collect_writes(node, own, others, reached, has_everything_else);
        if (has_everything_else && !head.has_everything_else)
        {
            head.has_everything_else = true;
            learn("loop " + std::to_string(node) + " changes all memory of others");
        }
        for (const Change::Place &place : own)
            compare_place(head, from, place, true);
        for (const Change::Place &place : head.has_everything_else ? reached : others)
            compare_place(head, from, place, head.has_everything_else);
        for (auto &[offset, about] : head.registers)
        {
            const Place place{offset, about.first};
            compare_range(about.second, from, "register " + std::to_string(offset),
                          work.outside->read(place),
                          [&](uint32_t each) { return model_->nodes[each].end->read(place); });
        }
        for (Slot &slot : head.slots)
        {
            const auto load = [&](Term memory)
            { return t_.load(memory, slot.place.address, slot.place.size * 8); };
            compare_range(slot.shape, from, "a place", load(work.outside->memory),
                          [&](uint32_t each) { return load(model_->nodes[each].end->memory); });
        }
        if (!head.slots.empty() || !head.places.empty() || head.has_everything_else)
        {
            Regions::Origins origins = model_->regions.origins_of(work.outside->memory);
            for (uint32_t each : from)
                origins |= model_->regions.origins_of(model_->nodes[each].end->memory);
            if (add_objects(head.memory_origins, origins))
                learn("memory of loop " + std::to_string(node) + " has pointers to " +
                      std::to_string(head.memory_origins.size()) + " objects");
        }
    }

    // Whether a register has a variable about which nothing else can be learned than origins.
    static bool has_all_bits(const std::pair<uint32_t, Shape> &about, uint32_t size)
    {
        const Shape &shape = about.second;
        return about.first == size && shape.kind == Variable::Kind::value &&
               shape.width == size * 8 && shape.aligned == 0;
    }
    // Those of a register when a node is left.
    Regions::Origins origins_at_end(uint32_t node, size_t number)
    {
        std::vector<std::optional<Regions::Origins>> &all = work_[node].origins;
        all.resize(registers_.size());
        if (!all[number])
            all[number] = model_->regions.origins_of(
                model_->nodes[node].end->read(registers_[number]->place));
        return *all[number];
    }
    // Returns whether one of them is new.
    bool add_objects(std::set<std::string> &names, Regions::Origins origins) const
    {
        const size_t count = names.size();
        for (Term object : model_->regions.list_objects(origins))
            names.insert(t_.name_of(object));
        return names.size() != count;
    }

    // The nodes at the end of a round.
    std::vector<uint32_t> list_last(uint32_t head) const
    {
        std::vector<uint32_t> found;
        for (uint32_t each : graph_.before(head))
            if ((graph_.goes_back(each, head) || graph_.is_ambiguous(head)) && leads_to(each, head))
                found.push_back(each);
        return found;
    }
    bool leads_to(uint32_t from, uint32_t to) const
    {
        const ModelNode &node = model_->nodes[from];
        return node.is_reached &&
               std::any_of(node.edges.begin(), node.edges.end(),
                           [&](const ModelEdge &edge) { return edge.target == to; });
    }

    void compare_register(Head &head, Place whole, const State &end)
    {
        const Work &work = work_[node_];
        const auto known = head.registers.find(whole.offset);
        uint32_t size = known == head.registers.end() ? 1 : known->second.first;
        // The part at the end that stays the same is left out.
        while (size < whole.size)
        {
            const Place rest{whole.offset + size, whole.size - size};
            if (work.start->shares(rest, end) || work.start->read(rest) == end.read(rest))
                break;
            size = std::min(size * 2, whole.size);
        }
        const Place place{whole.offset, size};
        std::optional<Shape> shape;
        if (known != head.registers.end() && known->second.first == size)
            shape = known->second.second;
        const std::optional<Shape> now =
            compare(shape, work.outside->read(place), work.start->read(place), end.read(place));
        if (!now || (shape && *now == *shape))
            return;
        head.registers[whole.offset] = {size, *now};
        learn("loop " + std::to_string(node_) + " changes " + std::to_string(size) +
              " bytes of register " + std::to_string(whole.offset) + " as " + to_text(*now));
    }

    // The places that something in the loop writes to: those of the function alone, and others.
    // `reached` are the parts of objects that the addresses of the others can lead to.
    void collect_writes(uint32_t node, std::vector<Change::Place> &own,
                        std::vector<Change::Place> &others, std::vector<Change::Place> &reached,
                        bool &has_everything_else)
    {
        const std::vector<uint32_t> loop = graph_.list_loop(node);
        const std::unordered_set<uint32_t> nodes(loop.begin(), loop.end());
        std::unordered_set<Term> fixed;
        std::set<std::pair<uint32_t, uint32_t>> known;
        const auto add = [&](std::vector<Change::Place> &places, const Change::Place &place)
        {
            if (known.insert({place.address->number, place.size}).second)
                places.push_back(place);
        };
        for (const Change::Place &place : own)
            known.insert({place.address->number, place.size});
        for (uint32_t each : graph_.order())
        {
            if (nodes.count(each) == 0)
                continue;
            for (const Write &write : work_[each].writes)
            {
                if (!write.has_everything_else && is_fixed(write.place.address, nodes, fixed))
                    add(write.own ? own : others, write.place);
                else if (write.own)
                    add(own, *write.own);
                else
                    has_everything_else = true;
                for (const Change::Place &place : write.reached)
                    add(reached, place);
            }
        }
    }

    // Whether an address is the same in each round. `fixed` has terms that are.
    bool is_fixed(Term address, const std::unordered_set<uint32_t> &loop,
                  std::unordered_set<Term> &fixed)
    {
        std::vector<Term> open{address};
        std::unordered_set<Term> is_seen;
        while (!open.empty())
        {
            const Term next = open.back();
            open.pop_back();
            if (fixed.count(next) != 0 || !is_seen.insert(next).second)
                continue;
            if (const auto found = model_->defined_in.find(next);
                found != model_->defined_in.end() && loop.count(found->second) != 0)
                return false;
            open.insert(open.end(), next->of.begin(), next->of.end());
        }
        fixed.insert(is_seen.begin(), is_seen.end());
        return true;
    }

    void compare_place(Head &head, const std::vector<uint32_t> &from, Change::Place place,
                       bool is_own)
    {
        const auto is_same = [&](const Change::Place &other)
        { return other.address == place.address && other.size == place.size; };
        const auto touches = [&](const Change::Place &other)
        {
            return !model_->regions.are_apart(other.address, other.size, place.address, place.size);
        };
        const auto has_all = [&](const Change::Place &other)
        {
            if (is_same(other))
                return true;
            const std::optional<Change::Place> both = unite(other, place);
            return both && both->address == other.address && both->size == other.size;
        };
        if (std::any_of(head.places.begin(), head.places.end(), has_all))
            return;
        const auto known = std::find_if(head.slots.begin(), head.slots.end(),
                                        [&](const Slot &slot) { return is_same(slot.place); });
        // Large places, and those that share only some of their bytes, have no variable.
        const bool is_number = place.size <= Number::most_bits / 8;
        bool is_part = !is_own || !is_number;
        if (known == head.slots.end())
        {
            for (const Slot &slot : head.slots)
                is_part = is_part || touches(slot.place);
            for (const Change::Place &other : head.places)
                is_part = is_part || touches(other);
        }
        const Work &work = work_[node_];
        std::optional<Shape> shape =
            known == head.slots.end() ? std::nullopt : std::optional<Shape>(known->shape);
        bool has_changed = false;
        if (is_number)
        {
            const auto load = [&](Term memory)
            { return t_.load(memory, place.address, place.size * 8); };
            const Term old = load(work.outside->memory), start = load(work.start->memory);
            for (uint32_t each : from)
            {
                const std::optional<Shape> now =
                    compare(shape, old, start, load(model_->nodes[each].end->memory));
                if (now && (!shape || !(*now == *shape)))
                {
                    shape = now;
                    has_changed = true;
                }
            }
            if (!has_changed)
                return;
        }
        // The text of an address can be very long.
        const bool is_short = options_.explain && place.address->depth < 5;
        learn("loop " + std::to_string(node_) + " changes " + std::to_string(place.size) +
              " bytes at " + (is_short ? to_text(t_, place.address) : "an address"));
        if (is_part)
            add_place(head, place);
        else if (known == head.slots.end())
            head.slots.push_back({place, *shape});
        else
            known->shape = *shape;
    }

    // Adds a place without a variable. Those of the function alone that share bytes become one.
    void add_place(Head &head, Change::Place place)
    {
        const auto touches = [&](const Change::Place &other)
        {
            return !model_->regions.are_apart(other.address, other.size, place.address, place.size);
        };
        for (bool goes_on = true; goes_on;)
        {
            goes_on = false;
            for (size_t number = head.slots.size(); number-- != 0;)
                if (const Change::Place slot = head.slots[number].place; touches(slot))
                {
                    // Slots that share bytes with it have no variable either.
                    head.slots.erase(head.slots.begin() + ptrdiff_t(number));
                    if (const std::optional<Change::Place> both = unite(slot, place))
                        place = *both;
                    else
                        head.places.push_back(slot);
                    goes_on = true;
                }
            for (size_t number = head.places.size(); number-- != 0;)
                if (const std::optional<Change::Place> both = unite(head.places[number], place))
                {
                    head.places.erase(head.places.begin() + ptrdiff_t(number));
                    place = *both;
                    goes_on = true;
                    // A place that grows with every pass has no end.
                    if (++head.growth > most_growth)
                        place = find_all_of(place);
                }
        }
        head.places.push_back(place);
    }
    // All of the object that a place is in, and its end if it is after that.
    Change::Place find_all_of(const Change::Place &place)
    {
        const std::optional<Location> location = model_->regions.locate(place.address, 1);
        const int64_t bytes = int64_t(frame_);
        const int64_t end = *find_lowest(place.address) + int64_t(place.size);
        return {address_in(location->object, -bytes), uint32_t(bytes + std::max<int64_t>(end, 0))};
    }
    // Both as one, when they are in the same object with bytes in common.
    std::optional<Change::Place> unite(const Change::Place &a, const Change::Place &b)
    {
        const auto find = [&](const Change::Place &place) -> std::optional<int64_t>
        {
            const std::optional<Location> found = model_->regions.locate(place.address, 1);
            if (!found || !found->is_inside || found->distance.length != 0)
                return std::nullopt;
            const uint32_t unused = 64 - code_.address_bits;
            return int64_t(found->distance.start << unused) >> unused;
        };
        const std::optional<int64_t> from_a = find(a), from_b = find(b);
        if (!from_a || !from_b ||
            model_->regions.locate(a.address, 1)->object !=
                model_->regions.locate(b.address, 1)->object ||
            *from_a >= *from_b + int64_t(b.size) || *from_b >= *from_a + int64_t(a.size))
            return std::nullopt;
        const int64_t from = std::min(*from_a, *from_b);
        const int64_t to = std::max(*from_a + int64_t(a.size), *from_b + int64_t(b.size));
        return Change::Place{*from_a < *from_b ? a.address : b.address, uint32_t(to - from)};
    }

    // Whether the conditions of the edges back tell the most rounds.
    void compare_limit(uint32_t node)
    {
        Head &head = known_.heads[node];
        const std::vector<Variable> &variables = model_->nodes[node].variables;
        if (head.has_no_limit || variables.empty() ||
            variables.back().kind != Variable::Kind::rounds)
            return;
        const Term rounds = variables.back().term;
        uint64_t most = 0;
        for (uint32_t each : list_last(node))
            // The conditions of two ways do not hold at the same time.
            for (const ModelEdge &edge : model_->nodes[each].edges)
            {
                if (edge.target != node)
                    continue;
                std::vector<Term> facts{fact_of(edge)};
                const Range range = Ranges(facts, &ranges_at(each)).range_of(rounds);
                uint64_t here = range.wraps() || range.is_all() ? ~uint64_t(0) : range.last();
                if (!head.limit)
                {
                    for (uint32_t at = each; at != node; at = model_->nodes[at].dominator)
                        facts.insert(facts.end(), model_->nodes[at].facts.begin(),
                                     model_->nodes[at].facts.end());
                    // "Not equal" is enough when no round leaves out a number.
                    for (Term fact : facts)
                        if (fact->op == Op::bit_not && fact->of[0]->op == Op::equal &&
                            fact->of[0]->of[0] == rounds && fact->of[0]->of[1]->op == Op::number)
                            here = std::min(here, fact->of[0]->of[1]->value - 1);
                }
                most = std::max(most, here);
            }
        const std::optional<uint64_t> limit =
            most < uint64_t(1) << 62 ? std::optional<uint64_t>(most + 1) : std::nullopt;
        if (!head.limit && limit)
        {
            head.limit = limit;
            learn("loop " + std::to_string(node) + " has at most " + std::to_string(*limit) +
                  " rounds before the last one");
        }
        else if (head.limit && (!limit || *limit > *head.limit))
        {
            head.limit.reset();
            head.has_no_limit = true;
            learn("loop " + std::to_string(node) + " has no limit after all");
        }
    }

    // The numbers for the variables of the target.
    void finish(uint32_t node, ModelEdge &edge)
    {
        const ModelNode &target = model_->nodes[edge.target];
        node_ = node;
        for (const Variable &variable : target.variables)
        {
            if (variable.kind == Variable::Kind::rounds)
            {
                edge.values.push_back(edge.goes_back ? t_.add(variable.term, 1) : t_.number(64, 0));
                continue;
            }
            const Term value = value_at_end(variable);
            edge.values.push_back(variable.kind == Variable::Kind::distance
                                      ? t_.subtract(value, variable.object)
                                      : t_.extract(value, 0, variable.term->bits));
        }
        if (target.memory)
            edge.memory = model_->nodes[node].end->memory;
    }

    static constexpr uint32_t most_depth_of_facts = 60, most_nodes_of_facts = 100, most_growth = 6;
    // Of the index of a table.
    static constexpr size_t most_cases = 8192;

    const Code &code_;
    const ExploreOptions &options_;
    const Graph &graph_;
    const std::vector<std::vector<bool>> &live_;
    Knowledge &known_;
    std::vector<const Register *> registers_;
    std::unique_ptr<Model> model_;
    Terms &t_;
    std::vector<Work> work_;
    // From the last pass.
    std::optional<Copier> copier_;
    std::vector<Saved> saved_;
    // What calls have left in registers.
    std::unordered_set<Term> results_;
    std::unordered_map<uint32_t, std::vector<uint32_t>> between_;
    // For the loop that is compared: what is known on each way from a node to its start.
    std::unordered_map<uint32_t, std::vector<Ranges>> before_loop_;
    const uint64_t frame_;
    // The one that is executed.
    uint32_t node_ = 0;
};

// Where ways meet, each register that one of them writes can have another value. Passes would find
// that, too, but each of them only a little. The stack pointer is mostly the same again.
std::map<uint32_t, Head> expect_changes(const Code &code, const Graph &graph,
                                        const std::vector<std::vector<bool>> &live)
{
    const std::vector<const Register *> registers = list_large_registers(code);
    std::vector<std::vector<uint32_t>> writers(registers.size());
    for (uint32_t number : graph.order())
    {
        const auto write = [&](const Place &place)
        {
            for (size_t at = 0; at < registers.size(); ++at)
                if (registers[at]->place.overlaps(place) &&
                    (writers[at].empty() || writers[at].back() != number))
                    writers[at].push_back(number);
        };
        const Block &block = code.blocks[number];
        for (const Step &step : block.steps)
            if (step.op == Op::write)
                write({uint32_t(step.value), block.steps[step.of[0]].bits / 8u});
            else if (step.op == Op::call)
            {
                const Call &call = code.calls[size_t(step.value)];
                std::for_each(call.results.begin(), call.results.end(), write);
                std::for_each(call.spoiled.begin(), call.spoiled.end(), write);
            }
    }
    std::map<uint32_t, Head> heads;
    const std::vector<std::vector<uint32_t>> meetings = graph.find_meetings(writers);
    for (size_t at = 0; at < registers.size(); ++at)
    {
        const Place &place = registers[at]->place;
        if (place.offset == code.stack_pointer)
            continue;
        Shape shape;
        shape.width = place.size * 8;
        for (uint32_t node : meetings[at])
            if (const auto first = live[node].begin() + place.offset;
                std::find(first, first + place.size, true) != first + place.size)
                heads[node].registers[place.offset] = {place.size, shape};
    }
    return heads;
}
} // namespace

std::unique_ptr<Model> explore(const Code &code, const ExploreOptions &options)
{
    const Graph graph = make_graph(code, options.is_quick);
    const std::vector<std::vector<bool>> live = find_live_bytes(code);
    Knowledge known;
    if (options.is_quick)
        known.heads = expect_changes(code, graph, live);
    std::unique_ptr<Model> model;
    for (uint32_t pass = 1;; ++pass)
    {
        model = Pass(code, options, graph, live, known, model.get()).run();
        model->passes = pass;
        model->is_quick = options.is_quick;
        if (!known.has_changed)
            return model;
        if (pass == options.most_passes)
            known.is_coarse = true;
        if (pass == options.most_passes * 2)
            throw std::runtime_error("the loops of the function do not settle");
    }
}
} // namespace chernobog::symbolic

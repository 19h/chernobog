// The text of models: conditions and loops in each other, compared by execution with the ways
// that they stand for, and expressions, which are read again and calculated.
#include "symbolic/print/expression.hpp"
#include "symbolic/print/find.hpp"
#include "symbolic/print/structure.hpp"
#include "symbolic_text.hpp"

#include <algorithm>
#include <iostream>
#include <map>
#include <regex>

using namespace symbolic_tests;

namespace
{
using Ways = std::vector<std::vector<NodeWay>>;

std::string to_text(const Ways &ways)
{
    std::string text;
    for (size_t node = 0; node < ways.size(); ++node)
    {
        text += std::to_string(node) + ":";
        for (const NodeWay &way : ways[node])
            text += " " + (way.target == NodeWay::outside ? "out" : std::to_string(way.target));
        text += "\n";
    }
    return text;
}

void write(const std::vector<Shape> &shapes, size_t depth, std::string &text)
{
    const auto line = [&](const std::string &words)
    { text += std::string(depth * 2, ' ') + words + "\n"; };
    for (const Shape &shape : shapes)
    {
        const std::string node = std::to_string(shape.node);
        switch (shape.kind)
        {
        case Shape::Kind::node:
            line(node);
            break;
        case Shape::Kind::choice:
            for (size_t at = 0; at < shape.parts.size(); ++at)
            {
                std::string words = at == 0 ? "if" : "or";
                for (uint32_t way : shape.ways[at])
                    words += " " + std::to_string(way);
                line(words);
                write(shape.parts[at], depth + 1, text);
            }
            break;
        case Shape::Kind::way:
            break;
        case Shape::Kind::loop:
            line("loop");
            write(shape.parts[0], depth + 1, text);
            break;
        case Shape::Kind::again:
            line("again");
            break;
        case Shape::Kind::leave_loop:
            line("leave loop");
            break;
        case Shape::Kind::go:
            line("go " + node);
            break;
        case Shape::Kind::leave:
            line("leave");
            break;
        case Shape::Kind::stop:
            line("stop");
            break;
        }
    }
}

// Executes shapes, and checks each step against the ways.
class Walk
{
  public:
    Walk(const Ways &ways, const Structure &structure, uint64_t seed)
        : ways_(ways), random_{mix(seed)}
    {
        find_nodes(structure.shapes);
        structure_ = &structure;
    }

    // Nothing when everything was right.
    std::string run(size_t most)
    {
        most_ = most;
        next_ = 0;
        End end = run_list(structure_->shapes);
        while (end == End::go && !is_done())
            end = run_from(go_to_);
        if (wrong_.empty() && end == End::falls && !is_done())
            wrong_ = "came to the end of the text";
        return wrong_;
    }
    size_t steps() const { return steps_; }

  private:
    enum class End : uint8_t
    {
        falls,
        again,
        leaves_loop,
        go,
        leaves
    };
    // Where a node is: the lists around it, with the place in each one.
    using Path = std::vector<std::pair<const std::vector<Shape> *, size_t>>;

    bool is_done() const { return !wrong_.empty() || steps_ >= most_; }

    void find_nodes(const std::vector<Shape> &shapes)
    {
        for (size_t at = 0; at < shapes.size(); ++at)
        {
            path_.emplace_back(&shapes, at);
            if (shapes[at].kind == Shape::Kind::node &&
                !places_.emplace(shapes[at].node, path_).second)
                wrong_ = "node " + std::to_string(shapes[at].node) + " is there twice";
            for (const std::vector<Shape> &part : shapes[at].parts)
                find_nodes(part);
            path_.pop_back();
        }
    }

    // Goes on behind something in the list that ended like this.
    End go_on(const std::vector<Shape> &shapes, size_t at, End end)
    {
        if (shapes[at].kind == Shape::Kind::loop)
        {
            while ((end == End::falls || end == End::again) && !is_done())
                end = run_list(shapes[at].parts[0]);
            if (end == End::leaves_loop)
                end = End::falls;
        }
        return end == End::falls && !is_done() ? run_list(shapes, at + 1) : end;
    }

    End run_from(uint32_t node)
    {
        const auto found = places_.find(node);
        if (found == places_.end())
        {
            wrong_ = "node " + std::to_string(node) + " is not there";
            return End::leaves;
        }
        const Path &path = found->second;
        End end = run_list(*path.back().first, path.back().second);
        for (size_t at = path.size() - 1; at-- > 0 && !is_done();)
            end = go_on(*path[at].first, path[at].second, end);
        return end;
    }

    End run_list(const std::vector<Shape> &shapes, size_t from = 0)
    {
        for (size_t at = from; at < shapes.size(); ++at)
        {
            if (is_done())
                return End::leaves;
            const Shape &shape = shapes[at];
            switch (shape.kind)
            {
            case Shape::Kind::node:
            {
                ++steps_;
                if (shape.node != next_)
                {
                    wrong_ = "came to " + std::to_string(shape.node) + " instead of " +
                             (next_ == NodeWay::outside ? "leaving" : std::to_string(next_));
                    return End::leaves;
                }
                last_ = shape.node;
                if (!ways_[last_].empty())
                {
                    const NodeWay &way = ways_[last_][random_.below(uint32_t(ways_[last_].size()))];
                    way_ = way.way;
                    next_ = way.target;
                }
                break;
            }
            case Shape::Kind::choice:
            {
                if (!check_node(shape))
                    return End::leaves;
                size_t part = 0;
                while (part < shape.ways.size() && !has_way(shape.ways[part]))
                    ++part;
                if (part == shape.ways.size())
                {
                    wrong_ = "no part for way " + std::to_string(way_);
                    return End::leaves;
                }
                const End end = run_list(shape.parts[part]);
                if (end != End::falls)
                    return end;
                break;
            }
            case Shape::Kind::way:
                if (!check_node(shape))
                    return End::leaves;
                if (!has_way(shape.ways.at(0)))
                    wrong_ = "takes another way out of " + std::to_string(last_);
                break;
            case Shape::Kind::loop:
                return go_on(shapes, at, End::falls);
            case Shape::Kind::again:
                return End::again;
            case Shape::Kind::leave_loop:
                return End::leaves_loop;
            case Shape::Kind::go:
                go_to_ = shape.node;
                return End::go;
            case Shape::Kind::leave:
                if (!check_node(shape))
                    return End::leaves;
                if (!has_way(shape.ways.at(0)) || shape.ways[0].size() != 1 ||
                    next_ != NodeWay::outside)
                    wrong_ = "leaves from " + std::to_string(last_);
                steps_ = most_;
                return End::leaves;
            case Shape::Kind::stop:
                if (!ways_[last_].empty() || shape.node != last_)
                    wrong_ = "stops in " + std::to_string(last_);
                steps_ = most_;
                return End::leaves;
            }
        }
        return End::falls;
    }

    bool check_node(const Shape &shape)
    {
        if (shape.node == last_)
            return true;
        wrong_ = "a way of " + std::to_string(shape.node) + " after " + std::to_string(last_);
        return false;
    }
    bool has_way(const std::vector<uint32_t> &ways) const
    {
        return std::find(ways.begin(), ways.end(), way_) != ways.end();
    }

    const Ways &ways_;
    const Structure *structure_ = nullptr;
    Random random_;
    std::map<uint32_t, Path> places_;
    Path path_;
    std::string wrong_;
    size_t steps_ = 0, most_ = 0;
    uint32_t next_ = 0, last_ = 0, way_ = 0, go_to_ = 0;
};

// Conditions and loops in each other, which need no `go` when every loop is repeated.
class Regular
{
  public:
    explicit Regular(uint64_t seed) : random_{mix(seed)} {}

    bool needs_go() const { return needs_go_; }

    Ways make()
    {
        const uint32_t first = add();
        const uint32_t last = add_list(first, 0, NodeWay::outside, NodeWay::outside);
        if (last != NodeWay::outside)
            lead(last, NodeWay::outside);
        return std::move(ways_);
    }

  private:
    uint32_t add()
    {
        ways_.emplace_back();
        return uint32_t(ways_.size() - 1);
    }
    void lead(uint32_t from, uint32_t to)
    {
        ways_[from].push_back({uint32_t(ways_[from].size()), to});
    }

    // Returns the last node, or `outside` when nothing comes to the end.
    uint32_t add_list(uint32_t node, uint32_t depth, uint32_t head, uint32_t after)
    {
        const uint32_t count = 1 + random_.below(3);
        for (uint32_t at = 0; at < count && node != NodeWay::outside; ++at)
            node = add_one(node, depth, head, after);
        return node;
    }

    uint32_t add_one(uint32_t node, uint32_t depth, uint32_t head, uint32_t after)
    {
        const uint32_t kind = depth >= 4 ? 0 : random_.below(8);
        if (kind < 2)
        {
            const uint32_t next = add();
            lead(node, next);
            return next;
        }
        if (kind < 5)
        {
            // Some parts are empty.
            const uint32_t count = 2 + random_.below(2), behind = add();
            bool goes_on = false;
            for (uint32_t part = 0; part < count; ++part)
            {
                uint32_t last = NodeWay::outside;
                if (random_.below(4) != 0)
                {
                    const uint32_t first = add();
                    lead(node, first);
                    last = add_list(first, depth + 1, head, after);
                    if (last != NodeWay::outside)
                        lead(last, behind);
                }
                else
                {
                    lead(node, behind);
                    last = node;
                }
                goes_on |= last != NodeWay::outside;
            }
            return goes_on ? behind : NodeWay::outside;
        }
        if (kind == 5)
        {
            const uint32_t to = random_.below(3);
            if (to == 0 || head == NodeWay::outside)
                lead(node, NodeWay::outside);
            else
                lead(node, to == 1 ? head : after);
            return NodeWay::outside;
        }
        const uint32_t first = add(), behind = add();
        lead(node, first);
        if (kind == 6)
        {
            // The condition is at the start.
            const uint32_t body = add();
            lead(first, body);
            lead(first, behind);
            const uint32_t last = add_list(body, depth + 1, first, behind);
            if (last != NodeWay::outside)
                lead(last, first);
            else
                needs_go_ = true;
            return behind;
        }
        const uint32_t last = add_list(first, depth + 1, first, behind);
        if (last != NodeWay::outside)
        {
            lead(last, first);
            lead(last, behind);
        }
        else
        {
            lead(first, behind);
            needs_go_ = true;
        }
        return behind;
    }

    Random random_;
    Ways ways_;
    bool needs_go_ = false;
};

Ways make_random(uint64_t seed)
{
    Random random{mix(seed)};
    const uint32_t count = 1 + random.below(random.below(4) == 0 ? 60 : 12);
    Ways ways(count);
    for (std::vector<NodeWay> &each : ways)
    {
        const uint32_t kind = random.below(10), most = kind < 1   ? 0
                                                       : kind < 4 ? 1
                                                       : kind < 9 ? 2
                                                                  : 5;
        for (uint32_t way = 0; way < most; ++way)
            each.push_back({way, random.below(12) == 0 ? NodeWay::outside : random.below(count)});
    }
    return ways;
}

// Returns whether the text has a `goto`.
bool check_structure(const Ways &ways, uint64_t seed, size_t &steps)
{
    const Structure structure = make_structure(ways);
    std::string wrong;
    for (uint64_t run = 0; run < 20 && wrong.empty(); ++run)
    {
        Walk walk(ways, structure, seed * 100 + run);
        wrong = walk.run(200);
        steps += walk.steps();
    }
    if (!wrong.empty())
    {
        std::string text;
        write(structure.shapes, 0, text);
        check(false,
              "structure " + std::to_string(seed) + ": " + wrong + "\n" + to_text(ways) + text);
    }
    return !structure.named.empty();
}

void test_structure(size_t count)
{
    size_t steps = 0, regular_count = 0, needless = 0;
    for (uint64_t seed = 0; seed < count; ++seed)
    {
        check_structure(make_random(seed), seed, steps);
        Regular regular(seed);
        const Ways ways = regular.make();
        regular_count += !regular.needs_go();
        needless += check_structure(ways, seed, steps) && !regular.needs_go();
    }
    check(regular_count > count / 2, "most regular functions need no go");
    check(needless <= count / 10000, std::to_string(needless) + " functions have a needless go");
    // Longer and deeper than the memory of a thread allows for recursion.
    for (const bool is_deep : {false, true})
    {
        Ways ways;
        constexpr uint32_t most = 30000;
        for (uint32_t node = 0; node < most; ++node)
            if (is_deep)
                ways.push_back({{0, node + 1}, {1, 2 * most - node}});
            else
                ways.push_back({{0, node + 1}, {1, NodeWay::outside}});
        for (uint32_t node = 0; is_deep && node <= most; ++node)
            ways.push_back({{0, node == most ? NodeWay::outside : most + node + 1}});
        ways.push_back({});
        check_structure(ways, is_deep, steps);
    }
    std::cout << "structure: " << 2 * count << " functions, " << steps << " steps\n";
}

// Random terms of every operation, in the form that the rules give them.
class RandomTerms
{
  public:
    RandomTerms(Outline &outline, uint32_t address_bits, uint64_t seed, const RandomNames &names)
        : outline_(outline), t_(*outline.terms), names_(names), address_bits_(address_bits),
          random_{seed}
    {
        older_ = t_.memory("older");
        for (uint32_t &each : targets)
            each = names.pointers[random_.below(uint32_t(names.pointers.size()))];
    }

    // The types of the variables that are as large as an address.
    uint32_t targets[3];

    Term make(uint32_t bits, uint32_t depth)
    {
        if (depth == 0)
            return make_leaf(bits);
        const auto again = [&](uint32_t wanted) { return make(wanted, depth - 1); };
        if (bits == 1 && random_.happens(2))
        {
            static const Op ops[] = {Op::equal, Op::below, Op::less};
            const uint32_t size = random_.happens(5) ? 1 : make_size();
            return random_.happens(8)
                       ? t_.make(Op::parity, 1, {again(8)})
                       : t_.make(ops[random_.below(3)], 1, {again(size), again(size)});
        }
        static const Op ops[] = {Op::add,
                                 Op::add,
                                 Op::subtract,
                                 Op::negate,
                                 Op::multiply,
                                 Op::divide,
                                 Op::divide_signed,
                                 Op::remainder,
                                 Op::bit_and,
                                 Op::bit_or,
                                 Op::bit_xor,
                                 Op::bit_not,
                                 Op::shift_left,
                                 Op::shift_right,
                                 Op::zero_extend,
                                 Op::zero_extend,
                                 Op::sign_extend,
                                 Op::extract,
                                 Op::join,
                                 Op::choose,
                                 Op::load,
                                 Op::named,
                                 Op::ones,
                                 Op::remainder_signed,
                                 Op::leading_zeros,
                                 Op::trailing_zeros,
                                 Op::shift_right_signed};
        const Op op = ops[random_.below(sizeof ops / sizeof *ops)];
        switch (op)
        {
        case Op::divide:
        case Op::divide_signed:
        case Op::remainder:
        case Op::remainder_signed:
            // Nothing says what a division by zero gives.
            return t_.make(op, bits, {again(bits), t_.bit_or(again(bits), t_.number(bits, 1))});
        case Op::shift_left:
        case Op::shift_right:
        case Op::shift_right_signed:
            return t_.make(op, bits,
                           {again(bits), random_.happens(2)
                                             ? t_.number(8, random_.below(bits + 2))
                                             : again(random_.happens(2) ? bits : 8)});
        case Op::negate:
        case Op::bit_not:
        case Op::leading_zeros:
        case Op::trailing_zeros:
        case Op::ones:
            return t_.make(op, bits, {again(bits)});
        case Op::zero_extend:
        case Op::sign_extend:
            return bits == 1 ? again(1) : t_.make(op, bits, {again(1 + random_.below(bits - 1))});
        case Op::extract:
        {
            const uint32_t from = bits + random_.below(65);
            return t_.extract(again(from), random_.below(from - bits + 1), bits);
        }
        case Op::join:
        {
            if (bits == 1)
                return again(1);
            const uint32_t low =
                bits % 16 == 0 && random_.happens(2) ? bits / 2 : 1 + random_.below(bits - 1);
            return t_.join(again(bits - low), again(low));
        }
        case Op::choose:
            if (random_.happens(2) && bits > 1)
            {
                // A sum with a number that is only there when a bit is set.
                const uint32_t from = make_size();
                const uint32_t most = std::min(from, bits);
                const uint32_t place =
                    random_.happens(2)
                        ? 0
                        : random_.below(random_.happens(2) ? most : std::min(most, 8u));
                Number value(bits, 1 + random_.below(9));
                if (random_.happens(2))
                {
                    value = Number(bits);
                    value.set_bit(place, true);
                }
                if (random_.happens(2))
                    value = negate(value);
                const Term whole = random_.happens(3) ? again(from) : make_input(from);
                const Term bit = t_.extract(whole, place, 1);
                return t_.add(again(bits), t_.choose(bit, t_.number(value), t_.number(bits, 0)));
            }
            return t_.choose(again(1), again(bits), again(bits));
        case Op::load:
            for (size_t attempt = 0; attempt < 6 && bits % 8 == 0; ++attempt)
                if (const auto known = make_known(8);
                    known && type_of(known->type).size * 8 == bits)
                    return t_.load(random_.happens(5) ? older_ : outline_.memory, known->address,
                                   bits);
            return bits % 8 != 0
                       ? again(bits)
                       : t_.load(random_.happens(3) ? older_ : outline_.memory,
                                 random_.happens(3) ? again(address_bits_) : make_place(3), bits);
        case Op::bit_and:
            if (random_.happens(4))
                return t_.bit_and(again(bits), t_.number(bit_not(Number(bits, random_.below(20)))));
            return t_.bit_and(again(bits), again(bits));
        case Op::named:
            return t_.named("f", bits, {again(make_size()), again(make_size())});
        default:
            return t_.make(op, bits, {again(bits), again(bits)});
        }
    }
    uint32_t make_size()
    {
        static const uint32_t usual[] = {8, 16, 32, 32, 64, 64, 64, 128};
        return random_.happens(6) ? 2 + random_.below(70) : usual[random_.below(8)];
    }

  private:
    Term make_input(uint32_t bits)
    {
        return t_.input("x" + std::to_string(random_.below(3)) + "_" + std::to_string(bits), bits);
    }
    Term make_leaf(uint32_t bits)
    {
        if (bits == address_bits_ && random_.happens(4))
            return make_place(0);
        if (random_.happens(4))
            return t_.number(random_.number(bits));
        return make_input(bits);
    }
    struct Known
    {
        Term address = nullptr;
        uint32_t type = Type::none;
    };
    const Type &type_of(uint32_t type) const { return names_.names.types[type]; }
    // A place in something that has a type. It can be anywhere between whole structures and
    // the numbers in them.
    std::optional<Known> make_known(uint32_t depth)
    {
        const uint32_t bits = address_bits_;
        const auto enter = [&](Term address, uint32_t type)
        {
            if (random_.happens(2))
                return Known{address, type};
            const Term index =
                random_.happens(2) ? t_.number(bits, random_.below(4))
                : random_.happens(2)
                    ? t_.resize(make_input(32), bits)
                    : t_.add(make_input(bits), t_.number(bits, uint64_t(random_.below(5)) - 2));
            return Known{t_.add(address, t_.multiply(index, t_.number(bits, type_of(type).size))),
                         type};
        };
        const auto pick = [&](const auto &all)
        { return std::next(all.begin(), random_.below(uint32_t(all.size()))); };
        Known known;
        const uint32_t kind = random_.below(4);
        if (kind == 0 && !names_.names.items.empty())
        {
            const auto item = pick(names_.names.items);
            known = {t_.address(bits, item->first), item->second.type};
        }
        else if (kind == 1 && !names_.names.slots.empty())
        {
            const auto slot = pick(names_.names.slots);
            known = {t_.add(outline_.stack, uint64_t(slot->first)), slot->second.type};
        }
        else
        {
            const auto variable = [&](uint32_t number)
            { return t_.input("x" + std::to_string(number) + "_" + std::to_string(bits), bits); };
            const uint32_t number = random_.below(3);
            Term pointer = variable(number);
            if (random_.happens(3))
                pointer = t_.choose(make(1, 1), pointer, variable(random_.below(3)));
            known = {pointer, names_.names.target_of(targets[number])};
            if (known.type != Type::none)
                known = enter(pointer, known.type);
        }
        for (;; --depth)
        {
            if (known.type == Type::none || type_of(known.type).kind == Type::Kind::function)
                return std::nullopt;
            const Type &type = type_of(known.type);
            if (depth == 0)
                return known;
            if (type.kind == Type::Kind::array)
                known = enter(known.address, type.of);
            else if (type.kind == Type::Kind::structure && !type.fields.empty())
            {
                const Type::Field &field = *pick(type.fields);
                known = {t_.add(known.address, field.distance), field.type};
            }
            else if (type.kind == Type::Kind::pointer)
            {
                known.address =
                    t_.load(random_.happens(5) ? older_ : outline_.memory, known.address, bits);
                if (names_.names.target_of(known.type) == Type::none)
                    return std::nullopt;
                known = enter(known.address, names_.names.target_of(known.type));
            }
            else
                return known;
        }
    }
    // An address as the parts of arrays and structures have it.
    Term make_place(uint32_t depth)
    {
        const uint32_t bits = address_bits_;
        if (random_.happens(2))
            if (const auto known = make_known(random_.below(8)))
                return known->address;
        const auto make_number = [&]
        { return t_.number(bits, uint64_t(int64_t(random_.below(80)) - 20)); };
        Term place = random_.happens(3)   ? t_.address(bits, 0x4000 + random_.below(64))
                     : random_.happens(2) ? t_.add(outline_.stack, make_number())
                     : random_.happens(3) && depth != 0
                         ? t_.load(outline_.memory, make_place(depth - 1), bits)
                         : make_input(bits);
        for (size_t count = random_.below(3); count != 0; --count)
        {
            static const uint32_t sizes[] = {1, 2, 4, 8, 12, 16, 24, 40};
            const Term index =
                random_.happens(2) ? t_.resize(make_input(32), bits) : make_input(bits);
            const Number factor(bits, sizes[random_.below(8)]);
            place = t_.add(
                place, t_.multiply(index, t_.number(random_.happens(8) ? negate(factor) : factor)));
        }
        return random_.happens(3) ? place : t_.add(place, make_number());
    }

    Outline &outline_;
    Terms &t_;
    const RandomNames &names_;
    const uint32_t address_bits_;
    Random random_;
    Term older_ = nullptr;
};

class RandomValues : public TextValues
{
  public:
    RandomValues(RandomInputs &inputs, uint32_t address_bits)
        : TextValues(address_bits), inputs_(inputs), address_bits_(address_bits)
    {
    }

  protected:
    Number variable(const std::string &name, uint32_t bits) override
    {
        return inputs_.input(name, bits);
    }
    uint8_t byte(const std::string &memory, uint64_t address) override
    {
        return inputs_.byte(memory.empty() ? "memory" : memory, address);
    }
    uint64_t locate(const std::string &name) override
    {
        return find_address(name, inputs_.input("stack", address_bits_).low(), inputs_);
    }
    Number named(const std::string &name, uint32_t bits, const std::vector<Number> &of) override
    {
        return inputs_.named(name, bits, of);
    }

  private:
    RandomInputs &inputs_;
    const uint32_t address_bits_;
};

// An expression has the same value when it is read again.
void test_expressions(size_t count)
{
    std::map<Op, size_t> ops;
    size_t letters = 0;
    // Fields and elements of pointers, of things with a name and of each other, and addresses.
    std::map<std::string, size_t> notations{
        {"\\w->\\w", 0},
        {"\\)->\\w", 0},
        {"->[\\w.]+->", 0},
        {"->[\\w.]+\\[", 0},
        {"\\]\\.\\w", 0},
        {"\\]->\\w", 0},
        {"\\]\\[", 0},
        {"[ (~-]\\*\\w", 0},
        {"[ (]&[\\w.]+->", 0},
        {"[ (]&\\w+\\[", 0},
        {"[ (]&\\w+\\.\\w", 0},
        // Numbers with a shorter form.
        {" & ~[1-9]", 0},
        {"- [1-9]\\d* \\* ", 0},
        {"[(]-[1-9]\\d* \\* ", 0},
        {"[+-] \\d \\* \\([^()]+ & 1\\)", 0},
        {"[+-] \\((u\\d+\\()?\\w+\\)? & (2|4|8|16|32|64)\\)", 0}};
    for (uint64_t seed = 1; seed <= count; ++seed)
    {
        const uint32_t address_bits = seed % 3 == 0 ? 32 : 64;
        Random random{mix(seed)};
        Outline outline;
        outline.terms = std::make_unique<Terms>();
        outline.memory = outline.terms->memory("memory");
        outline.stack = outline.terms->input("stack", address_bits);
        RandomNames given(random.next(), address_bits);
        given.add_items({0x4000, 0x4004, 0x4020, 0x4038, 0x4080, 0x4100});
        given.add_slots(-60, 80);
        RandomTerms make(outline, address_bits, random.next(), given);
        const uint32_t bits = random.happens(3) ? 1 : make.make_size();
        const Term term = make.make(bits, 1 + random.below(5));
        Signature signature;
        std::set<std::string> used{"older"};
        for (Term each : list_terms({term}))
            if (each->op == Op::input && each != outline.stack)
            {
                // The pointers are parameters.
                const Place place{uint32_t(64 * outline.variables.size()),
                                  uint32_t(each->bits / 8)};
                used.insert(outline.terms->name_of(each));
                if (each->bits != address_bits)
                    continue;
                outline.variables.push_back(
                    {each, Outline::Variable::Kind::parameter, place, std::nullopt, ""});
                const uint32_t number = uint32_t(outline.terms->name_of(each)[1] - '0');
                signature.parameters.push_back(
                    {"", place, 0, each->bits, make.targets[number], false});
            }
        if (random.happens(4))
            given.names = Names();
        given.names.make_unique(used);
        const ExpressionWriter writer(outline, signature, given.names,
                                      [&](Term each) { return outline.terms->name_of(each); });
        const bool is_inverted = bits == 1 && random.happens(2);
        const std::string type = ExpressionWriter::type_of(bits);
        std::string text = type + " f()\n{\n    memory older;\n";
        for (Term each : list_terms({term}))
        {
            ++ops[each->op];
            if (each->op == Op::input && each != outline.stack)
                text += "    " + writer.type_of(each) + outline.terms->name_of(each) + ";\n";
        }
        text += "    return ";
        for (const Token &token :
             bits == 1 ? writer.write_condition(term, is_inverted) : writer.write(term))
            text += token.text;
        text += ";\n}\n";
        letters += text.size();
        const std::string expression = text.substr(text.find("    return "));
        for (auto &[notation, number] : notations)
            number += std::regex_search(expression, std::regex(notation));
        const std::string what = "expression " + std::to_string(seed) + ": " +
                                 to_text(*outline.terms, term) + "\n" + text;
        try
        {
            const TextReader reader(text, address_bits, given.names);
            for (uint64_t run = 0; run < 6; ++run)
            {
                RandomInputs inputs(seed * 10 + run);
                Evaluation evaluation(*outline.terms, inputs);
                Number expected = evaluation.value_of(term);
                if (is_inverted)
                    expected = bit_not(expected);
                const Number found = RandomValues(inputs, address_bits)
                                         .evaluate(reader.actions.at(0).values.at(0), bits);
                if (!check(found == expected,
                           what + found.to_text() + " instead of " + expected.to_text()))
                    break;
            }
        }
        catch (const std::exception &problem)
        {
            check(false, what + problem.what());
        }
    }
    for (const Op op : {Op::number,
                        Op::input,
                        Op::address,
                        Op::add,
                        Op::multiply,
                        Op::divide,
                        Op::divide_signed,
                        Op::remainder,
                        Op::remainder_signed,
                        Op::bit_and,
                        Op::bit_or,
                        Op::bit_xor,
                        Op::bit_not,
                        Op::shift_left,
                        Op::shift_right,
                        Op::shift_right_signed,
                        Op::zero_extend,
                        Op::sign_extend,
                        Op::extract,
                        Op::join,
                        Op::choose,
                        Op::equal,
                        Op::below,
                        Op::less,
                        Op::load,
                        Op::named,
                        Op::leading_zeros,
                        Op::trailing_zeros,
                        Op::ones,
                        Op::parity})
        check(ops[op] >= count / 100,
              std::string("expressions with ") + name_of(op) + ": only " + std::to_string(ops[op]));
    for (const auto &[notation, number] : notations)
        check(number >= count / 3000,
              "expressions with " + notation + ": only " + std::to_string(number));
    std::cout << "expressions: " << count << " with " << letters << " letters\n";
}

void test_places()
{
    using Kind = Token::Kind;
    Text text;
    const auto add = [&](std::optional<uint64_t> address, std::vector<Token> tokens)
    {
        Line line;
        line.tokens = std::move(tokens);
        line.address = address;
        text.lines.push_back(std::move(line));
    };
    const auto find = [&](const std::string &words, size_t from, bool is_backward = false)
    { return find_line(text, words, from, is_backward); };
    check(!find_line(text, 0x10) && !find("a", 0) && !find("a", 0, true), "a text without lines");

    add(std::nullopt, {{Kind::comment, "// Assumed"}});
    add(0x10, {{Kind::type, "u64"}, {Kind::plain, " "}, {Kind::name, "Start"}});
    add(0x10, {{Kind::variable, "v1"}});
    add(0x30, {{Kind::variable, "v1"}, {Kind::plain, " = "}, {Kind::name, "stop"}});
    add(std::nullopt, {{Kind::plain, "}"}});
    add(0x20, {{Kind::keyword, "return"}});
    add(0x30, {{Kind::name, "\xc3\x84pfel"}});

    struct Place
    {
        uint64_t address;
        std::optional<size_t> line;
    };
    // An instruction that the text leaves out belongs to the one before it.
    for (const Place &each :
         {Place{0xf, std::nullopt}, Place{0x10, 1}, Place{0x1f, 1}, Place{0x20, 5}, Place{0x2f, 5},
          Place{0x30, 3}, Place{~uint64_t(0), 3}})
        check(find_line(text, each.address) == each.line,
              "the line for the address " + std::to_string(each.address));

    using Found = std::optional<size_t>;
    check(find("st", 0) == Found(1) && find("st", 2) == Found(3) && !find("st", 4), "words below");
    check(find("st", 6, true) == Found(3) && find("st", 2, true) == Found(1) &&
              !find("st", 0, true),
          "words above");
    check(find("v1", 2) == Found(2) && find("v1", 2, true) == Found(2), "the same line");
    check(find("START", 0) == Found(1) && find("u64 start", 0) == Found(1) &&
              find("\xc3\x84PFEL", 0) == Found(6) && !find("\xc3\xa4pfel", 0),
          "large and small letters");
    check(!find("", 0) && !find("", 3, true), "no words");
    check(!find("v1", 7) && find("v1", 100, true) == Found(3) && find("}", 4) == Found(4) &&
              find("\xc3", 6) == Found(6),
          "the last line, and lines behind it");
}
} // namespace

int main(int count, char **arguments)
{
    const size_t size = count > 1 ? std::stoul(arguments[1]) : 3000;
    test_structure(size);
    test_expressions(10 * size);
    test_places();
    std::cout << (failures == 0 ? "print tests passed\n" : "print tests failed\n");
    return failures == 0 ? 0 : 1;
}

#include "search.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
namespace
{
uint64_t mix(uint64_t value)
{
    value = (value ^ value >> 30) * 0xbf58476d1ce4e5b9;
    value = (value ^ value >> 27) * 0x94d049bb133111eb;
    return value ^ value >> 31;
}

// The same with every compiler.
uint64_t hash(const std::string &name)
{
    uint64_t value = 1;
    for (char each : name)
        value = mix(value * 0x100 + uint8_t(each));
    return value;
}

// The factor that an odd one needs for a product of 1.
Number invert(const Number &odd)
{
    // The lowest 3 bits are right at first, and every step makes it twice as many.
    Number result = odd;
    for (uint32_t right = 3; right < odd.bits(); right *= 2)
        result = multiply(result, subtract(Number(odd.bits(), 2), multiply(odd, result)));
    return result;
}
} // namespace

struct Search::Data : Environment
{
    // A term with its value. The operands are places in `nodes`.
    struct Node
    {
        Term term = nullptr;
        std::vector<uint32_t> of;
        Number value;
        // Nothing can change it.
        bool is_fixed = false;
        // In this step.
        bool has_changed = false;
        // Of the thing that an input, a memory or a named operation is.
        uint64_t key = 0;
    };

    // Inputs.

    uint64_t random() { return mix(state += 0x9e3779b97f4a7c15); }
    bool happens(uint32_t one_in) { return random() % one_in == 0; }

    // Often next to a number that is in the conditions.
    uint64_t guess()
    {
        const uint64_t value = random();
        return value % 4 == 0
                   ? random()
                   : numbers[size_t(value >> 32) % numbers.size()] + (value >> 16) % 3 - 1;
    }
    Number guess(uint32_t bits)
    {
        Number result(bits, guess());
        if (happens(4))
            for (uint32_t word = 1; word * 64 < bits; ++word)
                result.set_word(word, random());
        return result;
    }

    Number read(uint64_t key, uint32_t bits)
    {
        const auto found = values.find(key);
        if (found != values.end() && found->second.bits() == bits)
            return found->second;
        const Number result = guess(bits);
        values.insert_or_assign(key, result);
        return result;
    }
    uint8_t read_byte(uint64_t key, uint64_t address)
    {
        const auto [found, is_new] = bytes.emplace(key + address, uint8_t(0));
        // Small numbers in memory are as frequent as others.
        if (is_new && (address / 8 + key) % 2 == 0)
            found->second = address % 8 == 0 ? uint8_t(guess()) : 0;
        else if (is_new)
            found->second = uint8_t(random());
        return found->second;
    }
    static uint64_t find_key(const std::string &name, uint32_t bits)
    {
        return mix(hash(name) + bits);
    }
    static uint64_t find_key(uint64_t of_name, const std::vector<Number> &of)
    {
        uint64_t key = of_name;
        for (const Number &each : of)
            for (uint32_t word = 0; word * 64 < each.bits(); ++word)
                key = mix(key + each.word(word) + each.bits());
        return key;
    }

    Number input(const std::string &name, uint32_t bits) override
    {
        return read(find_key(name, bits), bits);
    }
    uint8_t byte(const std::string &memory, uint64_t address) override
    {
        return read_byte(find_key(memory, 0), address);
    }
    Number named(const std::string &name, uint32_t bits, const std::vector<Number> &of) override
    {
        return read(find_key(find_key(name, bits), of), bits);
    }
    uint64_t locate(uint64_t address) override { return address; }

    // Values of terms.

    void prepare(const Terms &known, const std::vector<Term> &conditions)
    {
        terms = &known;
        nodes.clear();
        goals.clear();
        numbers.assign({0, 1});
        std::unordered_map<Term, uint32_t> places;
        for (Term term : list_terms(conditions))
        {
            Node node;
            node.term = term;
            node.is_fixed = !term->of.empty() || term->op == Op::number || term->op == Op::address;
            for (Term operand : term->of)
            {
                node.of.push_back(places.at(operand));
                node.is_fixed = node.is_fixed && nodes[node.of.back()].is_fixed;
            }
            if (term->op == Op::named)
                node.is_fixed = false;
            if (term->op == Op::number)
                numbers.push_back(known.number_of(term).low());
            else if (term->op == Op::input || term->op == Op::named)
                node.key = find_key(known.name_of(term), term->bits);
            else if (term->op == Op::memory)
                node.key = find_key(known.name_of(term), 0);
            places.emplace(term, uint32_t(nodes.size()));
            nodes.push_back(std::move(node));
        }
        // All parts of an "and" have to hold.
        std::vector<uint32_t> open;
        std::unordered_set<uint32_t> seen;
        for (Term condition : conditions)
            open.push_back(places.at(condition));
        while (!open.empty())
        {
            const uint32_t at = open.back();
            open.pop_back();
            if (!seen.insert(at).second)
                continue;
            if (nodes[at].term->op == Op::bit_and)
                open.insert(open.end(), nodes[at].of.begin(), nodes[at].of.end());
            else
                goals.push_back(at);
        }
    }

    // The place of the store that writes a byte, and which byte of its value that is. Or the
    // place of a memory.
    std::pair<uint32_t, uint32_t> find_writer(uint32_t memory, uint64_t address)
    {
        memory = find_writer_of_any(memory, address, 1);
        if (nodes[memory].term->op == Op::memory)
            return {memory, 0};
        const Number &place = nodes[nodes[memory].of[1]].value;
        return {memory, uint32_t((address - place.low()) & mask_of(place.bits()))};
    }
    // The last store that writes any of these bytes, or the memory.
    uint32_t find_writer_of_any(uint32_t memory, uint64_t address, uint32_t size)
    {
        size_t steps = 0;
        for (;; ++steps)
        {
            const Node &node = nodes[memory];
            if (node.term->op == Op::store)
            {
                const Number &place = nodes[node.of[1]].value;
                const uint64_t all = mask_of(place.bits());
                if (((address - place.low()) & all) < nodes[node.of[2]].value.bits() / 8 ||
                    ((place.low() - address) & all) < size)
                    break;
                memory = node.of[0];
            }
            else if (node.term->op == Op::choose)
                memory = node.of[nodes[node.of[0]].value.is_zero() ? 2 : 1];
            else
                break;
        }
        calculated += steps / 8;
        return memory;
    }

    Number calculate_load(const Node &node)
    {
        Number value(node.term->bits);
        std::array<uint8_t, Number::most_bits / 8> read{};
        const Number &address = nodes[node.of[1]].value;
        const uint32_t memory =
            find_writer_of_any(node.of[0], address.low(), uint32_t(value.bits() / 8));
        for (uint32_t at = 0; at < value.bits() / 8; ++at)
        {
            const uint64_t place = (address.low() + at) & mask_of(address.bits());
            const auto [from, distance] = find_writer(memory, place);
            read[at] =
                nodes[from].term->op == Op::memory
                    ? read_byte(nodes[from].key, place)
                    : uint8_t(extract(nodes[nodes[from].of[2]].value, distance * 8, 8).low());
        }
        return Number::from_bytes(read.data(), value.bits() / 8);
    }

    Number calculate_node(const Node &node)
    {
        std::vector<Number> of;
        if (node.term->op != Op::load)
            for (uint32_t operand : node.of)
                of.push_back(nodes[operand].value);
        switch (node.term->op)
        {
        case Op::number:
            return terms->number_of(node.term);
        case Op::address:
            return Number(node.term->bits, locate(node.term->value));
        case Op::input:
        {
            // What is known about it holds in every solution.
            Number value = read(node.key, node.term->bits);
            value.set_word(0, (value.low() & ~node.term->zeros) | node.term->ones);
            values.insert_or_assign(node.key, value);
            return value;
        }
        case Op::named:
            return read(find_key(node.key, of), node.term->bits);
        case Op::load:
            return calculate_load(node);
        default:
            return calculate_term(node.term->op, node.term->bits, node.term->value, of);
        }
    }

    // Calculates everything, or only what depends on the last change. Returns how many goals
    // are not reached.
    size_t calculate_all(bool is_first)
    {
        for (Node &node : nodes)
        {
            const Op op = node.term->op;
            node.has_changed = is_first ||
                               ((op == Op::input || op == Op::named) && changed_values) ||
                               (op == Op::load && changed_bytes) ||
                               std::any_of(node.of.begin(), node.of.end(), [&](uint32_t operand)
                                           { return nodes[operand].has_changed; });
            if (!node.has_changed || node.term->bits == 0)
                continue;
            const Number value = calculate_node(node);
            ++calculated;
            if (!is_first)
            {
                node.has_changed = value != node.value;
                if (node.has_changed)
                    old_values.emplace_back(uint32_t(&node - nodes.data()), node.value);
            }
            node.value = value;
        }
        // Looking at a term takes time, too.
        calculated += nodes.size() / 8 + 1;
        changed_values = changed_bytes = false;
        return size_t(std::count_if(goals.begin(), goals.end(),
                                    [&](uint32_t goal) { return nodes[goal].value.is_zero(); }));
    }

    // Changes. They are taken back when they make more goals fail.

    void set_value(uint64_t key, const Number &value)
    {
        const auto found = values.find(key);
        old_numbers.emplace_back(key, found == values.end() ? value : found->second);
        values.insert_or_assign(key, value);
        changed_values = true;
    }
    void set_byte(uint64_t key, uint64_t address, uint8_t value)
    {
        uint8_t &byte = bytes[key + address];
        old_bytes.emplace_back(key + address, byte);
        byte = value;
        changed_bytes = true;
    }
    void forget_changes()
    {
        old_values.clear();
        old_numbers.clear();
        old_bytes.clear();
    }
    void take_back()
    {
        for (size_t at = old_values.size(); at-- != 0;)
            nodes[old_values[at].first].value = old_values[at].second;
        for (size_t at = old_numbers.size(); at-- != 0;)
            values.insert_or_assign(old_numbers[at].first, old_numbers[at].second);
        for (size_t at = old_bytes.size(); at-- != 0;)
            bytes[old_bytes[at].first] = old_bytes[at].second;
        forget_changes();
    }

    // One of the operands for which the function is true, or nothing.
    template <class Test> std::optional<uint32_t> pick(const Node &node, Test test)
    {
        std::optional<uint32_t> found;
        uint32_t count = 0;
        for (uint32_t at = 0; at < node.of.size(); ++at)
            if (!nodes[node.of[at]].is_fixed && test(at) && happens(++count))
                found = at;
        return found;
    }

    // From one number to another one, often one of these two.
    Number pick_between(const Number &low, const Number &high)
    {
        if (low.bits() > 64)
            return happens(2) ? low : high;
        const uint64_t choice = random() % 4, distance = high.low() - low.low();
        if (choice == 0)
            return low;
        if (choice == 1)
            return high;
        const uint64_t step = choice == 2 ? random() : random() % 64;
        return Number(low.bits(),
                      low.low() + (distance == ~uint64_t(0) ? step : step % (distance + 1)));
    }

    // An operand, and the value that it has to get.
    using Step = std::optional<std::pair<uint32_t, Number>>;

    // For "a is below b", or the opposite.
    Step step_below(const Node &node, bool is_wanted, bool has_sign)
    {
        const uint32_t bits = nodes[node.of[0]].value.bits();
        const Number first(bits), last = Number::ones(bits);
        const Number sign = has_sign ? shift_left(Number(bits, 1), bits - 1) : Number(bits);
        const Number a = bit_xor(nodes[node.of[0]].value, sign),
                     b = bit_xor(nodes[node.of[1]].value, sign);
        const auto side = pick(node, [&](uint32_t at)
                               { return !is_wanted || !(at == 0 ? b == first : a == last); });
        if (!side)
            return std::nullopt;
        const Number one(bits, 1);
        const Number value =
            *side == 0 ? (is_wanted ? pick_between(first, subtract(b, one)) : pick_between(b, last))
                       : (is_wanted ? pick_between(add(a, one), last) : pick_between(first, a));
        return std::make_pair(*side, bit_xor(value, sign));
    }

    // All but one operand, as the operation joins them.
    Number join_others(const Node &node, uint32_t left_out) const
    {
        std::vector<Number> of;
        for (uint32_t at = 0; at < node.of.size(); ++at)
            if (at != left_out)
                of.push_back(nodes[node.of[at]].value);
        return of.size() == 1
                   ? of[0]
                   : calculate_term(node.term->op, node.term->bits, node.term->value, of);
    }

    Step step_multiply(const Node &node, const Number &target)
    {
        const auto at = pick(node, [](uint32_t) { return true; });
        if (!at)
            return std::nullopt;
        const uint32_t bits = target.bits();
        const Number others = join_others(node, *at);
        const uint32_t zeros = others.count_trailing_zeros();
        // Another operand has to change first.
        if (zeros > target.count_trailing_zeros() || others.is_zero())
            return std::make_pair(*at, bit_or(guess(bits), Number(bits, 1)));
        const Number value =
            multiply(shift_right(target, zeros), invert(shift_right(others, zeros)));
        // The highest bits make no difference.
        const Number used = shift_right(Number::ones(bits), zeros);
        return std::make_pair(*at,
                              bit_or(bit_and(value, used), bit_and(guess(bits), bit_not(used))));
    }

    Step step_shift(const Node &node, const Number &target)
    {
        const Op op = node.term->op;
        const Number &value = nodes[node.of[0]].value;
        const Number &distance = nodes[node.of[1]].value;
        const uint32_t bits = target.bits();
        const auto at = pick(node, [](uint32_t) { return true; });
        if (!at)
            return std::nullopt;
        if (*at == 1)
        {
            // A distance that is right, if there is one.
            std::vector<uint32_t> right;
            for (uint32_t each = 0; each < bits; ++each)
                if (calculate_term(op, bits, node.term->value,
                                   {value, Number(distance.bits(), each)}) == target)
                    right.push_back(each);
            const uint64_t found =
                right.empty() ? random() % bits : right[size_t(random()) % right.size()];
            return std::make_pair(1u, Number(distance.bits(), found));
        }
        const uint64_t far = to_distance(distance);
        if (far >= bits)
            return std::make_pair(0u, guess(bits));
        if (op == Op::shift_left)
        {
            const Number kept = shift_right(Number::ones(bits), far);
            return std::make_pair(0u,
                                  bit_or(shift_right(target, far), bit_and(value, bit_not(kept))));
        }
        const Number kept = shift_left(Number::ones(bits), far);
        return std::make_pair(0u, bit_or(shift_left(target, far), bit_and(value, bit_not(kept))));
    }

    Step step_divide(const Node &node, const Number &target)
    {
        const Number &a = nodes[node.of[0]].value, &b = nodes[node.of[1]].value;
        const auto at = pick(node, [](uint32_t) { return true; });
        if (!at)
            return std::nullopt;
        const bool is_quotient = node.term->op == Op::divide || node.term->op == Op::divide_signed;
        if (*at == 1)
            return std::make_pair(1u, is_quotient && !target.is_zero() ? divide(a, target)
                                                                       : guess(target.bits()));
        if (b.is_zero())
            return std::make_pair(0u, target);
        if (is_quotient)
            return std::make_pair(
                0u, add(multiply(target, b), happens(2) ? Number(target.bits()) : remainder(a, b)));
        return std::make_pair(0u, add(multiply(divide(a, b), b), target));
    }

    Step step_bits(const Node &node, const Number &target)
    {
        const Op op = node.term->op;
        const Number &now = node.value;
        // Only an operand that is in the way.
        const auto at =
            pick(node,
                 [&](uint32_t each)
                 {
                     const Number &value = nodes[node.of[each]].value;
                     if (op == Op::bit_xor)
                         return true;
                     // Bits that have to become 1, and those that become 0.
                     const Number rise = bit_and(target, bit_not(now)),
                                  fall = bit_and(now, bit_not(target));
                     return op == Op::bit_and
                                ? !bit_and(rise, bit_not(value)).is_zero() || !fall.is_zero()
                                : !bit_and(fall, value).is_zero() || !rise.is_zero();
                 });
        if (!at)
            return std::nullopt;
        const Number others = join_others(node, *at), &value = nodes[node.of[*at]].value;
        if (op == Op::bit_xor)
            return std::make_pair(*at, bit_xor(target, others));
        if (op == Op::bit_and)
            // Where the others have a 0, this one can stay.
            return std::make_pair(*at, bit_or(target, bit_and(value, bit_not(others))));
        return std::make_pair(*at, bit_and(target, bit_or(value, bit_not(others))));
    }

    Step step_choose(const Node &node, const Number &target)
    {
        const bool is_first = !nodes[node.of[0]].value.is_zero();
        const uint32_t now = is_first ? 1 : 2, other = is_first ? 2 : 1;
        const bool can_switch = !nodes[node.of[0]].is_fixed,
                   can_stay = !nodes[node.of[now]].is_fixed;
        const bool is_there = nodes[node.of[other]].value == target;
        const bool is_dead_end = nodes[node.of[other]].is_fixed && !is_there;
        if (can_switch && (!can_stay || (is_there && !happens(4)) || (!is_dead_end && happens(4))))
            return std::make_pair(0u, Number(1, is_first ? 0 : 1));
        if (can_stay)
            return std::make_pair(now, target);
        return std::nullopt;
    }

    Step step_join(const Node &node, const Number &target)
    {
        std::vector<Number> parts(node.of.size());
        uint32_t from = 0;
        for (size_t at = node.of.size(); at-- != 0;)
        {
            const uint32_t bits = nodes[node.of[at]].value.bits();
            parts[at] = extract(target, from, bits);
            from += bits;
        }
        const auto at =
            pick(node, [&](uint32_t each) { return nodes[node.of[each]].value != parts[each]; });
        if (!at)
            return std::nullopt;
        return std::make_pair(*at, parts[*at]);
    }

    // Changes memory, or goes on with the value of a store or with an address.
    Step step_load(uint32_t at, const Number &target)
    {
        const Node &node = nodes[at];
        const Number &address = nodes[node.of[1]].value;
        const bool can_move = !nodes[node.of[1]].is_fixed;
        if (can_move && happens(16))
            return std::make_pair(node.of[1], guess(address.bits()));
        std::optional<uint32_t> store;
        Number stored;
        for (uint32_t byte = 0; byte < target.bits() / 8; ++byte)
        {
            const uint8_t wanted = uint8_t(extract(target, byte * 8, 8).low());
            if (wanted == uint8_t(extract(node.value, byte * 8, 8).low()))
                continue;
            const uint64_t place = add(address, Number(address.bits(), byte)).low();
            const auto [from, distance] = find_writer(node.of[0], place);
            if (nodes[from].term->op == Op::memory)
            {
                set_byte(nodes[from].key, place, wanted);
                continue;
            }
            if (store && *store != from)
                continue;
            if (!store)
                stored = nodes[nodes[from].of[2]].value;
            store = from;
            for (uint32_t bit = 0; bit < 8; ++bit)
                stored.set_bit(distance * 8 + bit, wanted >> bit & 1);
        }
        if (!store)
            return std::nullopt;
        if (!nodes[nodes[*store].of[2]].is_fixed)
            return std::make_pair(nodes[*store].of[2], stored);
        // The value of the store cannot change, so one of the two goes to another place.
        const uint32_t other = nodes[*store].of[1];
        if (can_move && (nodes[other].is_fixed || happens(2)))
            return std::make_pair(node.of[1], guess(address.bits()));
        if (!nodes[other].is_fixed)
            return std::make_pair(other, guess(address.bits()));
        return std::nullopt;
    }

    // The operand that changes so that the term gets a value, if nothing else does.
    Step step(const Node &node, const Number &target)
    {
        const auto alone = [&](const Number &value) -> Step
        {
            if (nodes[node.of[0]].is_fixed)
                return std::nullopt;
            return std::make_pair(0u, value);
        };
        const uint32_t bits = node.term->bits;
        switch (node.term->op)
        {
        case Op::add:
        {
            const auto at = pick(node, [](uint32_t) { return true; });
            if (!at)
                return std::nullopt;
            return std::make_pair(*at, subtract(target, join_others(node, *at)));
        }
        case Op::subtract:
        {
            const auto at = pick(node, [](uint32_t) { return true; });
            if (!at)
                return std::nullopt;
            const Number &other = nodes[node.of[1 - *at]].value;
            return std::make_pair(*at, *at == 0 ? add(target, other) : subtract(other, target));
        }
        case Op::multiply:
            return step_multiply(node, target);
        case Op::divide:
        case Op::divide_signed:
        case Op::remainder:
        case Op::remainder_signed:
            return step_divide(node, target);
        case Op::bit_and:
        case Op::bit_or:
        case Op::bit_xor:
            return step_bits(node, target);
        case Op::bit_not:
            return alone(bit_not(target));
        case Op::negate:
            return alone(negate(target));
        case Op::shift_left:
        case Op::shift_right:
        case Op::shift_right_signed:
            return step_shift(node, target);
        case Op::zero_extend:
        case Op::sign_extend:
            return alone(extract(target, 0, nodes[node.of[0]].value.bits()));
        case Op::extract:
        {
            Number value = nodes[node.of[0]].value;
            for (uint32_t bit = 0; bit < bits; ++bit)
                value.set_bit(uint32_t(node.term->value) + bit, target.bit(bit));
            return alone(value);
        }
        case Op::join:
            return step_join(node, target);
        case Op::equal:
        {
            const auto at = pick(node, [](uint32_t) { return true; });
            if (!at)
                return std::nullopt;
            const Number &other = nodes[node.of[1 - *at]].value;
            if (!target.is_zero())
                return std::make_pair(*at, other);
            const Number value = guess(other.bits());
            return std::make_pair(*at,
                                  value == other ? add(other, Number(other.bits(), 1)) : value);
        }
        case Op::below:
            return step_below(node, !target.is_zero(), false);
        case Op::less:
            return step_below(node, !target.is_zero(), true);
        case Op::choose:
            return step_choose(node, target);
        case Op::parity:
        {
            Number value = nodes[node.of[0]].value;
            const uint32_t bit = uint32_t(random() % 8);
            value.set_bit(bit, !value.bit(bit));
            return alone(value);
        }
        case Op::leading_zeros:
        case Op::trailing_zeros:
        {
            if (!is_below(target, Number(bits, bits)))
                return alone(Number(bits));
            const uint32_t count = uint32_t(target.low());
            const Number ones = Number::ones(bits);
            const Number highest = shift_left(Number(bits, 1), bits - 1);
            const Number value =
                bit_or(guess(bits), node.term->op == Op::leading_zeros ? highest : Number(bits, 1));
            return alone(node.term->op == Op::leading_zeros
                             ? shift_right(value, count)
                             : bit_and(shift_left(value, count), ones));
        }
        case Op::ones:
            return alone(target.low() >= bits ? Number::ones(bits)
                                              : subtract(shift_left(Number(bits, 1), target.low()),
                                                         Number(bits, 1)));
        default:
            return std::nullopt;
        }
    }

    // Changes one thing from outside so that a term can get a value.
    void change(uint32_t at, Number target)
    {
        for (;;)
        {
            const Node &node = nodes[at];
            if (node.is_fixed || node.value == target)
                return;
            switch (node.term->op)
            {
            case Op::input:
                target.set_word(0, (target.low() & ~node.term->zeros) | node.term->ones);
                set_value(node.key, target);
                return;
            case Op::named:
            {
                std::vector<Number> of;
                for (uint32_t operand : node.of)
                    of.push_back(nodes[operand].value);
                set_value(find_key(node.key, of), target);
                return;
            }
            case Op::load:
            {
                const Step next = step_load(at, target);
                if (!next)
                    return;
                at = next->first;
                target = next->second;
                break;
            }
            default:
            {
                const Step next = step(node, target);
                if (!next)
                    return;
                at = node.of[next->first];
                target = next->second;
                break;
            }
            }
        }
    }

    bool try_once(size_t most_terms)
    {
        size_t failed = calculate_all(true);
        // Without progress for some time, other numbers are a better start.
        const size_t most_idle = 50 + 20 * goals.size();
        size_t best = failed;
        for (size_t idle = 0; failed != 0 && idle < most_idle && calculated < most_terms; ++idle)
        {
            uint32_t goal = 0, count = 0;
            for (uint32_t each : goals)
                if (nodes[each].value.is_zero() && happens(++count))
                    goal = each;
            forget_changes();
            change(goal, Number(1, 1));
            if (!changed_values && !changed_bytes)
            {
                ++calculated;
                continue;
            }
            const size_t now = calculate_all(false);
            if (now > failed && !happens(8))
            {
                take_back();
                continue;
            }
            failed = now;
            if (failed < best)
            {
                best = failed;
                idle = 0;
            }
        }
        return failed == 0;
    }

    bool find(const Terms &known, const std::vector<Term> &conditions, size_t most_terms)
    {
        prepare(known, conditions);
        calculated = 0;
        state = 1;
        do
        {
            if (try_once(most_terms))
            {
                Evaluation evaluation(known, *this);
                if (std::none_of(conditions.begin(), conditions.end(), [&](Term condition)
                                 { return evaluation.value_of(condition).is_zero(); }))
                    return true;
                ++wrong;
            }
            values.clear();
            bytes.clear();
        } while (calculated < most_terms);
        return false;
    }

    const Terms *terms = nullptr;
    std::vector<Node> nodes;
    std::vector<uint32_t> goals;
    std::vector<uint64_t> numbers;
    // By the key of an input, or of a named operation with its operands.
    std::unordered_map<uint64_t, Number> values;
    // By the key of a memory and an address.
    std::unordered_map<uint64_t, uint8_t> bytes;
    bool changed_values = false, changed_bytes = false;
    // What the last change has replaced.
    std::vector<std::pair<uint32_t, Number>> old_values;
    std::vector<std::pair<uint64_t, Number>> old_numbers;
    std::vector<std::pair<uint64_t, uint8_t>> old_bytes;
    uint64_t state = 1;
    size_t calculated = 0, wrong = 0;
};

Search::Search() : data_(std::make_unique<Data>()) {}

Search::~Search() = default;

bool Search::find(const Terms &terms, const std::vector<Term> &conditions, size_t most_terms)
{
    return data_->find(terms, conditions, most_terms);
}

void Search::forget()
{
    data_->values.clear();
    data_->bytes.clear();
}

void Search::begin_with(const std::string &input, const Number &value)
{
    data_->values.insert_or_assign(Data::find_key(input, value.bits()), value);
}

void Search::begin_with(const std::string &memory, uint64_t address, uint8_t value)
{
    data_->bytes[Data::find_key(memory, 0) + address] = value;
}

Environment &Search::solution() { return *data_; }

size_t Search::count_wrong() const { return data_->wrong; }
} // namespace chernobog::symbolic

// Loads and stores at places that can be the same. Random ones are executed with terms, with
// and without rules. Whenever all assumptions hold, both have the same values, and when one
// does not hold, the comparison notices it.
#include "symbolic/memory/regions.hpp"
#include "symbolic/memory/resolve.hpp"
#include "symbolic/prove/question.hpp"
#include "symbolic_random.hpp"

#include <cstring>
#include <thread>

using namespace symbolic_tests;

namespace
{
constexpr uint64_t frame_before = 0x100, frame_after = 8, new_size = 64;

// Pointers that are often close to each other.
class Pointers : public RandomInputs
{
  public:
    explicit Pointers(uint64_t seed) : RandomInputs(seed), random_{mix(seed)}
    {
        stack_ = (random_.next() & 0x7ffffffff0) + 8;
        const uint64_t heap = random_.next() & 0x7ffffffff0;
        for (const char *name : {"p", "q", "new"})
            pointers_[name] = random_.happens(3)   ? stack_ + random_.below(64) - 48
                              : random_.happens(2) ? heap + random_.below(80)
                                                   : random_.next() & 0x7ffffffff0;
        pointers_["rsp"] = stack_;
    }

    Number input(const std::string &name, uint32_t bits) override
    {
        if (const auto found = pointers_.find(name); found != pointers_.end())
            return Number(bits, found->second);
        // An index that is small more often than not.
        const Number value = RandomInputs::input(name, bits);
        return mix(value.low()) % 3 == 0 ? value : Number(bits, value.low() % 24);
    }
    // Some places have pointers.
    uint8_t byte(const std::string &memory, uint64_t address) override
    {
        const uint64_t place = hash(memory) + address / 8;
        if (mix(place) % 3 == 0)
            return RandomInputs::byte(memory, address);
        const char *const names[] = {"rsp", "p", "q", "new"};
        const uint64_t value = pointers_[names[mix(place + 1) % 4]] - mix(place + 2) % 32;
        return uint8_t(value >> address % 8 * 8);
    }
    uint64_t locate(uint64_t address) override { return address + 0x400000; }

  private:
    Random random_;
    uint64_t stack_;
    std::map<std::string, uint64_t> pointers_;
};

struct Numbers
{
    size_t compared = 0, refuted = 0, needed = 0, proved = 0, unknown = 0, assumptions = 0;
};

class MemoryTest
{
  public:
    explicit MemoryTest(uint64_t seed)
        : name_("memory " + std::to_string(seed)), random_{mix(seed)}, regions_(terms_),
          memory_(terms_.memory("memory")), plain_(memory_)
    {
        regions_.add_object(terms_.input("rsp", 64), frame_before, frame_after);
        regions_.add_object(terms_.input("new", 64), 0, new_size);
    }

    void run(Numbers &numbers)
    {
        const uint32_t count = 2 + random_.below(10);
        for (uint32_t at = 0; at < count; ++at)
        {
            const uint32_t bits = 8u << random_.below(4);
            const Pair place = address();
            if (random_.happens(2))
            {
                const Pair stored = value(bits);
                memory_ = terms_.store(memory_, place.simple, stored.simple);
                plain_ = keep(Op::store, 0, {plain_, place.plain, stored.plain});
            }
            else
                values_.push_back({terms_.load(memory_, place.simple, bits),
                                   keep(Op::load, bits, {plain_, place.plain})});
        }
        if (!values_.empty())
        {
            const Term last = values_.back().plain;
            values_.push_back({resolve_loads(terms_, {last}).at(0), last});
        }
        const std::vector<Assumption> assumptions = regions_.assumptions();
        numbers.assumptions += assumptions.size();
        for (uint64_t seed = 1; seed <= 24; ++seed)
            compare(mix(random_.next() + seed), assumptions, numbers);
        // Z3 needs much more time than a comparison.
        if (!values_.empty() && random_.happens(4))
            prove(values_[values_.size() - 1 - random_.below(2)], assumptions, numbers);
    }

  private:
    // The same value, with and without rules.
    struct Pair
    {
        Term simple = nullptr, plain = nullptr;
    };

    Term keep(Op op, uint32_t bits, std::vector<Term> of, uint64_t value = 0)
    {
        return terms_.keep(op, bits, std::move(of), value);
    }
    Pair add(const Pair &a, const Pair &b)
    {
        return {terms_.add(a.simple, b.simple), keep(Op::add, 64, {a.plain, b.plain})};
    }
    Pair number(uint64_t value)
    {
        const Term made = terms_.number(64, value);
        return {made, made};
    }

    Pair address()
    {
        Pair base;
        switch (random_.below(8))
        {
        case 0:
        case 1:
        case 2:
            base.simple = base.plain = terms_.input("rsp", 64);
            // Aligned like the frame of a function with vectors.
            if (random_.happens(4))
            {
                const Term mask = terms_.number(64, uint64_t(0) - 32);
                base = {terms_.bit_and(base.simple, mask),
                        keep(Op::bit_and, 64, {base.plain, mask})};
            }
            break;
        case 3:
            base.simple = base.plain = terms_.input("p", 64);
            break;
        case 4:
            base.simple = base.plain = terms_.input("q", 64);
            break;
        case 5:
            base.simple = base.plain = terms_.input("new", 64);
            break;
        case 6:
            base.simple = base.plain = terms_.address(64, 0x1000);
            break;
        default:
        {
            // One that was loaded before.
            std::vector<Pair> found;
            for (const Pair &each : values_)
                if (each.simple->bits == 64)
                    found.push_back(each);
            if (found.empty())
                return address();
            base = found[random_.below(uint32_t(found.size()))];
            break;
        }
        }
        base = add(base, number(uint64_t(0) - random_.below(48) + random_.below(16)));
        if (random_.happens(3))
        {
            const bool is_long = random_.happens(3);
            const Term index = terms_.input(is_long ? "i" : "j", is_long ? 32 : 8);
            const Term wide = keep(Op::zero_extend, 64, {index});
            const Term size = terms_.number(64, 1u << random_.below(4));
            base = add(base, {terms_.multiply(terms_.resize(index, 64), size),
                              keep(Op::multiply, 64, {wide, size})});
        }
        return base;
    }

    Pair value(uint32_t bits)
    {
        if (bits == 64 && random_.happens(2))
            return address();
        if (!values_.empty() && random_.happens(2))
            for (const Pair &each : values_)
                if (each.simple->bits == bits)
                    return each;
        const Term made = terms_.input("v" + std::to_string(random_.below(5)), bits);
        return {made, made};
    }

    void compare(uint64_t seed, const std::vector<Assumption> &assumptions, Numbers &numbers)
    {
        Pointers inputs(seed);
        Evaluation evaluation(terms_, inputs);
        bool is_right = true;
        for (const Assumption &each : assumptions)
            for (const Assumption::Condition &condition : each.conditions)
                is_right = is_right && !evaluation.value_of(condition.term).is_zero();
        bool is_same = true;
        for (const Pair &each : values_)
            is_same =
                is_same && evaluation.value_of(each.simple) == evaluation.value_of(each.plain);
        for (const char *object : {"rsp", "p", "new"})
            for (uint64_t at = 0; at < 0x50; at += 4)
            {
                const Term place = terms_.number(64, inputs.input(object, 64).low() + at -
                                                         (*object == 'r' ? 0x48 : 0));
                is_same = is_same && evaluation.value_of(keep(Op::load, 32, {memory_, place})) ==
                                         evaluation.value_of(keep(Op::load, 32, {plain_, place}));
            }
        if (is_right)
        {
            ++numbers.compared;
            check(is_same, name_ + ": all assumptions hold, and a value is wrong");
            return;
        }
        ++numbers.refuted;
        numbers.needed += !is_same;
    }

    void prove(const Pair &value, const std::vector<Assumption> &assumptions, Numbers &numbers)
    {
        if (value.simple == value.plain)
            return;
        Limits limits;
        limits.steps = 1000000;
        limits.milliseconds = 2000;
        Question question(terms_, limits, random_.happens(2));
        for (const Assumption &each : assumptions)
            for (const Assumption::Condition &condition : each.conditions)
                question.require(condition.term);
        question.require(keep(Op::bit_not, 1, {keep(Op::equal, 1, {value.simple, value.plain})}));
        const Answer answer = question.ask();
        check(answer != Answer::possible,
              name_ + ": Z3 found a difference: " + to_text(terms_, value.plain) + " is not " +
                  to_text(terms_, value.simple));
        ++(answer == Answer::impossible ? numbers.proved : numbers.unknown);
    }

    std::string name_;
    Random random_;
    Terms terms_;
    Regions regions_;
    Term memory_, plain_;
    std::vector<Pair> values_;
};

void test_random(size_t count)
{
    constexpr size_t parts = 16;
    std::vector<std::thread> threads;
    std::vector<Numbers> all(parts);
    for (size_t part = 0; part < parts; ++part)
        threads.emplace_back(
            [&, part]
            {
                for (size_t at = part; at < count; at += parts)
                    MemoryTest(at + 1).run(all[part]);
            });
    for (std::thread &thread : threads)
        thread.join();
    Numbers sum;
    for (const Numbers &each : all)
    {
        sum.compared += each.compared;
        sum.refuted += each.refuted;
        sum.needed += each.needed;
        sum.proved += each.proved;
        sum.unknown += each.unknown;
        sum.assumptions += each.assumptions;
    }
    std::printf("%zu programs with %zu assumptions: %zu comparisons, %zu refuted assumptions, "
                "%zu of them with another value, %zu proofs, %zu questions without an answer\n",
                count, sum.assumptions, sum.compared, sum.refuted, sum.needed, sum.proved,
                sum.unknown);
    check(sum.compared > count && sum.needed > count / 10 && sum.proved > sum.unknown,
          "the programs do not show enough");
}

// What the rules find out for typical functions.
void test_places()
{
    Terms t;
    Regions regions(t);
    const Term sp = t.input("rsp", 64), p = t.input("p", 64), q = t.input("q", 64);
    const Term fresh = t.input("new", 64), memory = t.memory("memory");
    const Term a = t.input("a", 64), b = t.input("b", 64);
    regions.add_object(sp, 0x1000, 8);
    regions.add_object(fresh, 0, 64);
    const auto below = [&](uint64_t distance) { return t.subtract(sp, t.number(64, distance)); };
    const Term index = t.resize(t.input("i", 8), 64);
    const auto load = [&](Term from, Term place) { return t.load(from, place, 64); };

    // A register that is saved, an array with a limit, and a store to a given pointer. The
    // pointer has to miss the register, the array, and the return address.
    Term now = t.store(memory, below(8), a);
    now = t.store(now, t.add(below(0x200), index), t.input("c", 8));
    check(load(now, below(8)) == a, "an index with a limit reaches a saved register");
    check(regions.assumptions().empty(), "an assumption for something that is proved");
    now = t.store(now, p, b);
    check(load(now, below(8)) == a, "a pointer reaches a saved register");
    check(load(now, sp) == load(memory, sp), "a pointer reaches the return address");
    check(regions.assumptions().size() == 1 &&
              regions.assumptions()[0].kind == Assumption::Kind::outside &&
              regions.assumptions()[0].object == sp && regions.assumptions()[0].pointer == p &&
              regions.assumptions()[0].conditions.size() == 3,
          "the assumption for a pointer is another one");
    // The frame of the caller is not the function's own one.
    check(load(t.store(now, q, a), t.add(sp, 16)) != load(now, t.add(sp, 16)),
          "a pointer does not reach the frame of the caller");
    // Two pointers can be the same.
    check(load(t.store(now, q, a), p) != b, "two pointers are never the same");
    check(load(t.store(now, fresh, a), p) == b, "new memory is known already");

    // An index without a limit can leave its array, but not without a word about it.
    const size_t before = regions.assumptions().size();
    const Term far = t.add(below(0x200), t.multiply(a, t.number(64, 8)));
    now = t.store(memory, far, b);
    check(load(now, below(8)) != load(memory, below(8)), "an index without a limit stays small");
    check(load(now, p) == load(memory, p), "a given place changes with an array of the frame");
    const auto &last = regions.assumptions().back();
    check(regions.assumptions().size() > before && last.kind == Assumption::Kind::inside &&
              last.object == sp,
          "nothing tells that the index is assumed to be small");

    // A pointer to the frame that was stored can be found again.
    now = t.store(memory, q, below(0x40));
    const Term found = t.load(now, p, 64);
    check(regions.find_origins(found).count(sp) == 1, "a stored address of the frame got lost");
    now = t.store(now, found, a);
    check(load(t.store(now, below(0x40), b), found) != a, "a stored pointer is not the frame");
    // One in the frame itself is only found there.
    now = t.store(t.store(memory, below(0x40), below(0x80)), q, a);
    check(regions.find_origins(t.load(now, p, 64)).empty(),
          "a place in the frame was read with a given pointer");
    // What calls give back can have it, when somebody says so.
    const Term result = t.input("result", 64);
    regions.add_origin(result, {sp});
    now = t.store(t.store(memory, below(0x40), a), result, b);
    check(load(now, below(0x40)) != a, "a result that can point to the frame does not");

    // Without regions nothing is known about pointers.
    Terms other;
    const Term s = other.input("rsp", 64), r = other.input("p", 64);
    Term state = other.store(other.memory("memory"), s, other.input("a", 64));
    state = other.store(state, r, other.input("b", 64));
    check(other.load(state, s, 64) != other.input("a", 64), "a fact without a reason");
}
} // namespace

int main(int count, char **arguments)
{
    test_places();
    test_random(count > 1 && std::strcmp(arguments[1], "--long") == 0 ? 40000 : 4000);
    if (failures)
    {
        std::fprintf(stderr, "%d failures\n", failures.load());
        return 1;
    }
    std::puts("symbolic memory: all places passed");
    return 0;
}

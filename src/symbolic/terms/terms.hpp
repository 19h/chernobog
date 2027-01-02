#pragma once
#include "deadline.hpp"
#include "symbolic/code/code.hpp"
#include <deque>
#include <functional>
#include <map>
#include <unordered_map>
#include <unordered_set>

// What a function calculates, for every input. Terms that are equal in form are one object, and
// every term is made in its simplest form at once.
namespace chernobog::symbolic
{
struct TermNode;
using Term = const TermNode *;

// The operations are those of steps, with these differences:
// - The commutative ones and `join` have two operands or more. A number is the last one.
// - `subtract` and `negate` become `add` and `multiply`.
// - All of memory is a term without bits. It is the first operand of `load` and the result of
//   `store`, which has the memory before it as its first operand.
// - `value` is the number of a name for `named`, `input` and `memory`. An `outside` or
//   `undefined` result is an `input` with a new name.
// - A division by zero has a result: the quotient is 0, and the remainder is the first operand.
struct TermNode
{
    Op op = Op::number;
    uint16_t bits = 0;
    // The longest way to a term without operands.
    uint32_t depth = 0;
    // In the order in which terms were made. Those of operands are smaller.
    uint32_t number = 0;
    uint64_t value = 0;
    std::vector<Term> of;
    // The bits that are 0 and those that are 1 for every input, of terms with up to 64 bits.
    uint64_t zeros = 0, ones = 0;

  private:
    friend class Terms;
    // Itself, when there is nothing simpler.
    mutable Term simplest = nullptr;
};

// Terms are sorted by the order in which they were made, and not by their addresses, so that
// results do not change from run to run.
struct IsOlder
{
    bool operator()(Term a, Term b) const { return a->number < b->number; }
};

// All bits of a term with up to 64 bits.
inline uint64_t mask_of(uint32_t bits)
{
    return bits >= 64 ? ~uint64_t(0) : (uint64_t(1) << bits) - 1;
}

// A term with an operation, and what a rule made of it.
struct Simplification
{
    const char *rule = nullptr;
    Term before = nullptr, after = nullptr;
};

class Terms
{
  public:
    Terms() = default;
    Terms(const Terms &) = delete;
    Terms &operator=(const Terms &) = delete;

    Term number(const Number &value);
    Term number(uint32_t bits, uint64_t value) { return number(Number(bits, value)); }
    Term truth(bool value) { return number(1, value); }
    // Anything that is given. The same name and bits are the same input.
    Term input(const std::string &name, uint32_t bits);
    // The same, with bits that are known to be 0 or 1.
    Term input(const std::string &name, uint32_t bits, uint64_t zeros, uint64_t ones);
    // An input with a name that was not there before. It begins with `name`.
    Term new_input(const std::string &name, uint32_t bits);
    // All of memory at some time. The same name is the same memory.
    Term memory(const std::string &name);
    Term new_memory(const std::string &name);
    // An address of the database.
    Term address(uint32_t bits, uint64_t value);
    // Whether the program is at these addresses whenever it runs. Proofs use that, and the
    // terms stay the same.
    bool is_program_fixed() const { return is_program_fixed_; }
    void fix_program(bool is_fixed) { is_program_fixed_ = is_fixed; }

    // The simplest form of an operation. `value` is that of `Step`, and `bits` those of the
    // result.
    Term make(Op op, uint32_t bits, std::vector<Term> of, uint64_t value = 0);
    // The operation as it is.
    Term keep(Op op, uint32_t bits, std::vector<Term> of, uint64_t value = 0);
    Term named(const std::string &name, uint32_t bits, std::vector<Term> of);

    Term add(Term a, Term b) { return make(Op::add, a->bits, {a, b}); }
    Term add(Term a, uint64_t b) { return add(a, number(a->bits, b)); }
    Term subtract(Term a, Term b) { return make(Op::subtract, a->bits, {a, b}); }
    Term multiply(Term a, Term b) { return make(Op::multiply, a->bits, {a, b}); }
    Term negate(Term a) { return make(Op::negate, a->bits, {a}); }
    Term bit_and(Term a, Term b) { return make(Op::bit_and, a->bits, {a, b}); }
    Term bit_or(Term a, Term b) { return make(Op::bit_or, a->bits, {a, b}); }
    Term bit_xor(Term a, Term b) { return make(Op::bit_xor, a->bits, {a, b}); }
    Term bit_not(Term a) { return make(Op::bit_not, a->bits, {a}); }
    Term equal(Term a, Term b) { return make(Op::equal, 1, {a, b}); }
    Term below(Term a, Term b) { return make(Op::below, 1, {a, b}); }
    Term less(Term a, Term b) { return make(Op::less, 1, {a, b}); }
    Term choose(Term condition, Term yes, Term no)
    {
        return make(Op::choose, yes->bits, {condition, yes, no});
    }
    Term extract(Term a, uint32_t from, uint32_t bits)
    {
        return make(Op::extract, bits, {a}, from);
    }
    Term join(Term high, Term low) { return make(Op::join, high->bits + low->bits, {high, low}); }
    // To any other number of bits.
    Term resize(Term a, uint32_t bits);
    Term resize_signed(Term a, uint32_t bits);
    Term is_zero(Term a) { return equal(a, number(Number(a->bits))); }
    // Whether the highest bit is set.
    Term is_negative(Term a) { return less(a, number(Number(a->bits))); }
    Term load(Term memory, Term address, uint32_t bits)
    {
        return make(Op::load, bits, {memory, address});
    }
    Term store(Term memory, Term address, Term value)
    {
        return make(Op::store, 0, {memory, address, value});
    }

    // Of an `Op::number`.
    Number number_of(Term term) const;
    std::optional<Number> find_number(Term term) const;
    const std::string &name_of(Term term) const { return names_.at(size_t(term->value)); }
    size_t count() const { return nodes_.size(); }

    // Called for each simplification.
    std::function<void(const Simplification &)> watch;
    // Whether two places in memory have no byte in common for a reason that their addresses
    // alone do not tell. The sizes are in bytes.
    std::function<bool(Term a, uint32_t size_a, Term b, uint32_t size_b)> are_apart;
    // For a state of memory without stores: an older one that has the same bytes at a place.
    std::function<Term(Term memory, Term address, uint32_t size)> find_older;
    // For memory that never changes, at an address of the database: a number, or an address.
    std::function<Term(uint64_t address, uint32_t bits)> read_constant;
    // Values that somebody has given to places in one memory, by their addresses.
    Term start = nullptr;
    std::vector<std::pair<Term, Term>> fixed;
    // Whether nothing is simplified.
    bool is_plain = false;
    // For the work that makes these terms. When it is over, a new term can throw `OutOfTime`.
    // All terms and everything that is known about them stay right.
    Deadline deadline;

  private:
    // How many new terms come between two looks at the deadline.
    static constexpr size_t terms_between_checks = 256;
    struct Hash
    {
        size_t operator()(Term term) const;
    };
    struct IsSame
    {
        bool operator()(Term a, Term b) const;
    };

    uint64_t find_name(const std::string &name);
    std::string find_new_name(const std::string &name);
    Term intern(TermNode &&node);
    Term simplify(Term term);

    std::deque<TermNode> nodes_;
    std::unordered_set<Term, Hash, IsSame> known_;
    std::deque<Number> long_numbers_;
    std::map<std::pair<uint32_t, std::string>, uint64_t> long_number_ids_;
    std::deque<std::string> names_;
    std::unordered_map<std::string, uint64_t> name_ids_;
    std::unordered_map<std::string, uint32_t> new_names_;
    bool is_program_fixed_ = false;
};

// All terms that these are made of, and they themselves. Operands come first. The list is empty
// when there are more than `most`.
std::vector<Term> list_terms(const std::vector<Term> &roots, size_t most = ~size_t(0));

// Calculates with two numbers or more, for all operations that only calculate. A division by
// zero has a result.
Number calculate_term(Op op, uint32_t bits, uint64_t value, const std::vector<Number> &of);

// For tests and messages, such as "(add rdi 5)". Terms that occur several times are written as
// often.
std::string to_text(const Terms &terms, Term term);
// The same with other texts for the operands. Those of a term can be much longer than the
// number of its nodes, because it can have the same one many times.
std::string to_text(const Terms &terms, Term term,
                    const std::function<std::string(Term)> &write_operand);
} // namespace chernobog::symbolic

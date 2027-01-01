#pragma once
#include "paths.hpp"
#include "writer.hpp"
#include <functional>

// Expressions of an outline as tokens.
namespace chernobog::symbolic
{
class ExpressionWriter
{
  public:
    // `name_variable` gives every input its name, and every memory but the one of now.
    ExpressionWriter(Outline &outline, const Signature &signature, const Names &names,
                     std::function<std::string(Term)> name_variable)
        : t_(*outline.terms), memory_(outline.memory), stack_(outline.stack), names_(names),
          paths_(outline, signature, names), name_variable_(std::move(name_variable))
    {
    }

    // An expression whose size follows from where it is. A shorter one has zeros above it.
    std::vector<Token> write(Term term) const;
    // For a condition, with the opposite meaning when `is_inverted` is set.
    std::vector<Token> write_condition(Term term, bool is_inverted = false) const;
    // The place in memory that a store changes.
    std::vector<Token> write_store(Term address, uint32_t bits) const
    {
        return write_place(address, bits).tokens;
    }
    // Of a function that is called.
    std::vector<Token> write_target(Term target) const;

    static std::string type_of(uint32_t bits);
    // As in a declaration, with a space or a star at the end. What a variable points at is a
    // part of its type.
    std::string type_of(Term variable) const;

    // An address of the program without anything else, and the distance of one in the frame to
    // the stack pointer at the start.
    std::optional<uint64_t> find_address(Term term) const;
    std::optional<int64_t> find_distance(Term term) const;

  private:
    // From the weakest to the strongest.
    enum class Level : uint8_t
    {
        choice,
        logical_or,
        logical_and,
        bit_or,
        bit_xor,
        bit_and,
        equality,
        comparison,
        shift,
        sum,
        product,
        prefix,
        single
    };
    struct Piece
    {
        std::vector<Token> tokens;
        Level level = Level::single;
        // None for a number, which gets its size from what is around it.
        uint32_t bits = 0;
    };

    // `is_exact` demands that the piece has the size of the term, and not fewer bits or none.
    Piece write(Term term, bool is_exact) const;
    Piece write_plain(Term term) const;
    Piece write_sum(Term term) const;
    // For a choice between a number, when a bit is set, and 0: that number, when a product or a
    // mask says the same, and whether it was negative. `write_bit` writes it.
    std::optional<std::pair<Number, bool>> find_value_of_bit(Term term) const;
    Piece write_bit(Term bit, const Number &value) const;
    // `instead` replaces the number among the operands.
    Piece write_chain(const std::vector<Term> &of, const char *operation, Level level,
                      uint32_t bits, const std::optional<Number> &instead = {}) const;
    Piece write_comparison(Term term, bool is_inverted) const;
    Piece write_call(const std::string &name, const std::vector<Term> &of, uint32_t bits) const;
    // Of an operation that is known by name alone, with the size of its result.
    Piece write_named(Term term) const;
    Piece write_truth(Term term, bool is_inverted) const;
    // `is_free` is for an address to which nothing is added.
    Piece write_address(uint64_t address, uint32_t bits, bool is_free) const;
    Piece write_slot(int64_t distance, bool is_free) const;
    Piece write_item(const Names::Found &found, uint32_t bits, bool is_free,
                     std::optional<uint64_t> address) const;
    Piece write_path(const Path &path, uint32_t bits) const;
    Piece cast(Piece piece, uint32_t bits, char kind = 'u') const;
    Piece join(Piece a, const std::string &operation, Piece b, Level level, uint32_t bits) const;
    static Piece enclose(Piece piece, Level level, bool is_right = false);
    static Token number(const Number &value);

    Piece write_load(Term term) const;
    Piece write_place(Term address, uint32_t bits) const;
    // With a `&` in front of it.
    Piece write_address_of(const Path &path, uint32_t bits) const;
    // `u32[address]`.
    Piece write_numbers(Term address, uint32_t bits) const;

    const Terms &t_;
    Term memory_, stack_;
    const Names &names_;
    // It remembers what it found.
    mutable Paths paths_;
    std::function<std::string(Term)> name_variable_;
};
} // namespace chernobog::symbolic

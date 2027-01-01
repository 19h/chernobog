#pragma once
#include "terms.hpp"

// The value of a term for given inputs.
namespace chernobog::symbolic
{
// Gives nothing for what nobody knows.
class PartialEnvironment
{
  public:
    virtual ~PartialEnvironment() = default;
    virtual MaybeNumber find_input(const std::string &name, uint32_t bits) = 0;
    // One byte of the memory with this name, before any store.
    virtual std::optional<uint8_t> find_byte(const std::string &memory, uint64_t address) = 0;
    // Equal operands need equal results.
    virtual MaybeNumber find_named(const std::string &name, uint32_t bits,
                                   const std::vector<Number> &of) = 0;
    // Where an address of the database is while the program runs.
    virtual uint64_t locate(uint64_t address) = 0;
};

// Knows everything.
class Environment : public PartialEnvironment
{
  public:
    virtual Number input(const std::string &name, uint32_t bits) = 0;
    virtual uint8_t byte(const std::string &memory, uint64_t address) = 0;
    virtual Number named(const std::string &name, uint32_t bits, const std::vector<Number> &of) = 0;

    MaybeNumber find_input(const std::string &name, uint32_t bits) final
    {
        return input(name, bits);
    }
    std::optional<uint8_t> find_byte(const std::string &memory, uint64_t address) final
    {
        return byte(memory, address);
    }
    MaybeNumber find_named(const std::string &name, uint32_t bits,
                           const std::vector<Number> &of) final
    {
        return named(name, bits, of);
    }
};

// Terms without bits have no value.
class Evaluation
{
  public:
    Evaluation(const Terms &terms, PartialEnvironment &environment)
        : terms_(terms), environment_(environment)
    {
    }

    // Nothing when the value depends on something that nobody knows.
    MaybeNumber find(Term term);
    // For an environment that knows everything.
    Number value_of(Term term) { return find(term).value(); }

    // Why nothing is known about a term: an input, an operation that only has a name, or a load
    // from memory with unknown contents.
    Term find_cause(Term term);

    // Somebody has found out what a term is that was not known.
    void give(Term term, const Number &value);
    const std::vector<std::pair<Term, Number>> &given() const { return given_; }

  private:
    struct Byte
    {
        std::optional<uint8_t> value;
        // Otherwise the term that is not known, or nothing when it is the memory itself.
        Term cause = nullptr;
    };

    MaybeNumber calculate(Term term);
    Byte load(Term memory, uint64_t address);

    const Terms &terms_;
    PartialEnvironment &environment_;
    std::unordered_map<Term, MaybeNumber> values_;
    std::vector<std::pair<Term, Number>> given_;
    // Other terms can be known since then.
    bool has_news_ = false;
};
} // namespace chernobog::symbolic

#pragma once
#include "terms.hpp"

// The value of a term for given inputs.
namespace chernobog::symbolic
{
class Environment
{
  public:
    virtual ~Environment() = default;
    virtual Number input(const std::string &name, uint32_t bits) = 0;
    // One byte of the memory with this name, before any store.
    virtual uint8_t byte(const std::string &memory, uint64_t address) = 0;
    // Equal operands need equal results.
    virtual Number named(const std::string &name, uint32_t bits, const std::vector<Number> &of) = 0;
    // Where an address of the database is while the program runs.
    virtual uint64_t locate(uint64_t address) = 0;
};

class Evaluation
{
  public:
    Evaluation(const Terms &terms, Environment &environment)
        : terms_(terms), environment_(environment)
    {
    }

    // Not for terms without bits.
    Number value_of(Term term);

  private:
    uint8_t load(Term memory, uint64_t address);

    const Terms &terms_;
    Environment &environment_;
    std::unordered_map<Term, Number> values_;
};
} // namespace chernobog::symbolic

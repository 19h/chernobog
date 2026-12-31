#pragma once
#include "terms.hpp"

// Executes steps with terms instead of numbers.
namespace chernobog::symbolic
{
// Registers and memory.
class State
{
  public:
    // Every register is an input with its name, and `memory` the one with that name.
    State(Terms &terms, const Code &code);

    Term read(Place place) const;
    void write(uint32_t offset, Term value);
    // The place gets new inputs with this name.
    void forget(Place place, const std::string &name);

    Terms &terms() const { return *terms_; }
    Term memory = nullptr;

  private:
    // A byte is a part of a term.
    struct Byte
    {
        Term term = nullptr;
        uint32_t at = 0;
    };

    Terms *terms_;
    std::vector<Byte> bytes_;
};

// The effect of calls, which steps do not tell.
class Calls
{
  public:
    virtual ~Calls() = default;
    // `target` is nothing for system calls and instructions.
    virtual void call(const Call &call, Term target, const std::vector<Term> &arguments,
                      State &state) = 0;
};

// The steps of one block.
class StepTerms
{
  public:
    StepTerms(const Code &code, const Block &block, State &state, Calls &calls)
        : code_(code), block_(block), state_(state), calls_(calls), values_(block.steps.size())
    {
    }

    // The steps from `from` to before `to`. Those before them come first.
    void run(uint32_t from, uint32_t to);
    void run() { run(0, uint32_t(block_.steps.size())); }
    // The result of a step.
    Term value_of(uint32_t step) const { return values_.at(step); }

  private:
    void run(const Step &step, Term &result);

    const Code &code_;
    const Block &block_;
    State &state_;
    Calls &calls_;
    std::vector<Term> values_;
};
} // namespace chernobog::symbolic

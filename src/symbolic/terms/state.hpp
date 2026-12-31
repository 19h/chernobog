#pragma once
#include "terms.hpp"
#include <memory>

// Executes steps with terms instead of numbers.
namespace chernobog::symbolic
{
// The registers of the code that share no byte with a larger one.
std::vector<const Register *> list_large_registers(const Code &code);

// Registers and memory. A copy is cheap.
class State
{
  public:
    // Every register is an input with its name, and `memory` the one with that name.
    State(Terms &terms, const Code &code);

    Term read(Place place) const;
    void write(uint32_t offset, Term value);
    // Whether a place has the same terms in both, without a look at the terms.
    bool shares(Place place, const State &other) const;

    Terms &terms() const { return *terms_; }
    Term memory = nullptr;

  private:
    // A byte is a part of a term.
    struct Byte
    {
        Term term = nullptr;
        uint32_t at = 0;
    };
    // Copies share those that nobody writes to.
    using Bytes = std::array<Byte, 64>;

    const Byte &at(uint32_t offset) const { return (*parts_.at(offset / 64))[offset % 64]; }

    Terms *terms_;
    std::vector<std::shared_ptr<Bytes>> parts_;
};

// What steps do to anything but registers. `step` is the number of the step in its block.
class Effects
{
  public:
    virtual ~Effects() = default;
    virtual Term load(uint32_t step, State &state, Term address, uint32_t bits);
    virtual void store(uint32_t step, State &state, Term address, Term value);
    // `target` is nothing for system calls and instructions.
    virtual void call(uint32_t step, State &state, const Call &call, Term target,
                      const std::vector<Term> &arguments) = 0;
    // A value that no operand tells, for `undefined` and `outside`.
    virtual Term invent(uint32_t step, State &state, const std::string &name, uint32_t bits);
};

// The steps of one block.
class StepTerms
{
  public:
    StepTerms(const Code &code, const Block &block, State &state, Effects &effects)
        : code_(code), block_(block), state_(state), effects_(effects), values_(block.steps.size())
    {
    }

    // The steps from `from` to before `to`. Those before them come first.
    void run(uint32_t from, uint32_t to);
    void run() { run(0, uint32_t(block_.steps.size())); }
    // The result of a step.
    Term value_of(uint32_t step) const { return values_.at(step); }

  private:
    void run_one(uint32_t number);

    const Code &code_;
    const Block &block_;
    State &state_;
    Effects &effects_;
    std::vector<Term> values_;
};
} // namespace chernobog::symbolic

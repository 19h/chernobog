#pragma once
#include "code.hpp"

namespace chernobog::symbolic
{
// Adds steps to a block and returns their numbers. Operands must have the right bits.
class Builder
{
  public:
    Builder(Code &code, Block &block) : code_(code), block_(block) {}

    uint32_t number(uint32_t bits, uint64_t value);
    uint32_t number(const Number &value);
    uint32_t address(uint64_t value);
    uint32_t read(Place place);
    uint32_t undefined(uint32_t bits);
    uint32_t load(uint32_t address, uint32_t bits);
    uint32_t calculate(Op op, uint32_t a);
    uint32_t calculate(Op op, uint32_t a, uint32_t b);
    uint32_t choose(uint32_t condition, uint32_t yes, uint32_t no);
    uint32_t extract(uint32_t a, uint32_t from, uint32_t bits);
    uint32_t join(uint32_t high, uint32_t low) { return calculate(Op::join, high, low); }
    // These change the size to any other one.
    uint32_t resize(uint32_t a, uint32_t bits);
    uint32_t resize_signed(uint32_t a, uint32_t bits);
    // The address with a distance in bytes.
    uint32_t move(uint32_t address, uint64_t distance);
    uint32_t is_zero(uint32_t a);
    uint32_t invert(uint32_t condition) { return calculate(Op::bit_not, condition); }
    uint32_t named(uint32_t bits, std::string name, std::vector<uint32_t> of);
    uint32_t outside(uint32_t bits, std::string name, std::vector<uint32_t> of);

    void write(uint32_t offset, uint32_t value);
    void store(uint32_t address, uint32_t value);
    void call(Call call);

    uint32_t bits_of(uint32_t step) const { return block_.steps.at(step).bits; }
    const Step &step(uint32_t number) const { return block_.steps.at(number); }
    // The number that the step always has, when it is short and no calculation is needed.
    std::optional<uint64_t> find_constant(uint32_t step) const;
    Code &code() const { return code_; }

    size_t count() const { return block_.steps.size(); }
    // Removes the last steps, so that `count` are left.
    void remove_from(size_t count) { block_.steps.resize(count); }

  private:
    uint32_t push(Op op, uint32_t bits, uint64_t value, uint32_t a = Step::none,
                  uint32_t b = Step::none, uint32_t c = Step::none);

    Code &code_;
    Block &block_;
};
} // namespace chernobog::symbolic

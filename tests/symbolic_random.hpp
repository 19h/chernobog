#pragma once
#include "symbolic/terms/evaluate.hpp"

#include <atomic>
#include <cstdio>
#include <cstdlib>

// Random numbers and inputs for the tests of src/symbolic. They are the same in each run.
namespace symbolic_tests
{
using namespace chernobog::symbolic;

inline std::atomic<int> failures{0};

inline bool check(bool condition, const std::string &description)
{
    if (condition)
        return true;
    if (failures++ < 20)
        std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    // For `symbolic_mistakes.py`, which only wants to know whether there is one.
    if (std::getenv("SYMBOLIC_TESTS_STOP"))
        std::_Exit(1);
    return false;
}

inline uint64_t mix(uint64_t value)
{
    value = (value ^ value >> 30) * 0xbf58476d1ce4e5b9;
    value = (value ^ value >> 27) * 0x94d049bb133111eb;
    return value ^ value >> 31;
}

struct Random
{
    uint64_t state = 1;

    uint64_t next() { return mix(state += 0x9e3779b97f4a7c15); }
    // Below `end`.
    uint32_t below(uint32_t end) { return uint32_t(next() % end); }
    bool happens(uint32_t one_in) { return below(one_in) == 0; }

    // Often a number where rules change: ends of the range, powers of two, and masks.
    Number number(uint32_t bits)
    {
        Number result(bits);
        for (uint32_t word = 0; word < (bits + 63) / 64; ++word)
            result.set_word(word, next());
        const uint32_t at = below(bits);
        switch (below(9))
        {
        case 0:
            return Number(bits);
        case 1:
            return Number(bits, 1);
        case 2:
            return Number::ones(bits);
        case 3:
            return shift_left(Number(bits, 1), bits - 1);
        case 4:
            return bit_not(shift_left(Number(bits, 1), bits - 1));
        case 5:
            return shift_left(Number(bits, 1), at);
        case 6:
            return subtract(shift_left(Number(bits, 1), at), Number(bits, 1));
        case 7:
            return Number(bits, below(20));
        default:
            return result;
        }
    }
};

// Inputs that follow from their names.
class RandomInputs : public Environment
{
  public:
    explicit RandomInputs(uint64_t seed) : seed_(seed) {}

    Number input(const std::string &name, uint32_t bits) override
    {
        Random random{hash(name) ^ bits};
        return random.number(bits);
    }
    uint8_t byte(const std::string &memory, uint64_t address) override
    {
        return uint8_t(mix(hash(memory) + address));
    }
    Number named(const std::string &name, uint32_t bits, const std::vector<Number> &of) override
    {
        uint64_t value = hash(name);
        for (const Number &operand : of)
            for (uint32_t word = 0; word < (operand.bits() + 63) / 64; ++word)
                value = mix(value + operand.word(word));
        Random random{value};
        return random.number(bits);
    }
    uint64_t locate(uint64_t address) override { return address + seed_ * 0x1000; }

  protected:
    uint64_t hash(const std::string &name) const
    {
        uint64_t value = seed_;
        for (char each : name)
            value = mix(value + uint8_t(each));
        return value;
    }

  private:
    uint64_t seed_;
};
} // namespace symbolic_tests

#pragma once
#include "code.hpp"

// Executes code with numbers. Whatever is not known stays unknown, also in calculations.
namespace chernobog::symbolic
{
class RegisterFile
{
  public:
    // All bytes are unknown.
    explicit RegisterFile(uint32_t bytes) : bytes_(bytes), known_(bytes, false) {}

    // Nothing when one of the bytes is unknown.
    MaybeNumber read(Place place) const;
    void write(uint32_t offset, const Number &value);
    void forget(Place place);

  private:
    std::vector<uint8_t> bytes_;
    std::vector<bool> known_;
};

// Everything outside of the registers.
class World
{
  public:
    virtual ~World() = default;
    virtual MaybeNumber load(const MaybeNumber &address, uint32_t bits) = 0;
    virtual void store(const MaybeNumber &address, const MaybeNumber &value, uint32_t bits) = 0;
    // All registers as a call finds them. `call` comes next.
    virtual void begin_call(const RegisterFile &) {}
    // The registers that the call can change are unknown already. `target` is where a function
    // begins.
    virtual void call(const Call &call, const MaybeNumber &target,
                      const std::vector<MaybeNumber> &arguments, RegisterFile &registers) = 0;
    // A result that is only known by name.
    virtual MaybeNumber name(const Step &step, const Named &named,
                             const std::vector<MaybeNumber> &operands) = 0;
    // Where an address of the database is while the program runs.
    virtual uint64_t locate(uint64_t address) = 0;
};

struct Position
{
    uint32_t block = 0;
    // Of `Block::marks`.
    uint32_t mark = 0;
};

// What comes after a machine instruction.
struct Outcome
{
    enum class Kind : uint8_t
    {
        // The instruction at `next`, which is an address in the database.
        instruction,
        // The address that was calculated, while the program runs.
        computed,
        // Execution does not go on.
        stop,
        // An unknown value decides, or the instruction repeats itself without an end.
        unknown
    };
    Kind kind = Kind::unknown;
    uint64_t next = 0;
};

class Machine
{
  public:
    Machine(const Code &code, World &world, RegisterFile &registers)
        : code_(code), world_(world), registers_(registers)
    {
    }

    // Executes the steps of one machine instruction. It can have several blocks, and loops.
    Outcome execute(Position position);

  private:
    void run(const Block &block, uint32_t from, uint32_t to);
    void execute(const Block &block, const Step &step, MaybeNumber &result);
    void call(const Call &call);
    MaybeNumber value_of(uint32_t step) const
    {
        return step == Step::none ? MaybeNumber() : values_[step];
    }
    // The next block, or the outcome when there is none.
    std::optional<uint32_t> leave(const Block &block, Outcome &outcome);

    const Code &code_;
    World &world_;
    RegisterFile &registers_;
    // Of the steps in the current block.
    std::vector<MaybeNumber> values_;
};
} // namespace chernobog::symbolic

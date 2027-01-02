#pragma once
#include "registers.hpp"
#include "symbolic/code/builder.hpp"

namespace chernobog::symbolic
{
// What the database tells about a called function.
struct CallFacts
{
    struct Argument
    {
        argloc_t location;
        uint32_t size = 0;
        std::string name;
    };
    std::string name;
    std::vector<Argument> arguments;
    // The micro registers with the result.
    std::vector<std::pair<mreg_t, uint32_t>> results;
    // Registers that a function may change without telling, in the code.
    std::vector<Place> free;
    // The function has no type, or takes any number of arguments. It can use every register
    // for arguments.
    bool has_more_arguments = false;
    // Nothing tells where the result is.
    bool has_unknown_result = false;
    bool returns = true;
};

// Translates micro instructions into steps. There is a rule for each operation and each kind of
// operand. Whatever has no exact meaning here becomes a step that says so.
class Translator
{
  public:
    Translator(const RegisterMap &registers, Code &code) : registers_(registers), code_(code) {}

    // Everything after this goes to the end of the block.
    void begin_block(Block &block)
    {
        builder_.emplace(code_, block);
        block_ = &block;
        known_.clear();
    }

    struct Instruction
    {
        uint64_t address = 0;
        uint32_t size = 0;
        // What the assembler language calls the instruction at an address. It is asked only for
        // instructions without a model, because IDA needs long for it.
        std::string (*find_name)(uint64_t address) = nullptr;
        // The register with the distance of a shift, and the bits of it that the processor uses.
        // Flags do not change when they are zero.
        mreg_t shift_register = mr_none;
        uint32_t shift_mask = 0;
        // For an instruction that works on strings, how far it moves the pointers, and the flag
        // that tells in which direction. The microcode has a fixed one.
        uint32_t string_step = 0;
        mreg_t direction = mr_none;
        // SCAS compares this register with memory. The microcode has the operands the other way
        // round.
        mreg_t compared_register = mr_none;
        // Whether it sets the rest of a vector register to zero.
        bool clears_vectors = false;
        // Whether its number in memory has 80 bits. The microcode has 128.
        bool has_ten_bytes = false;
        // Numbers in the instruction that are addresses in the program. They change when the
        // program is somewhere else.
        std::vector<uint64_t> addresses;
        // Another operand is the same number, but not an address.
        bool has_other_number = false;
    };
    void begin_instruction(Instruction instruction);
    void end_instruction();

    // Does what a micro instruction does, except that it does not jump.
    void execute(const minsn_t &instruction, const CallFacts *facts);
    // Whether a conditional jump is taken, as a step with one bit.
    uint32_t find_condition(const minsn_t &instruction);
    // Where a jump with a calculated target goes.
    uint32_t find_target(const minsn_t &instruction);
    uint32_t read(const mop_t &operand, uint32_t depth = 0);
    // What Hex-Rays does not have as an operand. The status word of x87 has the bits for which
    // Hex-Rays has registers of their own.
    uint32_t read(mreg_t first, uint32_t size);
    void write(mreg_t first, uint32_t step);
    // The other bits of the status word of x87.
    void write_status_rest(uint32_t step);
    // A number of the instruction, which is an address when `Instruction::addresses` has it.
    uint32_t constant(uint32_t bits, uint64_t value);
    // The same for an operand that is no place in memory.
    uint32_t immediate(uint32_t bits, uint64_t value);
    // What an instruction without a model changes.
    struct Effects
    {
        // It can change all of a register that has one of these bytes.
        std::vector<std::pair<mreg_t, uint32_t>> registers;
        // The registers YMM0, YMM1 and so on.
        bool changes_vectors = false;
        // The eight registers of x87, and its status word.
        bool changes_x87 = false;
        // Any memory.
        bool reads_memory = false, writes_memory = false;
    };
    void forget(const std::string &name, const Effects &effects);
    // A call for which there is no micro instruction. A step has the address of the function.
    void call(uint32_t target, const CallFacts &facts);
    // A call of the kernel with a name and arguments. Returns the result. The number is a step
    // of 64 bits, or `Step::none` when this request is known to leave FS and GS alone.
    uint32_t call_system(Call call, uint32_t bits, uint32_t number);

    Builder &builder() { return *builder_; }
    const RegisterMap &registers() const { return registers_; }
    // Micro registers that were used, with their sizes.
    const std::map<mreg_t, uint32_t> &used() const { return used_; }

  private:
    // The number of bits of an operand. It is never zero.
    static uint32_t bits_of(const mop_t &operand);
    uint32_t outside(uint32_t bits, const std::string &name, std::vector<uint32_t> of = {});
    std::string find_name() const;
    uint32_t read_address_of(const mop_t &operand);
    // From memory and to memory, with the size that the instruction has there.
    uint32_t load(uint32_t address, uint32_t bits);
    void store(uint32_t address, uint32_t step);
    uint32_t read_all(mreg_t first, uint32_t size);
    uint32_t read_place(Place place);
    void write_place(uint32_t offset, uint32_t step);
    void write(const mop_t &operand, uint32_t step);
    void use(mreg_t first, uint32_t size);
    uint32_t find_address(const mop_t &segment, const mop_t &offset, uint32_t depth);
    // The result of a micro instruction, with the bits of its destination.
    uint32_t evaluate(const minsn_t &instruction, uint32_t bits, uint32_t depth);
    uint32_t evaluate_floating(const minsn_t &instruction, uint32_t bits, uint32_t depth);
    uint32_t compare(mcode_t operation, uint32_t a, uint32_t b);
    uint32_t find_shift_flag(const minsn_t &instruction, uint32_t depth);
    uint32_t read_distance(const mop_t &operand, uint32_t depth);
    // The result, or `Step::none` when none is wanted.
    uint32_t call_helper(const minsn_t &instruction, uint32_t bits, uint32_t depth);
    uint32_t read_argument(const std::string &name, const mop_t &argument, uint32_t depth);
    void call_function(const minsn_t &instruction, const CallFacts *facts);
    void add_call(Call call, const CallFacts *facts);
    uint32_t read_location(const argloc_t &location, uint32_t size);
    std::vector<Place> find_places(const std::vector<std::pair<mreg_t, uint32_t>> &list);

    const RegisterMap &registers_;
    Code &code_;
    std::optional<Builder> builder_;
    Block *block_ = nullptr;
    Instruction instruction_;
    // What the current instruction has written, so that it is not read back.
    struct Value
    {
        Place place;
        uint32_t step;
    };
    std::vector<Value> known_;
    // The registers that the instruction has written.
    std::vector<Place> written_;
    // The bits of `shift_register` that count.
    uint32_t shift_distance_ = Step::none;
    // The register that gets the result of the current micro instruction.
    std::optional<Place> destination_;
    std::map<mreg_t, uint32_t> used_;
};

// Whether nothing uses the value that this operation calculates, because a later one of the
// same instruction writes over it. The microcode of a store can begin with a load, for example.
bool is_overwritten(const std::vector<const minsn_t *> &operations, size_t number);
} // namespace chernobog::symbolic

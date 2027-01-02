#pragma once
#include "number.hpp"
#include <array>
#include <map>
#include <optional>
#include <string>
#include <vector>

// What a function does, step by step, without IDA. A program for any processor can be
// written in this form, and every step has one meaning.
namespace chernobog::symbolic
{
enum class Op : uint8_t
{
    // `number`, or one of `Code::numbers` when it has more than 64 bits.
    number,
    // An address in the database. The program can be at another one while it runs.
    address,
    // Of a register, at the byte `value` of all registers.
    read,
    // Any number, because the processor does not say which.
    undefined,
    // From memory, at the address in the first operand. The lowest byte comes first.
    load,

    add,
    subtract,
    multiply,
    // Rounded towards zero. The result of a division by zero is `undefined`.
    divide,
    divide_signed,
    remainder,
    remainder_signed,
    bit_and,
    bit_or,
    bit_xor,
    bit_not,
    negate,
    // The second operand is the distance and can have another size. It is not cut off: nothing
    // but the sign is left of the first operand when the distance reaches its size.
    shift_left,
    shift_right,
    shift_right_signed,
    zero_extend,
    sign_extend,
    // From bit `value` on.
    extract,
    // The first operand has the highest bits.
    join,
    // These have one bit.
    equal,
    below,
    less,
    // Whether the lowest 8 bits have an even number of ones.
    parity,
    // The second operand when the first one, of one bit, is 1, and otherwise the third one.
    choose,
    // The number of zeros above and below all ones, and the number of ones.
    leading_zeros,
    trailing_zeros,
    ones,

    // A result of `Code::names`: only the name is known. The same operands always give the same
    // result, or, for `outside`, each execution can give another one.
    named,
    outside,

    // These change something and have no bits.
    // The register at the byte `value` gets the first operand.
    write,
    // The memory at the first operand gets the second one.
    store,
    // One of `Code::calls`.
    call,

    // Code has none of these. They are for src/symbolic/terms.
    input,
    memory
};
const char *name_of(Op op);
std::optional<Op> find_op(const std::string &name);
size_t count_operands(Op op);

struct Step
{
    static constexpr uint32_t none = ~uint32_t(0);

    Op op = Op::number;
    // Of the result, from 1 to 512, and 0 when there is none.
    uint16_t bits = 0;
    // Earlier steps of the same block.
    std::array<uint32_t, 3> of{none, none, none};
    uint64_t value = 0;
};

// Something that is known by name.
struct Named
{
    std::string name;
    std::vector<uint32_t> of;
};

// Bytes in the file of all registers.
struct Place
{
    uint32_t offset = 0, size = 0;

    uint32_t end() const { return offset + size; }
    bool overlaps(const Place &other) const { return offset < other.end() && other.offset < end(); }
    bool contains(const Place &other) const
    {
        return offset <= other.offset && other.end() <= end();
    }
    bool operator==(const Place &other) const
    {
        return offset == other.offset && size == other.size;
    }
};

struct Call
{
    enum class Kind : uint8_t
    {
        function,
        // The kernel.
        system,
        // An instruction that has an effect without a model.
        instruction
    };
    struct Argument
    {
        uint32_t value = Step::none;
        // As the database has it. It can be empty.
        std::string name;
    };

    Kind kind = Kind::function;
    // The step with the address of a function.
    uint32_t target = Step::none;
    std::string name;
    std::vector<Argument> arguments;
    // Registers for more arguments, in their order. Nobody knows whether the function has them.
    std::vector<Place> more;
    // Registers with a result, and others that can have any value afterwards.
    std::vector<Place> results, spoiled;
    bool reads_memory = true, writes_memory = true, returns = true;
};

// Where the steps of a machine instruction begin. They go on until the next mark.
struct Mark
{
    uint64_t address = 0;
    uint32_t size = 0;
    uint32_t first = 0;
};

struct Block
{
    enum class End : uint8_t
    {
        // Goes to the only target.
        go,
        // The first target when `value`, of one bit, is 1, and otherwise the second one.
        branch,
        // The target that has `value`. The last one has all other values.
        table,
        // The address in `value`. It leaves the function, unless it is one of its instructions.
        // The targets are only those that somebody found.
        computed,
        // Does not go on.
        stop
    };
    struct Target
    {
        uint32_t block = 0;
        std::vector<uint64_t> values;
        // It is proved that execution never goes there.
        bool is_impossible = false;
    };

    std::vector<Step> steps;
    std::vector<Mark> marks;
    End end = End::stop;
    uint32_t value = Step::none;
    std::vector<Target> targets;
    // For `computed`: it is proved that execution goes to one of the targets.
    bool has_all_targets = false;
};
const char *name_of(Block::End end);
// The instruction to which a step belongs, and for `Step::none` the last one. Null for a block
// without instructions.
const Mark *find_mark(const Block &block, uint32_t step);
// Its address.
std::optional<uint64_t> find_instruction(const Block &block, uint32_t step);

struct Register
{
    Place place;
    // As recordings name it, when they have it.
    std::string name;
    // It has no meaning between two machine instructions.
    bool is_temporary = false;
};

// Memory of the program that nothing changes while it runs, such as a table of numbers.
struct Constant
{
    uint64_t address = 0;
    std::vector<uint8_t> bytes;
    // Places with an address of the database, by their distance from the start. The running
    // program has the address that belongs to it there, and the bytes have no meaning.
    std::map<uint32_t, uint64_t> pointers;

    uint64_t end() const { return address + bytes.size(); }
};
// All of them in order. Two can have the same place when they have the same bytes there.
std::vector<Constant> merge_constants(std::vector<Constant> all,
                                      const std::vector<Constant> &others);

// What a constant place has.
struct ConstantValue
{
    Number number;
    // Of the database.
    bool is_address = false;

    // In a program that runs at this distance from its place in the database.
    Number at(uint64_t distance) const
    {
        return is_address ? add(number, Number(number.bits(), distance)) : number;
    }
};

// An input with a value that somebody has given to it.
struct Fixed
{
    enum class Kind : uint8_t
    {
        // A register at the start.
        place,
        // Memory at the start, by its distance to the stack pointer.
        slot,
        // Memory of the program at the start, by its address in the database.
        memory,
        // The same for as long as the function runs. `Code::constants` has it, too.
        constant
    };

    Kind kind = Kind::place;
    Place place;
    uint64_t address = 0;
    ConstantValue value;

    uint32_t size() const { return value.number.bits() / 8; }
};
inline bool is_in_program(const Fixed &fixed)
{
    return fixed.kind == Fixed::Kind::memory || fixed.kind == Fixed::Kind::constant;
}

struct Code
{
    std::string name;
    // As recordings name it, such as "x86-64".
    std::string architecture;
    uint32_t address_bits = 64;
    // Whether the program runs at the addresses of the database, and nowhere else.
    bool is_fixed = false;
    uint64_t start = 0;
    // The byte of the stack pointer, and how many bytes all registers have.
    uint32_t stack_pointer = 0, register_bytes = 0;
    std::vector<Register> registers;
    // Execution begins in the first one, and never comes back to it.
    std::vector<Block> blocks;
    std::vector<Number> numbers;
    std::vector<Named> names;
    std::vector<Call> calls;
    // In the order of their addresses, with other bytes between them.
    std::vector<Constant> constants;
    // From `fix_value`. The text form does not have them.
    std::vector<Fixed> fixed;

    Number number_of(const Step &step) const;
    // The one that has all bytes of a place, or nothing.
    const Constant *find_constant(uint64_t address, uint64_t size) const;
    // Of the register with exactly these bytes. Others get a name from their offset.
    std::string name_of(const Place &place) const;
    // The largest one with these bytes that has a meaning between two machine instructions, or
    // null.
    const Register *find_register(const Place &place) const;
};

// `rax`, or `rax[0,4]` for a part of it: four bytes, after the first 0. Recordings understand it.
std::string name_part(const Register &whole, const Place &place);

// Nothing when the place is not constant, or has only a part of an address.
std::optional<ConstantValue> read_constant(const Code &code, uint64_t address, uint32_t bits);

// The registers of a call in which a function can get arguments on this architecture, whatever
// the database says about it, and those for more arguments. On an unknown one, all that the call
// does not preserve.
std::vector<Place> list_argument_registers(const Code &code, const Call &call);

// Throws std::invalid_argument when something does not fit, such as the bits of an operand.
void check_code(const Code &code);

// The results of steps that only calculate, or nothing when no number is known.
// `a`, `b` and `c` are the operands.
std::optional<Number> calculate(const Step &step, const Number *a, const Number *b,
                                const Number *c);
} // namespace chernobog::symbolic

#include "code.hpp"
#include <algorithm>
#include <cctype>
#include <iterator>
#include <map>
#include <set>
#include <stdexcept>

namespace chernobog::symbolic
{
namespace
{
struct Operation
{
    const char *name;
    size_t operands;
};
// In the order of `Op`.
constexpr Operation operations[] = {{"number", 0},
                                    {"address", 0},
                                    {"read", 0},
                                    {"undefined", 0},
                                    {"load", 1},
                                    {"add", 2},
                                    {"subtract", 2},
                                    {"multiply", 2},
                                    {"divide", 2},
                                    {"divide-signed", 2},
                                    {"remainder", 2},
                                    {"remainder-signed", 2},
                                    {"and", 2},
                                    {"or", 2},
                                    {"xor", 2},
                                    {"not", 1},
                                    {"negate", 1},
                                    {"shift-left", 2},
                                    {"shift-right", 2},
                                    {"shift-right-signed", 2},
                                    {"zero-extend", 1},
                                    {"sign-extend", 1},
                                    {"extract", 1},
                                    {"join", 2},
                                    {"equal", 2},
                                    {"below", 2},
                                    {"less", 2},
                                    {"parity", 1},
                                    {"choose", 3},
                                    {"leading-zeros", 1},
                                    {"trailing-zeros", 1},
                                    {"ones", 1},
                                    {"named", 0},
                                    {"outside", 0},
                                    {"write", 1},
                                    {"store", 2},
                                    {"call", 0},
                                    {"input", 0},
                                    {"memory", 0}};
static_assert(std::size(operations) == size_t(Op::memory) + 1);

constexpr const char *ends[] = {"go", "branch", "table", "computed", "stop"};
static_assert(std::size(ends) == size_t(Block::End::stop) + 1);

[[noreturn]] void refuse(const std::string &what) { throw std::invalid_argument(what); }

class Checker
{
  public:
    explicit Checker(const Code &code) : code_(code) {}

    void run()
    {
        need(!code_.blocks.empty(), "there is no block");
        need(code_.address_bits == 32 || code_.address_bits == 64, "addresses need 32 or 64 bits");
        for (const Register &found : code_.registers)
            check_place(found.place);
        check_constants();
        for (block_ = 0; block_ < code_.blocks.size(); ++block_)
            check_block(code_.blocks[block_]);
    }

  private:
    // No std::string, because nearly all of these texts are never used.
    void need(bool condition, const char *what) const
    {
        if (!condition)
            refuse("block " + std::to_string(block_) + ", step " + std::to_string(at_) + ": " +
                   what);
    }

    void check_place(const Place &place) const
    {
        need(place.size && place.offset <= code_.register_bytes &&
                 place.size <= code_.register_bytes - place.offset,
             "a register that does not exist");
    }

    void check_constants() const
    {
        const Constant *last = nullptr;
        for (const Constant &constant : code_.constants)
        {
            need(!constant.bytes.empty() && constant.end() > constant.address,
                 "constant memory without bytes");
            need(!last || last->end() < constant.address,
                 "constant memory that is not in its order, or that belongs together");
            last = &constant;
            uint64_t free = 0;
            for (const auto &[at, target] : constant.pointers)
            {
                need(at >= free && uint64_t(at) + code_.address_bits / 8 <= constant.bytes.size(),
                     "an address at the wrong place in constant memory");
                free = uint64_t(at) + code_.address_bits / 8;
            }
        }
    }

    // The bits of an operand.
    uint32_t bits_of(uint32_t operand) const
    {
        need(operand < at_, "an operand that is not calculated yet");
        const uint32_t bits = code_.blocks[block_].steps[operand].bits;
        need(bits, "an operand without a result");
        return bits;
    }

    void check_block(const Block &block)
    {
        for (at_ = 0; at_ < block.steps.size(); ++at_)
            check_step(block.steps[at_]);
        uint32_t last = 0;
        for (const Mark &mark : block.marks)
        {
            need(mark.first >= last && mark.first <= at_, "a mark at the wrong place");
            last = mark.first;
        }
        const auto need_value = [&](uint32_t bits)
        { need(bits_of(block.value) == bits, "the end needs a value with other bits"); };
        for (const Block::Target &target : block.targets)
        {
            need(target.block < code_.blocks.size(), "a target that does not exist");
            need(target.block != 0, "nothing leads back to the first block");
        }
        need(!block.has_all_targets || block.end == Block::End::computed,
             "only a calculated target can be unknown");
        switch (block.end)
        {
        case Block::End::go:
            need(block.targets.size() == 1, "one target is needed");
            break;
        case Block::End::branch:
            need(block.targets.size() == 2, "two targets are needed");
            need_value(1);
            break;
        case Block::End::table:
            need(!block.targets.empty() && block.targets.back().values.empty(),
                 "the last target is for all other values");
            need(bits_of(block.value) <= 64, "the value of a table has too many bits");
            break;
        case Block::End::computed:
            need_value(code_.address_bits);
            break;
        case Block::End::stop:
            need(block.targets.empty(), "there is no target after the end");
            break;
        }
    }

    void check_step(const Step &step) const
    {
        const size_t count = count_operands(step.op);
        std::array<uint32_t, 3> bits{};
        for (size_t at = 0; at < step.of.size(); ++at)
        {
            need((step.of[at] != Step::none) == (at < count), "the wrong number of operands");
            if (at < count)
                bits[at] = bits_of(step.of[at]);
        }
        const bool has_result = step.op < Op::write;
        need(has_result == (step.bits != 0) && step.bits <= Number::most_bits,
             "a result needs 1 to 512 bits");
        const auto need_same = [&] { need(bits[0] == bits[1], "operands of different size"); };
        const auto need_result = [&](uint32_t wanted)
        { need(step.bits == wanted, "a result with other bits than the operands"); };
        const auto need_bytes = [&](uint32_t used)
        { need(used % 8 == 0, "registers and memory have bytes"); };
        switch (step.op)
        {
        case Op::number:
            need(step.bits <= 64 ? Number(step.bits, step.value).low() == step.value
                                 : step.value < code_.numbers.size() &&
                                       code_.numbers[size_t(step.value)].bits() == step.bits,
                 "a number that does not fit its bits");
            break;
        case Op::address:
            need_result(code_.address_bits);
            break;
        case Op::read:
            need_bytes(step.bits);
            check_place({uint32_t(step.value), step.bits / 8u});
            break;
        case Op::undefined:
            break;
        case Op::load:
            need_bytes(step.bits);
            need(bits[0] == code_.address_bits, "an address with the wrong bits");
            break;
        case Op::add:
        case Op::subtract:
        case Op::multiply:
        case Op::divide:
        case Op::divide_signed:
        case Op::remainder:
        case Op::remainder_signed:
        case Op::bit_and:
        case Op::bit_or:
        case Op::bit_xor:
            need_same();
            need_result(bits[0]);
            break;
        case Op::bit_not:
        case Op::negate:
        case Op::shift_left:
        case Op::shift_right:
        case Op::shift_right_signed:
        case Op::leading_zeros:
        case Op::trailing_zeros:
        case Op::ones:
            need_result(bits[0]);
            break;
        case Op::zero_extend:
        case Op::sign_extend:
            need(step.bits > bits[0], "an extension to fewer bits");
            break;
        case Op::extract:
            need(step.value < bits[0] && step.bits <= bits[0] - step.value,
                 "bits that do not exist");
            break;
        case Op::join:
            need_result(bits[0] + bits[1]);
            break;
        case Op::equal:
        case Op::below:
        case Op::less:
            need_same();
            need_result(1);
            break;
        case Op::parity:
            need(bits[0] >= 8, "a parity needs 8 bits");
            need_result(1);
            break;
        case Op::choose:
            need(bits[0] == 1 && bits[1] == bits[2], "a choice between different sizes");
            need_result(bits[1]);
            break;
        case Op::named:
        case Op::outside:
            need(step.value < code_.names.size(), "a name that does not exist");
            for (uint32_t operand : code_.names[size_t(step.value)].of)
                bits_of(operand);
            break;
        case Op::write:
            need_bytes(bits[0]);
            check_place({uint32_t(step.value), bits[0] / 8});
            break;
        case Op::store:
            need(bits[0] == code_.address_bits, "an address with the wrong bits");
            need_bytes(bits[1]);
            break;
        case Op::call:
            need(step.value < code_.calls.size(), "a call that does not exist");
            check_call(code_.calls[size_t(step.value)]);
            break;
        case Op::input:
        case Op::memory:
            need(false, "something that only a term can be");
            break;
        }
    }

    void check_call(const Call &call) const
    {
        need((call.kind == Call::Kind::function) == (call.target != Step::none),
             "only functions have an address");
        if (call.target != Step::none)
            need(bits_of(call.target) == code_.address_bits, "an address with the wrong bits");
        for (const Call::Argument &argument : call.arguments)
            bits_of(argument.value);
        for (const std::vector<Place> *places : {&call.more, &call.results, &call.spoiled})
            for (const Place &place : *places)
                check_place(place);
    }

    const Code &code_;
    size_t block_ = 0, at_ = 0;
};
} // namespace

const char *name_of(Op op) { return operations[size_t(op)].name; }

std::optional<Op> find_op(const std::string &name)
{
    const auto found = std::find_if(std::begin(operations), std::end(operations),
                                    [&](const Operation &each) { return name == each.name; });
    if (found == std::end(operations))
        return std::nullopt;
    return Op(found - std::begin(operations));
}

size_t count_operands(Op op) { return operations[size_t(op)].operands; }

const char *name_of(Block::End end) { return ends[size_t(end)]; }

std::vector<Constant> merge_constants(std::vector<Constant> all,
                                      const std::vector<Constant> &others)
{
    all.insert(all.end(), others.begin(), others.end());
    std::stable_sort(all.begin(), all.end(),
                     [](const Constant &a, const Constant &b) { return a.address < b.address; });
    std::vector<Constant> merged;
    for (Constant &each : all)
    {
        if (merged.empty() || each.address > merged.back().end())
        {
            merged.push_back(std::move(each));
            continue;
        }
        Constant &last = merged.back();
        const uint64_t distance = each.address - last.address;
        for (const auto &[at, address] : each.pointers)
            last.pointers.emplace(uint32_t(distance + at), address);
        if (each.end() > last.end())
            last.bytes.insert(last.bytes.end(),
                              each.bytes.end() - ptrdiff_t(each.end() - last.end()),
                              each.bytes.end());
    }
    return merged;
}

Number Code::number_of(const Step &step) const
{
    return step.bits <= 64 ? Number(step.bits, step.value) : numbers.at(size_t(step.value));
}

const Constant *Code::find_constant(uint64_t address, uint64_t size) const
{
    const auto next = std::upper_bound(constants.begin(), constants.end(), address,
                                       [](uint64_t wanted, const Constant &each)
                                       { return wanted < each.address; });
    if (next == constants.begin())
        return nullptr;
    const Constant &found = *std::prev(next);
    return address < found.end() && size <= found.end() - address ? &found : nullptr;
}

std::string Code::name_of(const Place &place) const
{
    for (const Register &each : registers)
        if (each.place == place)
            return each.name;
    return "register" + std::to_string(place.offset);
}

const Register *Code::find_register(const Place &place) const
{
    const Register *found = nullptr;
    for (const Register &each : registers)
        if (!each.is_temporary && each.place.contains(place) &&
            (!found || each.place.size > found->place.size))
            found = &each;
    return found;
}

std::string name_part(const Register &whole, const Place &place)
{
    if (whole.place == place)
        return whole.name;
    return whole.name + "[" + std::to_string(place.offset - whole.place.offset) + "," +
           std::to_string(place.size) + "]";
}

const Mark *find_mark(const Block &block, uint32_t step)
{
    const Mark *found = nullptr;
    for (const Mark &mark : block.marks)
        if (mark.first <= step || !found)
            found = &mark;
    return found;
}

std::optional<uint64_t> find_instruction(const Block &block, uint32_t step)
{
    const Mark *const found = find_mark(block, step);
    return found ? std::optional<uint64_t>(found->address) : std::nullopt;
}

std::vector<Place> list_argument_registers(const Code &code, const Call &call)
{
    // Of all systems. One that preserves a register does not use it for arguments.
    static const std::map<std::string, std::set<std::string>> names{
        {"x86-64", {"rdi", "rsi", "rdx", "rcx", "r8", "r9"}},
        {"i386", {"eax", "edx", "ecx"}},
        {"aarch64", {"x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8"}},
        {"aarch32", {"r0", "r1", "r2", "r3"}},
        {"riscv64", {"a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"}}};
    std::vector<Place> places;
    if (call.kind != Call::Kind::function)
        return places;
    const auto found = names.find(code.architecture);
    for (const Register &each : code.registers)
    {
        if (each.place.size != code.address_bits / 8 || each.is_temporary ||
            each.place.offset == code.stack_pointer)
            continue;
        std::string name = each.name;
        std::transform(name.begin(), name.end(), name.begin(),
                       [](unsigned char letter) { return char(std::tolower(letter)); });
        const auto changes = [&](const Place &place) { return place.overlaps(each.place); };
        if ((found == names.end() || found->second.count(name) != 0) &&
            (std::any_of(call.spoiled.begin(), call.spoiled.end(), changes) ||
             std::any_of(call.results.begin(), call.results.end(), changes)))
            places.push_back(each.place);
    }
    // The database can have others for this function.
    for (const Place &place : call.more)
        if (std::find(places.begin(), places.end(), place) == places.end())
            places.push_back(place);
    return places;
}

std::optional<ConstantValue> read_constant(const Code &code, uint64_t address, uint32_t bits)
{
    const uint32_t size = bits / 8, pointer_size = code.address_bits / 8;
    const Constant *found = code.find_constant(address, size);
    if (!found)
        return std::nullopt;
    const uint64_t from = address - found->address;
    const auto pointer =
        found->pointers.lower_bound(uint32_t(from < pointer_size ? 0 : from - pointer_size + 1));
    if (pointer == found->pointers.end() || pointer->first >= from + size)
        return ConstantValue{Number::from_bytes(found->bytes.data() + from, size), false};
    if (pointer->first != from || size != pointer_size)
        return std::nullopt;
    return ConstantValue{Number(bits, pointer->second), true};
}

void check_code(const Code &code) { Checker(code).run(); }

std::optional<Number> calculate(const Step &step, const Number *a, const Number *b, const Number *c)
{
    const auto truth = [](bool value) { return Number(1, value); };
    const auto count = [&](uint32_t value) { return Number(step.bits, value); };
    switch (step.op)
    {
    case Op::add:
        return add(*a, *b);
    case Op::subtract:
        return subtract(*a, *b);
    case Op::multiply:
        return multiply(*a, *b);
    case Op::divide:
        return b->is_zero() ? std::nullopt : std::optional(divide(*a, *b));
    case Op::divide_signed:
        return b->is_zero() ? std::nullopt : std::optional(divide_signed(*a, *b));
    case Op::remainder:
        return b->is_zero() ? std::nullopt : std::optional(remainder(*a, *b));
    case Op::remainder_signed:
        return b->is_zero() ? std::nullopt : std::optional(remainder_signed(*a, *b));
    case Op::bit_and:
        return bit_and(*a, *b);
    case Op::bit_or:
        return bit_or(*a, *b);
    case Op::bit_xor:
        return bit_xor(*a, *b);
    case Op::bit_not:
        return bit_not(*a);
    case Op::negate:
        return negate(*a);
    case Op::shift_left:
        return shift_left(*a, to_distance(*b));
    case Op::shift_right:
        return shift_right(*a, to_distance(*b));
    case Op::shift_right_signed:
        return shift_right_signed(*a, to_distance(*b));
    case Op::zero_extend:
        return zero_extend(*a, step.bits);
    case Op::sign_extend:
        return sign_extend(*a, step.bits);
    case Op::extract:
        return extract(*a, uint32_t(step.value), step.bits);
    case Op::join:
        return join(*a, *b);
    case Op::equal:
        return truth(*a == *b);
    case Op::below:
        return truth(is_below(*a, *b));
    case Op::less:
        return truth(is_less(*a, *b));
    case Op::parity:
        return truth(extract(*a, 0, 8).count_ones() % 2 == 0);
    case Op::choose:
        return a->is_zero() ? *c : *b;
    case Op::leading_zeros:
        return count(a->count_leading_zeros());
    case Op::trailing_zeros:
        return count(a->count_trailing_zeros());
    case Op::ones:
        return count(a->count_ones());
    default:
        return std::nullopt;
    }
}
} // namespace chernobog::symbolic

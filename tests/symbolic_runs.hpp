#pragma once
#include "symbolic/code/machine.hpp"
#include "symbolic/explore/describe.hpp"
#include "symbolic/explore/graph.hpp"
#include "symbolic/explore/model_machine.hpp"
#include "symbolic_random.hpp"

#include <algorithm>
#include <functional>

// Compares the model of a function with its code. Both are executed with the same random
// inputs. After every block, all registers and all memory have to be the same.
namespace symbolic_tests
{
// Where the program is while it runs.
constexpr uint64_t moved = 0x400000;

// Random functions have one instruction in each block. Makes as many of it as possible. None of
// them needs a value that another one has calculated.
inline void split_instructions(Code &code)
{
    for (Block &block : code.blocks)
    {
        const uint32_t count = uint32_t(block.steps.size());
        if (block.marks.size() != 1 || block.marks[0].size < count)
            continue;
        // The last step that needs the value of each one.
        std::vector<uint32_t> last(count, 0);
        const auto use = [&](uint32_t value, uint32_t at)
        {
            if (value != Step::none)
                last[value] = at;
        };
        for (uint32_t at = 0; at < count; ++at)
        {
            const Step &step = block.steps[at];
            for (uint32_t value : step.of)
                use(value, at);
            if (step.op == Op::named || step.op == Op::outside)
                for (uint32_t value : code.names[size_t(step.value)].of)
                    use(value, at);
            if (step.op != Op::call)
                continue;
            const Call &call = code.calls[size_t(step.value)];
            use(call.target, at);
            for (const Call::Argument &argument : call.arguments)
                use(argument.value, at);
        }
        use(block.value, count);
        const Mark whole = block.marks[0];
        uint32_t needed = 0;
        for (uint32_t at = 1; at < count; ++at)
        {
            needed = std::max(needed, last[at - 1]);
            if (needed >= at)
                continue;
            Mark &before = block.marks.back();
            before.size = uint32_t(whole.address + at - before.address);
            block.marks.push_back({whole.address + at, whole.size - at, at});
        }
    }
}

// The code for both sides. What the processor leaves undefined gets its value by name, so that
// the machine knows it as well. For the machine, each block is an instruction of its own.
struct Subject
{
    explicit Subject(Code original, std::vector<uint32_t> origins_of_blocks = {})
        : code(std::move(original)), origins(std::move(origins_of_blocks))
    {
        if (code.architecture == "test")
            split_instructions(code);
        code.names.push_back({"undefined", {}});
        for (Block &block : code.blocks)
            for (Step &step : block.steps)
                if (step.op == Op::undefined)
                {
                    step.op = Op::outside;
                    step.value = code.names.size() - 1;
                }
        single = code;
        for (uint32_t number = 0; number < single.blocks.size(); ++number)
            // Everything belongs to a second instruction, so that a block that leads to itself
            // is no instruction that repeats itself.
            single.blocks[number].marks = {{number * uint64_t(2), 1, 0},
                                           {number * uint64_t(2) + 1, 1, 0}};
        registers = list_large_registers(code);
        live = find_live_bytes(code);
    }
    Subject(const Subject &) = delete;
    Subject &operator=(const Subject &) = delete;

    Place stack() const { return {code.stack_pointer, code.address_bits / 8}; }
    // Whether it is a block of the function, and does not only choose a copy of one.
    bool is_real(uint32_t block) const { return origins.empty() || origins[block] != Split::none; }
    uint32_t origin(uint32_t block) const { return origins.empty() ? block : origins[block]; }

    // The code for a machine that executes one instruction after the other. The first one of
    // each block does nothing, and has the same address as in `single`.
    Code separate() const
    {
        Code result = single;
        uint64_t next = uint64_t(1) << 40;
        for (uint32_t number = 0; number < result.blocks.size(); ++number)
        {
            std::vector<Mark> &marks = result.blocks[number].marks;
            const std::vector<Mark> &real = code.blocks[number].marks;
            for (size_t at = 1; at < real.size(); ++at)
                marks.push_back({++next, 1, real[at].first});
        }
        return result;
    }

    Code code, single;
    std::vector<const Register *> registers;
    std::vector<std::vector<bool>> live;
    // For code with split loops.
    std::vector<uint32_t> origins;
    // What another function writes at once to an address that it knows.
    uint32_t written_bytes = 8;
};

// The registers at the start, and memory that often has pointers.
class Inputs : public RandomInputs
{
  public:
    Inputs(const Subject &subject, uint64_t seed)
        : RandomInputs(seed), subject_(subject), random_{mix(seed + 1)}
    {
        const uint32_t bits = subject.code.address_bits;
        behaves = random_.happens(2);
        // Far away from what small numbers and other pointers lead to.
        stack = 0x20000000 + (random_.next() & 0x3ffffff0) + bits / 8;
        // The lower half of an address alone is an address, too, or it is not.
        is_high = bits == 64 && mix(seed + 2) % 2 == 0;
        if (is_high)
            stack += 0x7ffd00000000;
        size_t count = 0;
        for (const Register *each : subject.registers)
        {
            const uint32_t size = each->place.size * 8;
            if (each->place == subject.stack())
                registers.push_back(Number(bits, stack));
            else if (size != bits)
                // One byte is most likely a flag.
                registers.push_back(size == 8 ? Number(8, random_.below(2)) : random_.number(size));
            else
            {
                const bool is_pointer = count++ < 2 || random_.happens(3);
                registers.push_back(Number(bits, is_pointer           ? pointer()
                                                 : random_.happens(2) ? random_.below(12)
                                                                      : random_.next()));
                if (is_pointer)
                    pointers_.push_back(registers.back().low());
            }
        }
        if (pointers_.empty())
            pointers_.push_back(pointer());
        for (const Fixed &each : subject.code.fixed)
            fix(each);
    }

    uint64_t pointer()
    {
        switch (behaves ? 1 + random_.below(7) : random_.below(8))
        {
        case 0:
            // Into the frame, which an assumption excludes.
            return stack - random_.below(80);
        case 1:
            // Not too close, because pointers are changed a little.
            return stack + (behaves ? 0x1000 : subject_.code.address_bits / 8) + random_.below(80);
        case 2:
            return moved + 0x8000 + random_.below(40);
        default:
            return 0x10000000 + random_.below(3) * 0x1000 + random_.below(40);
        }
    }

    uint8_t byte(const std::string &memory, uint64_t address) override
    {
        if (const std::optional<uint8_t> constant = find_constant(address))
            return *constant;
        // Calls can change it afterwards.
        if (const auto found = fixed_.find(address); found != fixed_.end() && memory == "memory")
            return found->second;
        const uint64_t place = hash(memory) + address / 8;
        if (mix(place) % 2 == 0)
            return mix(place) % 4 == 0 ? uint8_t(address % 8 == 0 ? mix(place + 1) % 20 : 0)
                                       : RandomInputs::byte(memory, address);
        const uint64_t value = pointers_[mix(place + 1) % pointers_.size()] + mix(place + 2) % 24;
        return uint8_t(value >> address % 8 * 8);
    }
    uint64_t locate(uint64_t address) override { return address + moved; }

    // What the running program has at a constant place.
    std::optional<uint8_t> find_constant(uint64_t address)
    {
        const Constant *found = subject_.code.find_constant(address - moved, 1);
        if (!found)
            return std::nullopt;
        const uint32_t at = uint32_t(address - moved - found->address);
        const uint32_t size = subject_.code.address_bits / 8;
        const auto next = found->pointers.upper_bound(at);
        if (next != found->pointers.begin())
            if (const auto pointer = std::prev(next); at < pointer->first + size)
                return uint8_t(locate(pointer->second) >> (at - pointer->first) * 8);
        return found->bytes[at];
    }

    // What the block that is executed as this one gets from outside. Blocks and steps are not
    // part of it, because the machine does not tell them.
    Number invent(const std::string &name, size_t visit, uint32_t bits)
    {
        return input(name.substr(0, name.rfind('@')) + ":" + std::to_string(visit), bits);
    }

    // Nothing from outside has an address in the frame that the function did not give away.
    // Then only the function itself can refute an assumption, with an index that leads out of
    // the frame, or to the place of a saved register whose address it gives away.
    bool behaves;
    uint64_t stack;
    // No other number looks like an address of the stack by chance.
    bool is_high;
    // In the order of `Subject::registers`.
    std::vector<Number> registers;

  private:
    // Somebody has given this value to the function.
    void fix(const Fixed &fixed)
    {
        const Number value = fixed.value.at(moved);
        for (uint32_t at = 0; at < fixed.size(); ++at)
        {
            const uint8_t byte = uint8_t(extract(value, at * 8, 8).low());
            if (fixed.kind != Fixed::Kind::place)
            {
                const uint64_t start = fixed.kind == Fixed::Kind::slot ? stack : moved;
                fixed_[(start + fixed.address + at) & mask_of(subject_.code.address_bits)] = byte;
                continue;
            }
            const uint32_t place = fixed.place.offset + at;
            for (size_t number = 0; number < registers.size(); ++number)
            {
                const Place &whole = subject_.registers[number]->place;
                if (!whole.contains({place, 1}))
                    continue;
                uint8_t bytes[Number::most_bits / 8];
                registers[number].to_bytes(bytes);
                bytes[place - whole.offset] = byte;
                registers[number] = Number::from_bytes(bytes, whole.size);
            }
        }
    }

    const Subject &subject_;
    Random random_;
    std::vector<uint64_t> pointers_;
    // Memory at the start, by the address in the running program.
    std::map<uint64_t, uint8_t> fixed_;
};

class FirstMemory : public Snapshot
{
  public:
    explicit FirstMemory(Inputs &inputs) : Snapshot(nullptr), inputs_(inputs) {}
    Byte read(uint64_t address) const override { return inputs_.byte("memory", address); }

  private:
    Inputs &inputs_;
};

// What was executed step by step.
struct Trace
{
    struct Visit
    {
        uint32_t block = 0;
        std::vector<MaybeNumber> registers;
        Snapshot::Pointer memory;
        // As in `Ways::Way`. Nothing when the function ends without a way.
        std::optional<uint32_t> way;
    };
    struct Called
    {
        std::string name;
        MaybeNumber target;
        Snapshot::Pointer before;
        std::vector<MaybeNumber> arguments;
        // All registers at the call, and afterwards.
        RegisterFile given, registers;
        std::vector<Place> results;
        std::vector<std::pair<uint64_t, uint8_t>> writes;
    };
    struct Instruction
    {
        // Its address, and that of the next one in the code.
        uint64_t address = 0, end = 0;
        // Its first and its last visit, because it can have several blocks.
        size_t first = 0, last = 0;
        bool has_call = false;
        // Afterwards.
        RegisterFile registers;
        std::vector<std::pair<uint64_t, Number>> stores;
    };
    // Only when somebody wants them.
    std::vector<Instruction> instructions;
    std::vector<Visit> visits;
    // How many of them are blocks of the function.
    size_t real_visits = 0;
    std::vector<Called> calls;
    // For each step of a block that got something from outside, all of it.
    std::map<std::pair<uint32_t, uint32_t>, std::vector<Number>> outside;
    // The block that is executed now.
    uint32_t block = 0;
    // The address to which the function returns or jumps in the end.
    std::optional<uint64_t> next;
    // It ends in the last visit, or a number was not known there.
    bool has_stopped = false, is_unknown = false;
};

class Direct : public World
{
  public:
    Direct(const Subject &subject, Inputs &inputs, Trace &trace, Random random)
        : memory(std::make_shared<Snapshot>(std::make_shared<FirstMemory>(inputs))),
          subject_(subject), inputs_(inputs), trace_(trace), random_(random)
    {
    }

    MaybeNumber load(const MaybeNumber &address, uint32_t bits) override
    {
        if (!address)
            return std::nullopt;
        uint8_t bytes[Number::most_bits / 8];
        for (uint32_t at = 0; at < bits / 8; ++at)
            bytes[at] = memory->read(shorten(address->low() + at)).value();
        return Number::from_bytes(bytes, bits / 8);
    }
    void store(const MaybeNumber &address, const MaybeNumber &value, uint32_t bits) override
    {
        if (!address || !value)
        {
            trace_.is_unknown = true;
            return;
        }
        for (uint32_t at = 0; at < bits / 8; ++at)
        {
            const uint64_t place = shorten(address->low() + at);
            // The processor refuses that.
            if (inputs_.find_constant(place))
            {
                trace_.is_unknown = true;
                return;
            }
            memory->write(place, uint8_t(extract(*value, at * 8, 8).low()));
        }
        if (!trace_.instructions.empty())
            trace_.instructions.back().stores.emplace_back(shorten(address->low()), *value);
        // The function can do that itself, with an address that came back from a call.
        const uint64_t distance = shorten(inputs_.stack - address->low());
        if (distance < bits / 8 || shorten(0 - distance) < subject_.code.address_bits / 8)
            inputs_.behaves = false;
        // Others can find what is not in the frame.
        if (bits == subject_.code.address_bits && distance - 1 >= 0x1000)
            pointers_.push_back(value->low());
    }
    void begin_call(const RegisterFile &registers) override { given_ = registers; }
    void call(const Call &call, const MaybeNumber &target,
              const std::vector<MaybeNumber> &arguments, RegisterFile &registers) override
    {
        Trace::Called called{call.name, target,    memory,       arguments,
                             *given_,   registers, call.results, {}};
        memory = std::make_shared<Snapshot>(memory);
        const uint32_t bytes = subject_.code.address_bits / 8;
        const uint64_t stack = registers.read(subject_.stack())->low();
        const auto write = [&](uint64_t address, uint64_t value, uint32_t size = 8)
        {
            for (uint32_t at = 0; at < size; ++at)
                if (!inputs_.find_constant(shorten(address + at)))
                    called.writes.emplace_back(shorten(address + at), uint8_t(value >> at * 8));
        };
        for (const MaybeNumber &argument : arguments)
            if (argument)
                pointers_.push_back(argument->low());
        if (call.writes_memory)
        {
            // It writes where its arguments and those of other calls point to, to addresses
            // that the function has stored, to what it knows itself, and to its own frame.
            const auto write_to = [&](uint64_t pointer)
            {
                // A small variable can be next to a register that the function has saved.
                if (random_.happens(2) && !is_saved(pointer))
                    write(pointer, random_.happens(2) ? pointer : random_.next(),
                          (pointer - inputs_.stack) % bytes == 0 ? subject_.written_bytes : 1);
            };
            for (const MaybeNumber &argument : arguments)
                if (argument)
                    write_to(argument->low());
            // The database can have fewer arguments than the function.
            for (const Place &place : list_argument_registers(subject_.code, call))
                if (const MaybeNumber value = given_->read(place))
                    write_to(value->low());
            if (!pointers_.empty())
                write_to(pointers_[random_.below(uint32_t(pointers_.size()))]);
            if (random_.happens(2))
                write(moved + 0x8000 + random_.below(5) * 8, random_.next());
            write(stack - 8 - random_.below(4) * 8, random_.next());
            // Now and then it does something that nobody expects.
            if (!inputs_.behaves && random_.happens(12))
                write(inputs_.stack - random_.below(72), random_.next());
        }
        for (const auto &[address, value] : called.writes)
            memory->write(address, value);
        const auto give = [&](const Place &place)
        {
            for (uint32_t at = 0; at < place.size;)
            {
                const uint32_t size =
                    std::min(place.size - at, place.size % bytes == 0 ? bytes : 1u);
                const Number value = !arguments.empty() && arguments[0] && random_.happens(3)
                                         ? resize(*arguments[0], size * 8)
                                         : Number(size * 8, random_.next() % 1000);
                registers.write(place.offset + at, value);
                at += size;
            }
        };
        std::for_each(call.results.begin(), call.results.end(), give);
        std::for_each(call.spoiled.begin(), call.spoiled.end(), give);
        called.registers = registers;
        trace_.calls.push_back(std::move(called));
        if (!trace_.instructions.empty())
            trace_.instructions.back().has_call = true;
        if (after_call)
            after_call(call, registers);
    }
    MaybeNumber name(const Step &step, const Named &named,
                     const std::vector<MaybeNumber> &operands) override
    {
        if (step.op == Op::outside)
        {
            const Number value = inputs_.invent(named.name + "@", trace_.real_visits, step.bits);
            const std::vector<Step> &steps =
                (separate ? *separate : subject_.single).blocks[trace_.block].steps;
            trace_.outside[{trace_.block, uint32_t(&step - steps.data())}].push_back(value);
            return value;
        }
        std::vector<Number> of;
        for (const MaybeNumber &operand : operands)
        {
            if (!operand)
                return std::nullopt;
            of.push_back(*operand);
        }
        return inputs_.named(named.name, step.bits, of);
    }
    uint64_t locate(uint64_t address) override { return inputs_.locate(address); }

    std::shared_ptr<Snapshot> memory;
    // `Subject::separate`, when this is executed and not `Subject::single`.
    const Code *separate = nullptr;
    // What a called function does that nobody expects.
    std::function<void(const Call &, RegisterFile &)> after_call;

  private:
    static Number resize(const Number &value, uint32_t bits)
    {
        return bits <= value.bits() ? extract(value, 0, bits) : zero_extend(value, bits);
    }
    uint64_t shorten(uint64_t address) const
    {
        return address & mask_of(subject_.code.address_bits);
    }
    // The first saved register and the address to return to.
    bool is_saved(uint64_t address) const
    {
        return address + 8 > inputs_.stack - 8 && address < inputs_.stack + 8;
    }

    const Subject &subject_;
    Inputs &inputs_;
    Trace &trace_;
    Random random_;
    // What other functions know.
    std::vector<uint64_t> pointers_;
    // Before the next call.
    std::optional<RegisterFile> given_;
};

// Executes the instructions of the block `trace.block` one after the other, and keeps what each of
// them has done.
inline Outcome execute_each(const Subject &subject, const Code &separate, World &world,
                            RegisterFile &registers, Trace &trace)
{
    const std::vector<Mark> &marks = subject.code.blocks[trace.block].marks;
    Outcome outcome;
    for (uint32_t at = 1; at < separate.blocks[trace.block].marks.size() && !trace.is_unknown; ++at)
    {
        const Mark *const mark = marks.empty() ? nullptr : &marks[at - 1];
        // Another block of the same instruction.
        const bool goes_on = at == 1 && !trace.instructions.empty() &&
                             trace.visits.back().block != trace.block &&
                             (!mark || mark->address == trace.instructions.back().address);
        if (!goes_on)
            trace.instructions.push_back({mark ? mark->address : 0,
                                          0,
                                          trace.visits.size(),
                                          0,
                                          false,
                                          RegisterFile(subject.code.register_bytes),
                                          {}});
        Trace::Instruction &now = trace.instructions.back();
        if (mark && mark->size != 0)
            now.end = mark->address + mark->size;
        now.last = trace.visits.size();
        outcome = Machine(separate, world, registers).execute({trace.block, at});
        now.registers = registers;
    }
    return outcome;
}

// With `separate`, which comes from the subject, the trace has the instructions.
inline Trace execute(const Subject &subject, Inputs &inputs, uint64_t seed, size_t most_visits,
                     std::function<void(const Call &, RegisterFile &)> after_call = {},
                     const Code *separate = nullptr)
{
    Trace trace;
    Direct world(subject, inputs, trace, Random{mix(seed + 2)});
    world.after_call = std::move(after_call);
    world.separate = separate;
    RegisterFile registers(subject.code.register_bytes);
    for (size_t at = 0; at < subject.registers.size(); ++at)
        registers.write(subject.registers[at]->place.offset, inputs.registers[at]);
    for (uint32_t block = 0; trace.visits.size() < most_visits;)
    {
        trace.block = block;
        const Outcome outcome = separate
                                    ? execute_each(subject, *separate, world, registers, trace)
                                    : Machine(subject.single, world, registers).execute({block, 1});
        if (trace.is_unknown)
            break;
        Trace::Visit visit;
        visit.block = block;
        for (const Register *each : subject.registers)
            visit.registers.push_back(registers.read(each->place));
        visit.memory = world.memory;
        world.memory = std::make_shared<Snapshot>(visit.memory);
        trace.visits.push_back(std::move(visit));
        trace.real_visits += subject.is_real(block);
        const std::vector<Block::Target> &targets = subject.code.blocks[block].targets;
        if (outcome.kind == Outcome::Kind::instruction)
        {
            block = uint32_t(outcome.next / 2);
            trace.visits.back().way = uint32_t(std::find_if(targets.begin(), targets.end(),
                                                            [&](const Block::Target &target)
                                                            { return target.block == block; }) -
                                               targets.begin());
            continue;
        }
        trace.is_unknown = outcome.kind == Outcome::Kind::unknown;
        trace.has_stopped = outcome.kind == Outcome::Kind::stop;
        if (outcome.kind != Outcome::Kind::computed)
            break;
        // To a block that somebody found, or somewhere else.
        const Code &code = subject.code;
        const auto next = std::find_if(
            targets.begin(), targets.end(),
            [&](const Block::Target &target)
            {
                return inputs.locate(code.blocks[target.block].marks.at(0).address) == outcome.next;
            });
        if (next == targets.end())
        {
            trace.next = outcome.next;
            trace.visits.back().way = Ways::Way::leaves;
            break;
        }
        trace.visits.back().way = uint32_t(next - targets.begin());
        block = next->block;
    }
    return trace;
}

struct Numbers
{
    std::atomic<size_t> models{0}, passes{0}, runs{0}, visits{0}, calls{0}, ends{0}, refuted{0},
        needed{0}, variables{0}, rounds{0}, limits{0}, assumptions{0}, tables{0}, open{0},
        questions{0}, possible{0}, impossible{0}, unknown{0};
};

// The model has to go the same way with the same values.
class Follower : public Outside
{
  public:
    Follower(const Subject &subject, Model &model, const Trace &trace, Inputs &inputs,
             const std::string &name, Numbers &numbers)
        : subject_(subject), model_(model), trace_(trace), inputs_(inputs), name_(name),
          numbers_(numbers)
    {
    }

    MaybeNumber named(const std::string &name, uint32_t bits,
                      const std::vector<Number> &of) override
    {
        return inputs_.named(name, bits, of);
    }
    uint64_t locate(uint64_t address) override { return inputs_.locate(address); }
    MaybeNumber invent(uint32_t, const std::string &name, uint32_t bits) override
    {
        return inputs_.invent(name, real_visit_, bits);
    }
    Snapshot::Pointer call(uint32_t, const Effect &effect, Evaluation &evaluation,
                           const Snapshot::Pointer &memory,
                           std::vector<MaybeNumber> &results) override
    {
        const std::vector<Term> &arguments = effect.arguments;
        for (const auto &[place, result] : effect.results)
            results.push_back(Number(place.size * 8));
        // When numbers are not known anymore, or on a wrong way.
        if (call_ >= trace_.calls.size() ||
            trace_.calls[call_].arguments.size() != arguments.size())
        {
            is_wrong = !trace_.is_unknown || call_ < trace_.calls.size();
            return memory;
        }
        const Trace::Called &called = trace_.calls[call_++];
        ++numbers_.calls;
        for (size_t at = 0; at < arguments.size(); ++at)
            is_wrong = is_wrong || (called.arguments[at] &&
                                    evaluation.find(arguments[at]) != *called.arguments[at]);
        for (const auto *values : {&effect.more, &effect.others})
            for (const auto &[place, value] : *values)
                if (const MaybeNumber given = called.given.read(place))
                    is_wrong = is_wrong || evaluation.find(value) != given;
        for (size_t at = 0; at < results.size(); ++at)
            if (const MaybeNumber result = called.registers.read(effect.results[at].first))
                results[at] = *result;
        const auto after = std::make_shared<Snapshot>(memory);
        for (const auto &[address, value] : called.writes)
            after->write(address, value);
        return after;
    }
    void visit(uint32_t block, const ModelNode &node, Evaluation &evaluation,
               const Assumption *refuted) override
    {
        const size_t number = visit_++;
        real_visit_ += subject_.is_real(block);
        if (has_problem || number >= trace_.visits.size())
            return;
        if (refuted && inputs_.behaves && refuted->kind != Assumption::Kind::inside &&
            !(refuted->kind == Assumption::Kind::kept && gives_any_place_away()))
        {
            has_problem = true;
            check(false, name_ + ", visit " + std::to_string(number) + ", block " +
                             std::to_string(block) +
                             ": an assumption is wrong: " + name_of(refuted->kind) + " #" +
                             std::to_string(refuted->pointer->number));
            return;
        }
        const Trace::Visit &expected = trace_.visits[number];
        std::string problem;
        if (is_wrong)
            problem = "a call is wrong";
        else if (expected.block != block)
            problem = "it is in block " + std::to_string(block) + " instead of " +
                      std::to_string(expected.block);
        const bool is_last = number + 1 == trace_.visits.size();
        for (size_t at = 0; at < subject_.registers.size() && problem.empty(); ++at)
        {
            const Register &each = *subject_.registers[at];
            // Bytes that nobody can read before they change have no meaning in the model.
            std::vector<uint32_t> bytes;
            for (uint32_t byte = 0; byte < each.place.size; ++byte)
                if (is_last
                        ? (trace_.next || trace_.has_stopped) && !each.is_temporary
                        : subject_.live[trace_.visits[number + 1].block][each.place.offset + byte])
                    bytes.push_back(byte);
            if (!expected.registers[at] || bytes.empty())
                continue;
            const Term term = node.end->read(each.place);
            const Number value = evaluation.value_of(term);
            for (uint32_t byte : bytes)
                if (extract(value, byte * 8, 8) != extract(*expected.registers[at], byte * 8, 8))
                    problem =
                        "register " + each.name + " is wrong: #" + std::to_string(term->number);
        }
        // What this block has written, and now and then all that was written until now.
        std::set<uint64_t> places;
        for (const Snapshot *each = expected.memory.get(); each; each = each->before().get())
        {
            for (const auto &[address, value] : each->changes())
                places.insert(address);
            if (!is_last && number % 8 != 7)
                break;
        }
        for (uint64_t address : places)
        {
            if (!problem.empty())
                break;
            const Term load = model_.terms.keep(
                Op::load, 8,
                {node.end->memory, model_.terms.number(subject_.code.address_bits, address)});
            if (evaluation.value_of(load).low() != expected.memory->read(address))
                problem = "memory is wrong at the stack pointer plus " +
                          std::to_string(int64_t(address - inputs_.stack));
        }
        // Only one way out has a condition that holds.
        if (problem.empty() && !refuted && !(is_last && (trace_.has_stopped || trace_.is_unknown)))
        {
            size_t ways = 0;
            for (const ModelEdge &edge : node.edges)
                ways += !evaluation.value_of(edge.condition).is_zero();
            if (node.leave != ModelNode::Leave::no)
                ways += !evaluation.value_of(node.leave_condition).is_zero();
            if (ways != 1)
                problem = std::to_string(ways) + " ways lead out of it";
            for (const ModelEdge &edge : node.impossible)
                if (!evaluation.value_of(edge.condition).is_zero())
                    problem = "the impossible way to " + std::to_string(edge.target) + " is taken";
            if (node.leave == ModelNode::Leave::no && node.leave_condition &&
                !evaluation.value_of(node.leave_condition).is_zero())
                problem = "the jump goes elsewhere";
        }
        for (size_t at = 0; at < node.facts.size() && problem.empty() && !refuted; ++at)
            if (evaluation.value_of(node.facts[at]).is_zero())
                problem = "a fact is wrong: #" + std::to_string(node.facts[at]->number);
        ++numbers_.visits;
        if (problem.empty())
            return;
        has_problem = true;
        if (!refuted)
            check(false, name_ + ", visit " + std::to_string(number) + ", block " +
                             std::to_string(block) + ": " + problem);
    }

    bool is_wrong = false, has_problem = false;

  private:
    // Whether the function gives away an address in its frame with an index that has no limit.
    // That can be the place of a saved register.
    bool gives_any_place_away() const
    {
        const auto is_any = [&](Term value)
        {
            const std::optional<Location> place = value && value->bits == subject_.code.address_bits
                                                      ? model_.regions.locate(value, 1)
                                                      : std::nullopt;
            return place && place->object == model_.stack && !place->is_inside;
        };
        for (const ModelNode &node : model_.nodes)
            for (const Effect &effect : node.effects)
                if (is_any(effect.value) ||
                    std::any_of(effect.arguments.begin(), effect.arguments.end(), is_any) ||
                    std::any_of(effect.more.begin(), effect.more.end(),
                                [&](const auto &each) { return is_any(each.second); }) ||
                    std::any_of(effect.others.begin(), effect.others.end(),
                                [&](const auto &each) { return is_any(each.second); }))
                    return true;
        return false;
    }

    const Subject &subject_;
    Model &model_;
    const Trace &trace_;
    Inputs &inputs_;
    std::string name_;
    Numbers &numbers_;
    size_t visit_ = 0, real_visit_ = 0, call_ = 0;
};

// Whether the copies of blocks do the same as the function that they come from: the same blocks
// with the same registers, and the same memory in the end.
inline void check_same(const Subject &function, const Subject &copy, const std::string &name,
                       uint64_t seed, size_t most_visits)
{
    Inputs inputs(function, seed), inputs_of_copy(copy, seed);
    const Trace one = execute(function, inputs, seed, most_visits);
    const Trace other = execute(copy, inputs_of_copy, seed, most_visits * 4);
    std::vector<const Trace::Visit *> visits;
    for (const Trace::Visit &visit : other.visits)
        if (copy.is_real(visit.block))
            visits.push_back(&visit);
    const auto fail = [&](const std::string &what)
    { check(false, name + ": the split function " + what); };
    if (visits.size() < one.visits.size())
        return fail("ends after " + std::to_string(visits.size()) + " blocks");
    for (size_t at = 0; at < one.visits.size(); ++at)
    {
        if (copy.origin(visits[at]->block) != one.visits[at].block)
            return fail("goes another way at visit " + std::to_string(at));
        if (visits[at]->registers != one.visits[at].registers)
            return fail("has other registers at visit " + std::to_string(at));
    }
    if (one.visits.empty() || one.visits.size() == most_visits)
        return;
    if (one.next != other.next || one.has_stopped != other.has_stopped)
        return fail("has another end");
    std::set<uint64_t> places;
    for (const Trace *trace : {&one, &other})
        for (const Snapshot *each = trace->visits.back().memory.get(); each;
             each = each->before().get())
            for (const auto &[address, value] : each->changes())
                places.insert(address);
    for (uint64_t address : places)
        if (one.visits.back().memory->read(address) != other.visits.back().memory->read(address))
            return fail("has other memory");
}

inline void count_model(const Model &model, Numbers &numbers)
{
    ++numbers.models;
    numbers.passes += model.passes;
    numbers.assumptions += model.regions.assumptions().size();
    for (size_t number = 0; number < model.nodes.size(); ++number)
    {
        const ModelNode &node = model.nodes[number];
        const Block &block = model.code->blocks[number];
        if (node.is_reached && block.end == Block::End::computed && !block.targets.empty())
        {
            ++numbers.tables;
            numbers.open += node.leave != ModelNode::Leave::no;
        }
        numbers.variables += node.variables.size();
        if (!node.variables.empty() && node.variables.back().kind == Variable::Kind::rounds)
        {
            ++numbers.rounds;
            numbers.limits += node.variables.back().term->zeros != 0;
        }
    }
}

inline void count_answers(const Description &description, Numbers &numbers)
{
    numbers.questions += description.questions;
    for (const auto &[way, answer] : description.answers)
        ++(answer == Answer::possible     ? numbers.possible
           : answer == Answer::impossible ? numbers.impossible
                                          : numbers.unknown);
}

// `compare` gets each run in which everything was right, and its instructions with `separate`.
inline void check_run(const Subject &subject, Model &model, const std::string &name, uint64_t seed,
                      size_t most_visits, Numbers &numbers,
                      const std::function<void(const Trace &, Inputs &)> &compare = {},
                      const Code *separate = nullptr)
{
    using Kind = ModelMachine::Outcome::Kind;
    Inputs inputs(subject, seed);
    const Trace trace = execute(subject, inputs, seed, most_visits, {}, separate);
    if (trace.visits.empty())
        return;
    Follower follower(subject, model, trace, inputs, name, numbers);
    ModelMachine machine(model, follower, std::make_shared<FirstMemory>(inputs));
    for (size_t at = 0; at < subject.registers.size(); ++at)
    {
        const Term input = model.inputs.read(subject.registers[at]->place);
        machine.set_input(model.terms.name_of(input), input->bits, inputs.registers[at]);
    }
    const ModelMachine::Outcome outcome = machine.run(trace.visits.size());
    ++numbers.runs;
    numbers.refuted += outcome.refuted != nullptr;
    numbers.needed += outcome.refuted && follower.has_problem;
    if (outcome.refuted || follower.has_problem || trace.is_unknown)
        return;
    const bool is_end = trace.next || trace.has_stopped;
    numbers.ends += is_end;
    const bool leaves = outcome.kind == Kind::returns || outcome.kind == Kind::jumps;
    if (check(trace.next          ? leaves && outcome.target.value().low() == *trace.next
              : trace.has_stopped ? outcome.kind == Kind::stops
                                  : outcome.kind == Kind::goes_on,
              name + ": another end, " + std::to_string(int(outcome.kind))) &&
        compare)
        compare(trace, inputs);
}

inline void print(const Numbers &numbers)
{
    std::printf("%zu functions, %zu passes, %zu variables, %zu loops with a count, %zu of them "
                "with a limit, %zu assumptions\n",
                numbers.models.load(), numbers.passes.load(), numbers.variables.load(),
                numbers.rounds.load(), numbers.limits.load(), numbers.assumptions.load());
    std::printf("%zu jumps through tables, %zu of them can go elsewhere; %zu questions, %zu ways "
                "are possible, %zu impossible, %zu unknown\n",
                numbers.tables.load(), numbers.open.load(), numbers.questions.load(),
                numbers.possible.load(), numbers.impossible.load(), numbers.unknown.load());
    std::printf("%zu runs with %zu blocks and %zu calls, %zu to the end; %zu refuted an "
                "assumption, %zu of them with another result\n",
                numbers.runs.load(), numbers.visits.load(), numbers.calls.load(),
                numbers.ends.load(), numbers.refuted.load(), numbers.needed.load());
}
} // namespace symbolic_tests

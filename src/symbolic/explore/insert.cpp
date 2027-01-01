#include "insert.hpp"
#include "symbolic/code/builder.hpp"
#include <algorithm>

namespace chernobog::symbolic
{
namespace
{
// Ranges with the same bytes can be in both.
std::vector<Constant> merge(std::vector<Constant> all, const std::vector<Constant> &others)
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

// The other function returns to the caller, which a copy could not show.
bool ends_with_another(const Code &code)
{
    return std::any_of(code.blocks.begin(), code.blocks.end(),
                       [](const Block &block)
                       {
                           return block.end == Block::End::computed && block.targets.empty() &&
                                  block.steps[block.value].op == Op::address;
                       });
}

class Insertion
{
  public:
    Insertion(Code &code, const Code &callee) : code_(code), callee_(callee) {}

    // Registers have the same places in all functions of a program.
    void add_registers()
    {
        for (const Register &each : callee_.registers)
            if (std::none_of(code_.registers.begin(), code_.registers.end(),
                             [&](const Register &known) { return known.place == each.place; }))
                code_.registers.push_back(each);
        code_.register_bytes = std::max(code_.register_bytes, callee_.register_bytes);
        code_.constants = merge(std::move(code_.constants), callee_.constants);
    }

    // Whether the call could be replaced.
    bool run(uint32_t number, uint32_t step)
    {
        const Block old = code_.blocks[number];
        const auto next =
            std::upper_bound(old.marks.begin(), old.marks.end(), step,
                             [](uint32_t wanted, const Mark &mark) { return wanted < mark.first; });
        const size_t end = next == old.marks.end() ? old.steps.size() : next->first;
        // The call has to be the last step of its instruction.
        if (next == old.marks.begin() || step + 1 != end)
            return false;
        const uint64_t address = std::prev(next)->address + std::prev(next)->size;
        std::optional<uint32_t> back;
        if (next != old.marks.end())
        {
            back = uint32_t(code_.blocks.size());
            if (next->address != address || !add_rest(old, size_t(next - old.marks.begin())))
                return false;
        }
        else if (old.end == Block::End::go)
        {
            back = old.targets[0].block;
            const std::vector<Mark> &marks = code_.blocks[*back].marks;
            if (marks.empty() || marks[0].first != 0 || marks[0].address != address)
                return false;
        }
        else if (old.end != Block::End::stop)
            return false;

        Block &block = code_.blocks[number];
        block.steps.resize(step);
        block.marks.erase(block.marks.begin() + (next - old.marks.begin()), block.marks.end());
        Builder builder(code_, block);
        const uint32_t bytes = code_.address_bits / 8;
        const uint32_t stack =
            builder.move(builder.read({code_.stack_pointer, bytes}), uint64_t(0) - bytes);
        builder.write(code_.stack_pointer, stack);
        builder.store(stack, builder.address(address));
        block.end = Block::End::go;
        block.value = Step::none;
        block.targets = {{uint32_t(code_.blocks.size()), {}, false}};
        block.has_all_targets = false;
        add_callee(back);
        return true;
    }

  private:
    // What comes after the call, from this mark on.
    bool add_rest(const Block &old, size_t mark)
    {
        Block rest;
        std::vector<uint32_t> places(old.steps.size(), Step::none);
        bool is_possible = true;
        // Only numbers can be taken from before the call. Registers can be different now.
        const auto place_of = [&](uint32_t step)
        {
            if (step == Step::none || places[step] != Step::none)
                return step == Step::none ? step : places[step];
            const Step &wanted = old.steps[step];
            if (wanted.op != Op::number && wanted.op != Op::address)
            {
                is_possible = false;
                return step;
            }
            rest.steps.push_back(wanted);
            return places[step] = uint32_t(rest.steps.size() - 1);
        };
        for (uint32_t number = old.marks[mark].first; number < old.steps.size(); ++number)
        {
            for (; mark < old.marks.size() && old.marks[mark].first == number; ++mark)
                rest.marks.push_back(
                    {old.marks[mark].address, old.marks[mark].size, uint32_t(rest.steps.size())});
            Step step = old.steps[number];
            for (uint32_t &operand : step.of)
                operand = place_of(operand);
            if (step.op == Op::named || step.op == Op::outside)
            {
                Named named = code_.names[size_t(step.value)];
                for (uint32_t &operand : named.of)
                    operand = place_of(operand);
                step.value = code_.names.size();
                code_.names.push_back(std::move(named));
            }
            else if (step.op == Op::call)
            {
                Call call = code_.calls[size_t(step.value)];
                call.target = place_of(call.target);
                for (Call::Argument &argument : call.arguments)
                    argument.value = place_of(argument.value);
                step.value = code_.calls.size();
                code_.calls.push_back(std::move(call));
            }
            places[number] = uint32_t(rest.steps.size());
            rest.steps.push_back(step);
        }
        // An instruction without steps.
        for (; mark < old.marks.size(); ++mark)
            rest.marks.push_back(
                {old.marks[mark].address, old.marks[mark].size, uint32_t(rest.steps.size())});
        rest.end = old.end;
        rest.value = place_of(old.value);
        rest.targets = old.targets;
        rest.has_all_targets = old.has_all_targets;
        code_.blocks.push_back(std::move(rest));
        return is_possible;
    }

    void add_callee(std::optional<uint32_t> back)
    {
        const uint32_t first = uint32_t(code_.blocks.size());
        const size_t names = code_.names.size(), calls = code_.calls.size(),
                     numbers = code_.numbers.size();
        code_.names.insert(code_.names.end(), callee_.names.begin(), callee_.names.end());
        code_.calls.insert(code_.calls.end(), callee_.calls.begin(), callee_.calls.end());
        code_.numbers.insert(code_.numbers.end(), callee_.numbers.begin(), callee_.numbers.end());
        for (Block block : callee_.blocks)
        {
            for (Step &step : block.steps)
                if (step.op == Op::named || step.op == Op::outside)
                    step.value += names;
                else if (step.op == Op::call)
                    step.value += calls;
                else if (step.op == Op::number && step.bits > 64)
                    step.value += numbers;
            for (Block::Target &target : block.targets)
                target.block += first;
            if (block.end == Block::End::computed && back)
            {
                block.targets.push_back({*back, {}, false});
                block.has_all_targets = false;
            }
            code_.blocks.push_back(std::move(block));
        }
    }

    Code &code_;
    const Code &callee_;
};
} // namespace

std::optional<Code> insert_function(const Code &caller, const Code &callee)
{
    if (caller.architecture != callee.architecture || caller.address_bits != callee.address_bits ||
        caller.stack_pointer != callee.stack_pointer || ends_with_another(callee))
        return std::nullopt;
    Code code = caller;
    Insertion insertion(code, callee);
    insertion.add_registers();
    bool has_call = false;
    for (uint32_t number = 0; number < caller.blocks.size(); ++number)
    {
        // The last call comes first, so that the places of the others stay.
        const std::vector<Step> &steps = caller.blocks[number].steps;
        for (uint32_t step = uint32_t(steps.size()); step-- != 0;)
        {
            if (steps[step].op != Op::call)
                continue;
            const Call &call = caller.calls[size_t(steps[step].value)];
            if (call.kind != Call::Kind::function || steps[call.target].op != Op::address ||
                steps[call.target].value != callee.start)
                continue;
            if (!insertion.run(number, step))
                return std::nullopt;
            has_call = true;
        }
    }
    if (!has_call)
        return std::nullopt;
    check_code(code);
    return code;
}
} // namespace chernobog::symbolic

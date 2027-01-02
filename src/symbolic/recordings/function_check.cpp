#include "function_check.hpp"
#include "symbolic/explore/graph.hpp"
#include "symbolic/explore/model_machine.hpp"
#include "trace/state.hpp"
#include <algorithm>
#include <array>

namespace chernobog::symbolic
{
namespace
{
constexpr size_t most_problems = 4;

std::string to_text(const Number &number) { return "0x" + number.to_text(); }
std::string to_text(const MaybeNumber &number) { return number ? to_text(*number) : "?"; }
std::string to_text(uint64_t address) { return to_text(Number(64, address)); }

// Whether the steps before the first instruction of a block belong to the last one.
bool goes_on(const Block &block) { return block.marks.empty() || block.marks[0].first != 0; }

// What all calls of a function have in common.
struct Subject
{
    Subject(const Description &described, const trace::rxt::Architecture &architecture,
            const std::vector<Place> &results)
        : description(described), code(*described.code), model(*described.model),
          links(find_register_links(architecture, code)), instructions(list_instructions(code)),
          ends_instruction(code.blocks.size()), needed(find_needed_registers(code, results)),
          live_(code.blocks.size()), ends_(code.blocks.size())
    {
        const std::vector<std::vector<bool>> at_start = find_live_bytes(code);
        std::vector<bool> at_end(code.register_bytes, true);
        for (const Register &each : code.registers)
            if (each.is_temporary)
                std::fill_n(at_end.begin() + each.place.offset, each.place.size, false);
        for (uint32_t number = 0; number < code.blocks.size(); ++number)
        {
            std::vector<bool> &live = live_[number];
            live.resize(code.register_bytes);
            if (model.nodes[number].leave != ModelNode::Leave::no ||
                code.blocks[number].end == Block::End::stop)
                live = at_end;
            for (const Block::Target &target : code.blocks[number].targets)
                for (size_t at = 0; at < live.size() && !target.is_impossible; ++at)
                    live[at] = live[at] || at_start[target.block][at];
            std::set<uint32_t> seen;
            ends_instruction[number] = ends_with(number, number, seen);
        }
    }

    // Whether a block only chooses a copy of another one.
    bool is_chooser(uint32_t block) const { return description.origins[block] == Split::none; }

    // What a register has at the end of a block. Bytes that nobody can read before they change
    // have no meaning in the model, and are left out.
    struct End
    {
        // In `RegisterLinks::list`.
        size_t link = 0;
        Place place;
        Term value = nullptr;
    };
    const std::vector<End> &list_ends(uint32_t block)
    {
        std::optional<std::vector<End>> &found = ends_[block];
        if (found)
            return *found;
        found.emplace();
        for (size_t link = 0; link < links.list.size(); ++link)
        {
            const Place &whole = links.list[link].place;
            for (uint32_t at = whole.offset; at < whole.end(); ++at)
            {
                if (!live_[block][at])
                    continue;
                if (found->empty() || found->back().link != link || found->back().place.end() != at)
                    found->push_back({link, {at, 0}, nullptr});
                ++found->back().place.size;
            }
        }
        for (End &each : *found)
            each.value = model.nodes[block].end->read(each.place);
        return *found;
    }

    // Whether the next instruction after the start of a block can be the one at an address.
    bool leads_to(uint32_t block, uint64_t address) const
    {
        std::set<uint32_t> seen;
        return leads_to(block, address, seen);
    }

    const Description &description;
    const Code &code;
    Model &model;
    RegisterLinks links;
    std::unordered_map<uint64_t, InstructionCalls> instructions;
    // Whether the last instruction of a block is over at its end.
    std::vector<bool> ends_instruction;
    const NeededRegisters needed;
    // The calls do not add to the assumptions, so that all of them have the same one.
    const std::shared_ptr<const ModelMachine::Preparation> preparation =
        std::make_shared<ModelMachine::Preparation>(model);

  private:
    bool leads_to(uint32_t block, uint64_t address, std::set<uint32_t> &seen) const
    {
        if (const std::vector<Mark> &marks = code.blocks[block].marks; !marks.empty())
            return marks[0].address == address;
        for (const Block::Target &target : code.blocks[block].targets)
            if (!target.is_impossible && seen.insert(target.block).second &&
                leads_to(target.block, address, seen))
                return true;
        return false;
    }

    bool ends_with(uint32_t from, uint32_t block, std::set<uint32_t> &seen) const
    {
        const std::vector<Mark> &marks = code.blocks[from].marks;
        for (const Block::Target &target : code.blocks[block].targets)
        {
            if (target.is_impossible || !seen.insert(target.block).second)
                continue;
            const Block &next = code.blocks[target.block];
            if (is_chooser(target.block)
                    ? !ends_with(from, target.block, seen)
                    : goes_on(next) ||
                          (!marks.empty() && next.marks[0].address == marks.back().address))
                return false;
        }
        return true;
    }

    // For each block, the bytes of registers that have a meaning at its end.
    std::vector<std::vector<bool>> live_;
    // Made when somebody asks.
    std::vector<std::optional<std::vector<End>>> ends_;
};

// What a function found in memory after a call, or at its start.
class FoundMemory : public Snapshot
{
  public:
    // The event is the next instruction, if there is one.
    FoundMemory(const Code &code, uint64_t distance, const trace::Store &store,
                std::optional<uint64_t> event)
        : Snapshot(nullptr), code_(code), distance_(distance), state_(store), event_(event)
    {
    }

    std::optional<uint8_t> read(uint64_t address) const override
    {
        if (const auto found = bytes_.find(address); found != bytes_.end() && found->second)
            return found->second;
        const Constant *constant = code_.find_constant(address - distance_, 1);
        if (!constant)
            return look_up(address);
        const uint32_t at = uint32_t(address - distance_ - constant->address);
        const auto next = constant->pointers.upper_bound(at);
        if (next != constant->pointers.begin())
            if (const auto pointer = std::prev(next); at < pointer->first + code_.address_bits / 8)
                return uint8_t((pointer->second + distance_) >> (at - pointer->first) * 8);
        return constant->bytes[at];
    }
    // Only what the recording has, and not what the code says.
    std::optional<uint8_t> read_recorded(uint64_t address) const
    {
        const auto found = bytes_.find(address);
        return found != bytes_.end() && found->second ? found->second : look_up(address);
    }
    // The first byte that is known for an address counts, or that it is not known.
    void find(uint64_t address, std::optional<uint8_t> byte) { bytes_.emplace(address, byte); }

  private:
    static constexpr uint64_t line = 16;

    // What others have read or written there. The model can have a value from the start of the
    // function that the function itself reads much later, such as the address to return to.
    std::optional<uint8_t> look_up(uint64_t address) const
    {
        const uint64_t first = address / line * line;
        if (!event_ || first + line == 0)
            return std::nullopt;
        const auto [found, is_new] = lines_.try_emplace(first);
        if (is_new)
            for (const trace::MemoryPart &part :
                 state_.memory(*event_, trace::Moment::before, first, line).parts)
                for (size_t at = 0; part.is_certain && at < part.bytes.size(); ++at)
                    found->second[part.address - first + at] = part.bytes[at];
        return found->second[address - first];
    }

    const Code &code_;
    uint64_t distance_;
    trace::StateReader state_;
    std::optional<uint64_t> event_;
    std::unordered_map<uint64_t, std::optional<uint8_t>> bytes_;
    mutable std::unordered_map<uint64_t, std::array<std::optional<uint8_t>, line>> lines_;
};

template <typename Visit>
void visit_bytes(const RecordedRun &run, const RecordedRun::Access &access, Visit visit)
{
    for (uint64_t at = 0; at < access.size; ++at)
        visit(access.address + at,
              access.bytes ? std::optional(run.bytes[*access.bytes + at]) : std::nullopt);
}

// Whether a call had the values that somebody has given to inputs. Nothing when the recording does
// not tell. `run` can have only the first instructions of the call.
std::optional<bool> had_fixed_values(const Subject &subject, const RecordedRun &run,
                                     const trace::Store &store)
{
    const Code &code = subject.code;
    const RegisterFile start = read_registers(subject.links, run.start, code.register_bytes);
    FoundMemory memory(code, run.distance, store,
                       run.instructions.empty() ? std::nullopt
                                                : std::optional(run.instructions[0].event));
    // Until somebody else can change memory, the first access shows what was there.
    size_t at = 0;
    for (const RecordedRun::Instruction &each : run.instructions)
    {
        for (; at < each.accesses; ++at)
            visit_bytes(run, run.accesses[at], [&](uint64_t place, std::optional<uint8_t> byte)
                        { memory.find(place, run.accesses[at].is_write ? std::nullopt : byte); });
        if (subject.instructions.at(each.address).changes_memory)
            break;
    }
    const MaybeNumber stack = start.read({code.stack_pointer, code.address_bits / 8});
    bool is_known = true;
    for (const Fixed &fixed : code.fixed)
    {
        const Number wanted = fixed.value.at(run.distance);
        if (fixed.kind == Fixed::Kind::place)
        {
            const MaybeNumber found = start.read(fixed.place);
            if (found && *found != wanted)
                return false;
            is_known &= found.has_value();
            continue;
        }
        if (fixed.kind == Fixed::Kind::slot && !stack)
        {
            is_known = false;
            continue;
        }
        const uint64_t first =
            fixed.address + (fixed.kind == Fixed::Kind::slot ? stack->low() : run.distance);
        const auto byte_at = [&](uint64_t distance)
        { return uint8_t(extract(wanted, uint32_t(distance) * 8, 8).low()); };
        for (uint64_t distance = 0; distance < fixed.size(); ++distance)
        {
            const std::optional<uint8_t> found = memory.read_recorded(first + distance);
            if (found && *found != byte_at(distance))
                return false;
            is_known &= found.has_value();
        }
        if (fixed.kind != Fixed::Kind::constant)
            continue;
        bool is_same = true;
        for (const RecordedRun::Access &access : run.accesses)
            visit_bytes(run, access,
                        [&](uint64_t place, std::optional<uint8_t> byte)
                        {
                            if (byte && place - first < fixed.size())
                                is_same &= *byte == byte_at(place - first);
                        });
        if (!is_same)
            return false;
    }
    return is_known ? std::optional(true) : std::nullopt;
}

// Gives the model what the recording has, and compares the rest.
class RunFollower : public Outside
{
  public:
    // Thrown when there is nothing more to compare.
    struct Done
    {
        std::string why;
    };

    RunFollower(Subject &subject, const RecordedRun &run, const trace::Store &store,
                FunctionCheck &check)
        : subject_(subject), code_(subject.code), run_(run), check_(check), cells_(run.start)
    {
        find_memory(store);
    }

    Snapshot::Pointer first_memory() const { return memories_.front(); }
    void finish(const ModelMachine::Outcome &outcome)
    {
        using Kind = ModelMachine::Outcome::Kind;
        const bool is_over = at_ == run_.instructions.size();
        switch (outcome.kind)
        {
        case Kind::returns:
        case Kind::jumps:
            if (!is_over)
                fail("next instruction", to_text(run_.instructions[at_].address + run_.distance),
                     to_text(outcome.target));
            // Nothing tells where an unseen one went.
            if (run_.end != RecordedRun::End::left && run_.end != RecordedRun::End::unseen)
                throw Done{name_of(run_.end)};
            if (run_.next)
                compare("next instruction", Number(code_.address_bits, *run_.next), outcome.target,
                        unknown_target_);
            break;
        case Kind::stops:
            if (!is_over)
                fail("next instruction", to_text(run_.instructions[at_].address + run_.distance),
                     "none");
            break;
        case Kind::goes_on:
            throw Done{"the model goes on"};
        case Kind::unknown:
            throw Done{"a condition is not known"};
        case Kind::lost:
            fail("way", "one", "none");
        }
        take_ways(event());
        ++check_.complete;
        throw Done{"complete"};
    }

    MaybeNumber named(const std::string &name, uint32_t bits,
                      const std::vector<Number> &of) override
    {
        const auto found = named_.find(key_of(name, bits, of));
        return found == named_.end() ? std::nullopt : MaybeNumber(found->second);
    }
    uint64_t locate(uint64_t address) override { return address + run_.distance; }
    MaybeNumber invent(uint32_t, const std::string &, uint32_t) override { return std::nullopt; }

    Snapshot::Pointer call(uint32_t block, const Effect &effect, Evaluation &evaluation,
                           const Snapshot::Pointer &memory,
                           std::vector<MaybeNumber> &results) override
    {
        begin(block);
        take_until(effect.step);
        const RecordedRun::Instruction &now = run_.instructions[at_ - 1];
        results.assign(effect.results.size(), std::nullopt);
        const uint32_t bytes = code_.register_bytes;
        if (effect.call->kind == Call::Kind::function)
        {
            if (now.called)
                compare("called function", Number(code_.address_bits, *now.called), evaluation,
                        effect.target);
            compare_arguments(block, effect, evaluation);
            if (at_ == run_.instructions.size() && run_.end == RecordedRun::End::called)
                throw Done{name_of(run_.end)};
            check_kept(block, effect);
        }
        if (subject_.instructions.at(now.address).count == 1)
        {
            const RegisterFile after = read_registers(subject_.links, cells_, bytes);
            for (size_t at = 0; at < results.size(); ++at)
                if (const Place place = effect.results[at].first; !is_written(block, effect, place))
                    results[at] = after.read(place);
        }
        return effect.after == effect.before ? memory : memories_[memory_];
    }

    void visit(uint32_t block, const ModelNode &node, Evaluation &evaluation,
               const Assumption *refuted) override
    {
        begin(block);
        take_until(uint32_t(code_.blocks[block].steps.size()));
        is_begun_ = false;
        if (refuted)
        {
            check_.refuted.emplace(name_of(refuted->kind), event());
            throw Done{"an assumption does not hold"};
        }
        add_stores(node, evaluation);
        if (subject_.ends_instruction[block] && !subject_.is_chooser(block))
        {
            compare_memory();
            compare_registers(block, evaluation);
        }
        for (Term fact : node.facts)
            if (const MaybeNumber holds = evaluation.find(fact); holds && holds->is_zero())
                fail("fact", "1", "0");
        compare_ways(block, node, evaluation);
        if (node.leave != ModelNode::Leave::no)
            unknown_target_ = find_reason(evaluation, node.leave_target);
        count(check_.blocks[block], event());
    }

    // The next instruction tells it, unless it can follow after several ways.
    std::optional<uint32_t> choose(uint32_t block, const ModelNode &node,
                                   Evaluation &evaluation) override
    {
        const bool is_over = at_ == run_.instructions.size();
        std::optional<uint32_t> way;
        Term condition = nullptr;
        size_t count = 0;
        const auto add = [&](uint32_t number, Term each)
        {
            ++count;
            way = number;
            condition = each;
        };
        for (const ModelEdge &edge : node.edges)
        {
            if (evaluation.find(edge.condition))
                continue;
            // An instruction that repeats itself was recorded once.
            if (at_ != 0 && subject_.leads_to(edge.target, run_.instructions[at_ - 1].address))
                return std::nullopt;
            if (!is_over && subject_.leads_to(edge.target, run_.instructions[at_].address))
                add(edge.way, edge.condition);
        }
        const bool has_left =
            run_.end == RecordedRun::End::left || run_.end == RecordedRun::End::unseen;
        if (is_over && has_left && node.leave != ModelNode::Leave::no &&
            !evaluation.find(node.leave_condition))
            add(Outside::leaves, node.leave_condition);
        if (count != 1)
            return std::nullopt;
        learn(evaluation, condition, Number(1, 1));
        taken_.push_back({block, *way});
        return way;
    }

    void enter(const ModelEdge &edge, const ModelNode &target, Evaluation &evaluation) override
    {
        std::map<std::string, std::string> found;
        for (size_t at = 0; at < target.variables.size(); ++at)
            found[subject_.model.terms.name_of(target.variables[at].term)] =
                find_reason(evaluation, edge.values.at(at));
        for (auto &[name, reason] : found)
            reasons_[name] = std::move(reason);
    }

  private:
    static std::string key_of(const std::string &name, uint32_t bits, const std::vector<Number> &of)
    {
        std::string key = name + ':' + std::to_string(bits);
        for (const Number &each : of)
            key += ' ' + std::to_string(each.bits()) + ':' + each.to_text();
        return key;
    }
    uint64_t event() const { return run_.instructions[at_ == 0 ? 0 : at_ - 1].event; }

    [[noreturn]] void fail(std::string place, std::string recorded, std::string calculated)
    {
        ++check_.wrong;
        if (check_.problems.size() < most_problems)
            check_.problems.push_back(
                {event(), block_, std::move(place), std::move(recorded), std::move(calculated)});
        throw Done{"a problem"};
    }
    void compare(const std::string &place, const Number &recorded, const MaybeNumber &calculated,
                 const std::string &reason)
    {
        if (!calculated)
            add_unknown(place, reason);
        else if (*calculated != recorded)
            fail(place, to_text(recorded), to_text(calculated));
        else
            ++check_.equal;
    }
    void compare(const std::string &place, const Number &recorded, Evaluation &evaluation,
                 Term calculated)
    {
        compare(place, recorded, evaluation.find(calculated), find_reason(evaluation, calculated));
    }
    // Why a term has no value, or nothing when it has one.
    std::string find_reason(Evaluation &evaluation, Term term) const
    {
        if (evaluation.find(term))
            return "";
        const Term cause = evaluation.find_cause(term);
        if (cause->op == Op::load)
            return FunctionCheck::unseen_memory;
        const std::string &name = subject_.model.terms.name_of(cause);
        if (const auto known = reasons_.find(name); known != reasons_.end())
            return known->second;
        // The name of an input has its place in the code after this character.
        return name.substr(0, name.find('@'));
    }
    static void count(Seen &seen, uint64_t event)
    {
        seen.first = seen.count++ == 0 ? event : std::min(seen.first, event);
    }
    void add_unknown(const std::string &place, const std::string &reason)
    {
        count(check_.unknown[{place, reason}], event());
    }

    // For each call that can change memory, what the function found before and after it.
    void find_memory(const trace::Store &store)
    {
        const auto add = [&](size_t next)
        {
            const std::optional<uint64_t> event = next < run_.instructions.size()
                                                      ? std::optional(run_.instructions[next].event)
                                                      : std::nullopt;
            memories_.push_back(std::make_shared<FoundMemory>(code_, run_.distance, store, event));
        };
        add(0);
        size_t at = 0;
        for (size_t number = 0; number < run_.instructions.size(); ++number)
        {
            const RecordedRun::Instruction &each = run_.instructions[number];
            const InstructionCalls &calls = subject_.instructions.at(each.address);
            const size_t first = at;
            // What was there before the function wrote to a place does not follow from that.
            for (; at < each.accesses; ++at)
                visit_bytes(run_, run_.accesses[at],
                            [&](uint64_t place, std::optional<uint8_t> byte)
                            {
                                memories_.back()->find(
                                    place, run_.accesses[at].is_write ? std::nullopt : byte);
                            });
            if (!calls.changes_memory)
                continue;
            add(number + 1);
            // An instruction without a model has written that itself.
            for (size_t access = first; access < each.accesses && !calls.has_function; ++access)
                if (run_.accesses[access].is_write)
                    visit_bytes(run_, run_.accesses[access],
                                [&](uint64_t place, std::optional<uint8_t> byte)
                                { memories_.back()->find(place, byte); });
        }
    }

    // Execution is in another node.
    void begin(uint32_t block)
    {
        if (is_begun_)
            return;
        is_begun_ = true;
        block_ = block;
        mark_ = 0;
    }
    // The instructions of the block with steps before this one, or with this one.
    void take_until(uint32_t step)
    {
        const std::vector<Mark> &marks = code_.blocks[block_].marks;
        for (; mark_ < marks.size() && marks[mark_].first <= step; ++mark_)
        {
            const uint64_t address = marks[mark_].address;
            const bool is_over = at_ == run_.instructions.size();
            const bool is_next = !is_over && run_.instructions[at_].address == address;
            // An instruction that repeats itself was recorded once.
            if (!is_next && mark_ == 0 && at_ != 0 && run_.instructions[at_ - 1].address == address)
                continue;
            if (is_over && run_.end != RecordedRun::End::left)
                throw Done{name_of(run_.end)};
            if (!is_next)
                fail("next instruction",
                     is_over ? run_.next ? to_text(*run_.next) : "elsewhere"
                             : to_text(run_.instructions[at_].address + run_.distance),
                     to_text(address + run_.distance));
            take();
        }
    }
    void take()
    {
        const RecordedRun::Instruction &now = run_.instructions[at_];
        const InstructionCalls &calls = subject_.instructions.at(now.address);
        before_ = cells_;
        for (size_t at = at_ == 0 ? 0 : run_.instructions[at_ - 1].changes; at < now.changes; ++at)
            cells_[run_.changes[at].cell] = run_.changes[at].value;
        for (size_t at = at_ == 0 ? 0 : run_.instructions[at_ - 1].accesses; at < now.accesses;
             ++at)
        {
            const RecordedRun::Access &access = run_.accesses[at];
            // The address to return to belongs to the call.
            if (access.is_write && calls.has_function)
                continue;
            auto &bytes = !access.is_write ? read_ : calls.count ? written_by_calls_ : written_;
            visit_bytes(run_, access,
                        [&](uint64_t place, std::optional<uint8_t> byte) { bytes[place] = byte; });
        }
        memory_ += calls.changes_memory;
        // They were right, because the next instruction is.
        take_ways(event());
        ++at_;
        ++check_.instructions;
    }
    // `last` is the instruction before them.
    void take_ways(uint64_t last)
    {
        for (const Ways::Way &way : taken_)
            count(check_.ways[way], last);
        taken_.clear();
    }

    // Arguments in registers, as the call found them.
    void compare_arguments(uint32_t block, const Effect &effect, Evaluation &evaluation)
    {
        const std::vector<Step> &steps = code_.blocks[block].steps;
        const RegisterFile found = read_registers(subject_.links, before_, code_.register_bytes);
        for (size_t at = 0; at < effect.arguments.size(); ++at)
        {
            const uint32_t value = effect.call->arguments[at].value;
            if (value == Step::none || steps[value].op != Op::read ||
                code_.blocks[block].marks[mark_ - 1].first > value)
                continue;
            if (const MaybeNumber recorded =
                    found.read({uint32_t(steps[value].value), steps[value].bits / 8u}))
                compare("argument " + std::to_string(at + 1), *recorded, evaluation,
                        effect.arguments[at]);
        }
        for (const auto *values : {&effect.more, &effect.others})
            for (const auto &[place, value] : *values)
                if (const MaybeNumber recorded = found.read(place);
                    recorded && !is_changed(block, effect, place))
                    compare("argument in " + code_.name_of(place), *recorded, evaluation, value);
    }
    // Whether the instruction changes the place before the call.
    bool is_changed(uint32_t block, const Effect &effect, Place place) const
    {
        const std::vector<Step> &steps = code_.blocks[block].steps;
        for (size_t at = code_.blocks[block].marks[mark_ - 1].first; at < effect.step; ++at)
            if (steps[at].op == Op::write &&
                place.overlaps({uint32_t(steps[at].value), steps[steps[at].of[0]].bits / 8u}))
                return true;
        return false;
    }
    // A called function has to leave the other registers as they were, if anything depends on them
    // afterwards.
    void check_kept(uint32_t block, const Effect &effect)
    {
        const std::vector<Place> &kept =
            subject_.needed.kept[size_t(code_.blocks[block].steps[effect.step].value)];
        for (const RegisterLink &link : subject_.links.list)
        {
            if (std::any_of(effect.results.begin(), effect.results.end(),
                            [&](const auto &result) { return result.first.overlaps(link.place); }))
                continue;
            const MaybeNumber before = read_register(link, before_),
                              after = read_register(link, cells_);
            if (!before || !after || *before == *after)
                continue;
            if (std::none_of(kept.begin(), kept.end(),
                             [&](const Place &place) { return place.overlaps(link.place); }))
            {
                is_changed_by_call_ = true;
                continue;
            }
            check_.refuted.emplace("a call keeps " + link.name, event());
            throw Done{"an assumption does not hold"};
        }
    }
    // Whether the instruction changes the place again after the call.
    bool is_written(uint32_t block, const Effect &effect, Place place) const
    {
        const Block &code = code_.blocks[block];
        const size_t end = mark_ < code.marks.size() ? code.marks[mark_].first : code.steps.size();
        for (size_t at = effect.step + 1; at < end; ++at)
            if (code.steps[at].op == Op::write &&
                place.overlaps(
                    {uint32_t(code.steps[at].value), code.steps[code.steps[at].of[0]].bits / 8u}))
                return true;
        return false;
    }

    // Tells the model a number that it can only name.
    void learn(Evaluation &evaluation, Term term, const Number &value)
    {
        if (evaluation.find(term))
            return;
        evaluation.give(term, value);
        switch (term->op)
        {
        case Op::join:
        {
            uint32_t from = 0;
            for (size_t at = term->of.size(); at-- != 0; from += term->of[at]->bits)
                learn(evaluation, term->of[at], extract(value, from, term->of[at]->bits));
            break;
        }
        case Op::zero_extend:
        case Op::sign_extend:
            learn(evaluation, term->of[0], extract(value, 0, term->of[0]->bits));
            break;
        case Op::bit_not:
            learn(evaluation, term->of[0], bit_not(value));
            break;
        // Both parts of "and" hold, and none of "or".
        case Op::bit_and:
        case Op::bit_or:
            if (term->bits == 1 && value.is_zero() == (term->op == Op::bit_or))
                for (Term operand : term->of)
                    learn(evaluation, operand, value);
            break;
        case Op::choose:
            if (const MaybeNumber condition = evaluation.find(term->of[0]))
                learn(evaluation, term->of[condition->is_zero() ? 2 : 1], value);
            break;
        case Op::named:
        {
            std::vector<Number> of;
            for (Term operand : term->of)
                if (const MaybeNumber number = evaluation.find(operand))
                    of.push_back(*number);
            if (of.size() == term->of.size())
                named_.emplace(key_of(subject_.model.terms.name_of(term), term->bits, of), value);
            break;
        }
        default:
            break;
        }
    }

    void add_stores(const ModelNode &node, Evaluation &evaluation)
    {
        // The last one comes first, because its bytes are those that were recorded.
        std::unordered_set<uint64_t> seen;
        for (auto effect = node.effects.rbegin(); effect != node.effects.rend(); ++effect)
        {
            if (effect->kind != Effect::Kind::store)
                continue;
            const MaybeNumber address = evaluation.find(effect->address);
            if (!address)
            {
                unknown_store_ = find_reason(evaluation, effect->address);
                continue;
            }
            const uint32_t size = effect->value->bits / 8u;
            const auto place = [&](uint32_t at)
            { return add(*address, Number(address->bits(), at)).low(); };
            const MaybeNumber value = evaluation.find(effect->value);
            const std::string reason = find_reason(evaluation, effect->value);
            if (!value)
            {
                uint8_t bytes[Number::most_bits / 8];
                bool is_known = true;
                for (uint32_t at = 0; at < size; ++at)
                {
                    const auto found = written_.find(place(at));
                    is_known = is_known && found != written_.end() && found->second &&
                               seen.count(place(at)) == 0;
                    bytes[at] = is_known ? *found->second : 0;
                }
                if (is_known)
                    learn(evaluation, effect->value, Number::from_bytes(bytes, size));
            }
            for (uint32_t at = 0; at < size; ++at)
                if (seen.insert(place(at)).second)
                    stored_[place(at)] = {
                        value ? std::optional(uint8_t(extract(*value, at * 8, 8).low()))
                              : std::nullopt,
                        reason};
        }
    }
    void compare_memory()
    {
        for (const auto &[address, byte] : written_)
        {
            const auto found = stored_.find(address);
            if (found == stored_.end())
            {
                if (!unknown_store_)
                    fail("memory", "write at " + to_text(address), "nothing");
                add_unknown("memory", *unknown_store_);
            }
            else if (!byte)
                add_unknown("memory", "a write whose bytes were not recorded");
            else if (!found->second.byte)
                add_unknown("memory", found->second.reason);
            else if (*byte != *found->second.byte)
                fail("memory", to_text(address) + ": " + to_text(Number(8, *byte)),
                     to_text(Number(8, *found->second.byte)));
            else
                ++check_.equal;
        }
        for (const auto &[address, stored] : stored_)
        {
            if (written_.count(address) != 0 || written_by_calls_.count(address) != 0)
                continue;
            // CMPXCHG writes the old value when it does not exchange. A recording can leave that
            // out, because memory does not change.
            if (const auto before = read_.find(address);
                stored.byte && before != read_.end() && before->second == stored.byte)
                continue;
            fail("memory", "nothing", "write at " + to_text(address));
        }
        written_.clear();
        written_by_calls_.clear();
        read_.clear();
        stored_.clear();
        unknown_store_.reset();
    }

    bool is_needed(uint32_t block, Place place) const
    {
        const auto begin = subject_.needed.after[block].begin();
        return std::find(begin + place.offset, begin + place.end(), true) != begin + place.end();
    }
    void compare_registers(uint32_t block, Evaluation &evaluation)
    {
        for (const Subject::End &end : subject_.list_ends(block))
        {
            const RegisterLink &link = subject_.links.list[end.link];
            const MaybeNumber whole = read_register(link, cells_);
            if (!whole)
                continue;
            const Number recorded =
                extract(*whole, (end.place.offset - link.place.offset) * 8, end.place.size * 8);
            const MaybeNumber value = evaluation.find(end.value);
            const std::string reason = find_reason(evaluation, end.value);
            if (!value)
                learn(evaluation, end.value, recorded);
            // The model goes on with the value from before the call. It can be in other registers,
            // too, but in none that anything needs.
            else if (*value != recorded && is_changed_by_call_ && !is_needed(block, end.place))
            {
                add_unknown("register " + link.name, "changed by a called function");
                continue;
            }
            compare("register " + link.name, recorded, value, reason);
        }
    }

    void compare_ways(uint32_t block, const ModelNode &node, Evaluation &evaluation)
    {
        size_t ways = 0;
        bool is_unknown = false;
        const auto add = [&](uint32_t way, Term condition)
        {
            const MaybeNumber holds = evaluation.find(condition);
            if (!holds && !is_unknown)
                add_unknown("way", find_reason(evaluation, condition));
            is_unknown |= !holds;
            if (!holds || holds->is_zero())
                return;
            // A model that is not complete can still have a way with such a proof.
            if (subject_.description.is_impossible({block, way}))
                fail("way", "another one", "impossible");
            ++ways;
            taken_.push_back({block, way});
        };
        for (const ModelEdge &edge : node.edges)
            add(edge.way, edge.condition);
        if (node.leave != ModelNode::Leave::no)
            add(Ways::Way::leaves, node.leave_condition);
        if (ways > 1 || (ways == 0 && !is_unknown && code_.blocks[block].end != Block::End::stop))
            fail("way", "one", std::to_string(ways));
        const auto refuse = [&](Term condition)
        {
            if (const MaybeNumber holds = evaluation.find(condition); holds && !holds->is_zero())
                fail("way", "another one", "impossible");
        };
        for (const ModelEdge &edge : node.impossible)
            refuse(edge.condition);
        if (node.leave == ModelNode::Leave::no && node.leave_condition)
            refuse(node.leave_condition);
    }

    Subject &subject_;
    const Code &code_;
    const RecordedRun &run_;
    FunctionCheck &check_;

    // The registers that the next instruction finds, and those that the last one found.
    Cells cells_, before_;
    // Whether a called function has changed a register that it should have kept, and that nothing
    // needs.
    bool is_changed_by_call_ = false;
    // The next instruction.
    size_t at_ = 0;
    // The node in which execution is, and the next instruction there.
    uint32_t block_ = 0;
    size_t mark_ = 0;
    bool is_begun_ = false;
    // After which call that changes memory the function is.
    size_t memory_ = 0;
    std::vector<std::shared_ptr<FoundMemory>> memories_;

    using Bytes = std::map<uint64_t, std::optional<uint8_t>>;
    struct Stored
    {
        std::optional<uint8_t> byte;
        // Why it is not known.
        std::string reason;
    };
    // Since the last comparison: what was recorded, and what the model has stored.
    Bytes read_, written_, written_by_calls_;
    std::map<uint64_t, Stored> stored_;
    // Why nobody knows where the model has stored something, if there is that.
    std::optional<std::string> unknown_store_;
    // Why nobody knows where the function goes on, or nothing.
    std::string unknown_target_;
    // By the name of a variable, why nobody knows its value. It can be empty.
    std::unordered_map<std::string, std::string> reasons_;
    // Until the next instruction shows that they are right.
    std::vector<Ways::Way> taken_;
    // The results of operations that only have a name, by it and the operands.
    std::map<std::string, Number> named_;
};

void follow(Subject &subject, const RecordedRun &run, const trace::Store &store, size_t most_nodes,
            FunctionCheck &check)
{
    ++check.followed;
    RunFollower follower(subject, run, store, check);
    ModelMachine machine(subject.model, follower, follower.first_memory(), subject.preparation);
    const RegisterFile start =
        read_registers(subject.links, run.start, subject.code.register_bytes);
    for (const Register *each : list_large_registers(subject.code))
        machine.set_input(subject.model.terms.name_of(subject.model.inputs.read(each->place)),
                          each->place.size * 8, start.read(each->place));
    try
    {
        follower.finish(machine.run(most_nodes));
    }
    catch (const RunFollower::Done &done)
    {
        ++check.ends[done.why];
    }
}

// Follows only calls with the values that somebody has given to inputs, and counts them.
void follow_fixed(Subject &subject, const RecordedCalls &calls, size_t function,
                  const FunctionCheckOptions &options, FunctionCheck &check)
{
    const std::vector<uint64_t> &all = calls.list(function);
    const size_t count = std::min(all.size(), options.most_tried_calls);
    check.has_all_calls = count == all.size();
    for (size_t at = 0; at < count; ++at)
    {
        options.deadline.check();
        const uint64_t event = all[at * all.size() / count];
        // Mostly the registers tell it, and the first instruction is enough for these.
        std::optional<bool> is_same =
            had_fixed_values(subject, calls.read(function, event, 1), calls.store());
        if (is_same != false && check.followed < options.most_calls + options.most_more_calls)
        {
            const RecordedRun run = calls.read(function, event, options.most_instructions);
            is_same = had_fixed_values(subject, run, calls.store());
            if (is_same == true && !run.instructions.empty())
                follow(subject, run, calls.store(), options.most_nodes, check);
        }
        if (is_same != true)
            ++(is_same ? check.calls_with_others : check.calls_without_values);
        else if (check.calls++ == 0)
            check.first = event;
    }
}
} // namespace

FunctionCheck check_function(const Description &description, const RecordedCalls &calls,
                             size_t function, const FunctionCheckOptions &options)
{
    FunctionCheck check;
    const std::vector<uint64_t> &all = calls.list(function);
    if (all.empty())
        return check;
    Subject subject(description, calls.store().recording().config().architecture, options.results);
    if (!description.code->fixed.empty())
    {
        follow_fixed(subject, calls, function, options, check);
        return check;
    }
    check.calls = all.size();
    check.first = all.front();
    std::set<uint64_t> known;
    std::set<RecordedStep> seen;
    const auto follow_call = [&](uint64_t event)
    {
        if (!known.insert(event).second)
            return;
        options.deadline.check();
        const RecordedRun run = calls.read(function, event, options.most_instructions);
        if (!run.instructions.empty())
            follow(subject, run, calls.store(), options.most_nodes, check);
        for (size_t at = 0; options.ways && at < run.instructions.size(); ++at)
        {
            const std::optional<uint64_t> next =
                at + 1 < run.instructions.size() ? std::optional(run.instructions[at + 1].address)
                                                 : std::nullopt;
            // What comes after the last one is outside of the function.
            if (next || run.end == RecordedRun::End::left)
                seen.insert({run.instructions[at].address, next.value_or(RecordedStep::elsewhere)});
        }
    };
    const size_t count = std::min(all.size(), options.most_calls);
    for (size_t at = 0; at < count; ++at)
        follow_call(all[at * all.size() / count]);
    if (!options.ways)
        return check;
    // The function does not have all addresses to which it goes.
    std::set<uint64_t> own;
    for (const Block &block : description.code->blocks)
        for (const Mark &mark : block.marks)
            own.insert(mark.address);
    const auto is_seen = [&](const RecordedStep &step)
    {
        return seen.count(
                   {step.from, own.count(step.to) != 0 ? step.to : RecordedStep::elsewhere}) != 0;
    };
    for (const auto &[step, found] : options.ways->steps)
    {
        if (is_seen(step))
            continue;
        if (known.size() < count + options.most_more_calls)
            if (const std::optional<uint64_t> call = calls.find(function, found.first))
                follow_call(*call);
        check.left_out += !is_seen(step);
    }
    return check;
}
} // namespace chernobog::symbolic

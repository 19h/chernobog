// Models of whole functions against recordings: the right ones agree with every recorded call, and
// most of those that are made from changed code do not. The functions are those of
// tests/fixtures/trace/pair.c. The arguments are the directories with the functions and with the
// recordings.
#include "symbolic/explore/graph.hpp"
#include "symbolic/recordings/function_check.hpp"
#include "symbolic/recordings/labels.hpp"
#include "symbolic/recordings/translation_check.hpp"
#include "symbolic_pair.hpp"

#include <set>

using namespace symbolic_tests;

namespace
{
const std::vector<std::string> names = {"start",   "add",     "mix",    "measure",
                                        "process", "inspect", "report", "run"};

class Comparison
{
  public:
    Comparison(const std::vector<Code> &functions, const std::vector<PairRecording> &recordings)
        : recordings_(recordings)
    {
        std::vector<const Code *> all;
        for (const Code &function : functions)
            all.push_back(&function);
        for (const PairRecording &each : recordings)
            calls_.push_back(std::make_unique<RecordedCalls>(*each.store, *each.mapping, all));
    }

    // Of a function that was made from the one at this place, one for each recording.
    std::vector<FunctionCheck> run(const Code &code, size_t function) const
    {
        const Description description = describe(code);
        std::vector<FunctionCheck> checks;
        for (const auto &each : calls_)
            checks.push_back(check_function(description, *each, function));
        return checks;
    }
    FunctionCheck run(const Description &description, size_t recording, size_t function,
                      const FunctionCheckOptions &options) const
    {
        return check_function(description, *calls_[recording], function, options);
    }
    // Of an instruction of a function.
    std::optional<uint64_t> find_address(size_t recording, size_t function, uint64_t event) const
    {
        const RecordedCalls &calls = *calls_[recording];
        const std::optional<uint64_t> call = calls.find(function, event);
        if (!call)
            return std::nullopt;
        const RecordedRun run = calls.read(function, *call, 4000);
        for (const RecordedRun::Instruction &each : run.instructions)
            if (each.event == event)
                return each.address;
        return std::nullopt;
    }
    // The blocks of a function that were executed in any recording.
    std::set<uint32_t> list_executed(const Code &code, size_t function) const
    {
        const Description description = describe(code);
        std::set<uint32_t> blocks;
        for (const auto &each : calls_)
            for (const auto &[block, seen] : check_function(description, *each, function).blocks)
                if (description.origins[block] != Split::none)
                    blocks.insert(description.origins[block]);
        return blocks;
    }

    // Whether an instruction alone has another result than in a recording.
    bool has_wrong_instruction(const Code &code) const
    {
        for (const PairRecording &each : recordings_)
            for (const InstructionCheck &instruction :
                 check_translation({code}, *each.store, *each.mapping).instructions)
                if (instruction.wrong != 0)
                    return true;
        return false;
    }

  private:
    const std::vector<PairRecording> &recordings_;
    std::vector<std::unique_ptr<RecordedCalls>> calls_;
};

std::string describe_problem(const std::vector<FunctionCheck> &checks)
{
    for (const FunctionCheck &each : checks)
    {
        for (const FunctionProblem &problem : each.problems)
            return problem.place + ": " + problem.recorded + ", not " + problem.calculated +
                   ", after event " + std::to_string(problem.event);
        for (const auto &[what, event] : each.refuted)
            return what + " does not hold at event " + std::to_string(event);
        // The recordings have everything that the functions read.
        for (const auto &[what, seen] : each.unknown)
            if (what.second == FunctionCheck::unseen_memory)
                return what.first + " needs " + what.second + ", after event " +
                       std::to_string(seen.first);
    }
    return "";
}

// How often each function was called, by the recording.
using Calls = std::map<std::string, std::vector<uint64_t>>;

// Every call is followed as far as it was recorded, and only what the kernel says is not known.
void test_right_models(const std::vector<Code> &functions, const Comparison &comparison,
                       const Calls &calls)
{
    // `run` ends the program, and `start` calls it.
    const std::map<std::string, std::string> ends = {
        {"start", name_of(RecordedRun::End::called)},
        {"run", name_of(RecordedRun::End::interrupted)}};
    for (size_t at = 0; at < functions.size(); ++at)
    {
        const std::vector<FunctionCheck> checks = comparison.run(functions[at], at);
        check(describe_problem(checks).empty(), names[at] + ": " + describe_problem(checks));
        for (size_t recording = 0; recording < checks.size(); ++recording)
        {
            const FunctionCheck &found = checks[recording];
            const std::string name = names[at] + ", recording " + std::to_string(recording);
            const uint64_t expected = calls.at(names[at])[recording];
            check(found.calls == expected && found.followed == expected,
                  name + " has " + std::to_string(found.calls) + " calls");
            if (expected == 0)
                continue;
            const auto end = ends.find(names[at]);
            check(found.ends ==
                      std::map<std::string, uint64_t>{
                          {end == ends.end() ? "complete" : end->second, expected}},
                  name + " has another end");
            std::printf("%-22s %llu calls, %llu instructions, %llu equal values\n", name.c_str(),
                        static_cast<unsigned long long>(found.calls),
                        static_cast<unsigned long long>(found.instructions),
                        static_cast<unsigned long long>(found.equal));
            check(found.equal >= 20 * expected, name + " has too few values");
            uint64_t unknown = 0;
            for (const auto &[what, seen] : found.unknown)
                if (what == std::pair<std::string, std::string>("register rax", "sys_write.result"))
                    unknown += seen.count;
                else
                    check(false, name + ": " + what.first + " is unknown: " + what.second);
            check(unknown == (names[at] == "report" ? expected : 0),
                  name + " has unknown results of the kernel");
        }
    }
}

// Two recordings of the same run. One of them lacks the functions that `process` and `inspect`
// call, and everything to which `inspect` and `report` return. The others are still followed
// from their start to their end, through the same blocks.
void test_left_out(const std::vector<Code> &functions, const std::filesystem::path &directory)
{
    const std::vector<PairRecording> recordings =
        open_recordings(directory, {"pair-part.rxt", "pair-b.rxt"});
    const Comparison comparison(functions, recordings);
    const Calls calls = {{"start", {0, 1}},   {"add", {0, 4}},     {"mix", {4, 4}},
                         {"measure", {0, 4}}, {"process", {3, 3}}, {"inspect", {4, 4}},
                         {"report", {4, 4}},  {"run", {0, 1}}};
    test_right_models(functions, comparison, calls);
    for (size_t at = 0; at < functions.size(); ++at)
    {
        const std::vector<FunctionCheck> checks = comparison.run(functions[at], at);
        if (checks[0].calls == 0)
            continue;
        const auto count = [](const FunctionCheck &check)
        {
            std::map<uint32_t, uint64_t> counts;
            for (const auto &[block, seen] : check.blocks)
                counts[block] = seen.count;
            return counts;
        };
        check(checks[0].instructions == checks[1].instructions &&
                  count(checks[0]) == count(checks[1]),
              names[at] + " takes other ways when calls are left out");
    }
}

// Nobody knows any condition anymore, because an operation calculates it that has only a name.
// The next recorded instruction then tells which way it was, and every call is still followed
// through the same blocks.
void test_unknown_conditions(const std::vector<Code> &functions, const Comparison &comparison)
{
    size_t changed_conditions = 0;
    uint64_t unknown_ways = 0;
    for (size_t at = 0; at < functions.size(); ++at)
    {
        Code changed = functions[at];
        for (Block &block : changed.blocks)
        {
            if (block.end != Block::End::branch)
                continue;
            Step &condition = block.steps[block.value];
            Named operation{"mystery", {}};
            for (const uint32_t operand : condition.of)
                if (operand != Step::none)
                    operation.of.push_back(operand);
            // Without operands, the result can be another one each time.
            condition = {operation.of.empty() ? Op::outside : Op::named, 1};
            condition.value = changed.names.size();
            changed.names.push_back(std::move(operation));
            ++changed_conditions;
        }
        check_code(changed);
        const std::vector<FunctionCheck> expected = comparison.run(functions[at], at),
                                         checks = comparison.run(changed, at);
        check(describe_problem(checks).empty(), names[at] + ": " + describe_problem(checks));
        for (size_t recording = 0; recording < checks.size(); ++recording)
        {
            const std::string name = names[at] + ", recording " + std::to_string(recording);
            check(checks[recording].ends == expected[recording].ends &&
                      checks[recording].instructions == expected[recording].instructions,
                  name + " ends elsewhere without conditions");
            for (const auto &[what, seen] : checks[recording].unknown)
            {
                check(what.second == "mystery" || what.second == "sys_write.result",
                      name + ": " + what.first + " is unknown: " + what.second);
                unknown_ways += what.first == "way" ? seen.count : 0;
            }
        }
    }
    std::printf("%zu conditions without a value, which were needed %llu times\n",
                changed_conditions, static_cast<unsigned long long>(unknown_ways));
    check(changed_conditions >= 10 && unknown_ways >= 40, "too few conditions are unknown");
}

// A call that changes a register without saying so refutes an assumption.
void test_kept_registers(const std::vector<Code> &functions, const Comparison &comparison)
{
    size_t refuted = 0;
    for (size_t at = 0; at < functions.size(); ++at)
    {
        Code changed = functions[at];
        for (Call &call : changed.calls)
            if (call.kind == Call::Kind::function)
                call.spoiled.clear();
        for (const FunctionCheck &each : comparison.run(changed, at))
            for (const auto &[what, event] : each.refuted)
                refuted += what.rfind("a call keeps ", 0) == 0;
    }
    // `start` only calls a function that never comes back.
    check(refuted >= 4, std::to_string(refuted) + " calls change registers");
}

// A store that the function does not have, on top of the stack.
void test_additional_stores(const std::vector<Code> &functions, const Comparison &comparison)
{
    for (size_t at = 0; at < functions.size(); ++at)
    {
        Code changed = functions[at];
        for (Block &block : changed.blocks)
        {
            if (block.marks.empty())
                continue;
            const uint32_t pointer = uint32_t(block.steps.size());
            Step read{Op::read, 64}, store{Op::store, 0, {pointer, pointer, Step::none}};
            read.value = changed.stack_pointer;
            block.steps.push_back(read);
            block.steps.push_back(store);
        }
        check_code(changed);
        const std::string problem = describe_problem(comparison.run(changed, at));
        // The only block of `start` ends with a call that never comes back. In `inspect`, the store
        // replaces a recorded one.
        check(names[at] == "start" ? problem.empty() : problem.rfind("memory: ", 0) == 0,
              names[at] + " stores more than recorded: " + problem);
    }
}

// What addresses alone tell about the ways is the same as what following every call tells.
void test_recorded_ways(const std::vector<Code> &functions, const Comparison &comparison,
                        const std::vector<PairRecording> &recordings)
{
    size_t exact = 0, uncertain = 0, refuted = 0, first_calls = 0, more_calls = 0;
    for (size_t at = 0; at < functions.size(); ++at)
    {
        const Description description = describe(functions[at]);
        for (size_t recording = 0; recording < recordings.size(); ++recording)
        {
            const trace::Store &store = *recordings[recording].store;
            const trace::Mapping &mapping = *recordings[recording].mapping;
            const std::string name = names[at] + ", recording " + std::to_string(recording);
            const RecordedWays ways = count_ways(description, store, mapping);
            check(ways.refuted.empty(), name + " takes a way that the code does not have");
            FunctionCheckOptions options;
            options.most_calls = 1000;
            const FunctionCheck all = comparison.run(description, recording, at, options);
            for (const auto &[way, seen] : all.ways)
            {
                const auto found = ways.ways.find(way);
                const std::string place = name + ": way " + std::to_string(way.way) +
                                          " out of block " + std::to_string(way.node);
                if (found != ways.ways.end())
                {
                    ++exact;
                    check(found->second.count == seen.count,
                          place + " was taken " + std::to_string(seen.count) + " times, and not " +
                              std::to_string(found->second.count) + " times");
                    // After a call, and at the start, it is the first instruction of the next
                    // block.
                    const auto find = [&](uint64_t event)
                    { return comparison.find_address(recording, at, event).value(); };
                    const uint64_t last = find(seen.first);
                    const bool is_after =
                        way.node == 0 ||
                        std::none_of(ways.steps.begin(), ways.steps.end(),
                                     [&](const auto &step) { return step.first.from == last; });
                    const std::vector<Block> &blocks = description.code->blocks;
                    check(is_after ? found->second.first >= seen.first &&
                                         find(found->second.first) ==
                                             blocks[blocks[way.node].targets.at(way.way).block]
                                                 .marks.front()
                                                 .address
                                   : found->second.first == seen.first,
                          place + " was taken first after event " + std::to_string(seen.first) +
                              ", and not " + std::to_string(found->second.first));
                }
                else
                {
                    ++uncertain;
                    // What comes after a call tells nothing about the block before it.
                    const Block &block = description.code->blocks[way.node];
                    check(ways.uncertain.count(way) != 0 || block.targets.size() < 2,
                          place + " is not in the recording");
                }
            }
            for (const auto &[way, seen] : ways.ways)
                check(all.ways.count(way) != 0, name + ": nobody takes way " +
                                                    std::to_string(way.way) + " out of block " +
                                                    std::to_string(way.node));
            // Without one of the ways that it has, a recording refutes the code.
            for (const auto &[way, seen] : ways.ways)
            {
                if (way.way == Ways::Way::leaves)
                    continue;
                Code changed = *description.code;
                changed.blocks[way.node].targets[way.way].is_impossible = true;
                Description wrong;
                wrong.code = std::make_unique<const Code>(std::move(changed));
                wrong.origins = description.origins;
                const RecordedWays others = count_ways(wrong, store, mapping);
                const bool is_refuted = !others.refuted.empty();
                refuted += is_refuted;
                // Nobody sees it only when another way leads to the same block after a call.
                const uint32_t next = description.code->blocks[way.node].targets[way.way].block;
                size_t count = 0;
                for (const Block &block : description.code->blocks)
                    count += size_t(std::count_if(
                        block.targets.begin(), block.targets.end(), [&](const Block::Target &target)
                        { return target.block == next && !target.is_impossible; }));
                check(is_refuted || count > 1,
                      name + ": a recorded way is called impossible, and nobody sees it");
            }
            if (all.calls < 2)
                continue;
            // One call does not show everything. Then those come that do.
            options.most_calls = 1;
            options.most_more_calls = 0;
            options.ways = &ways;
            const FunctionCheck one = comparison.run(description, recording, at, options);
            options.most_more_calls = 64;
            const FunctionCheck more = comparison.run(description, recording, at, options);
            check(one.followed == 1 && more.left_out == 0 && more.followed <= all.followed,
                  name + ": " + std::to_string(more.left_out) + " steps are in no followed call");
            check((more.followed > 1) == (one.left_out != 0),
                  name + " follows other calls than those that are needed");
            first_calls += one.followed;
            more_calls += more.followed - one.followed;
        }
    }
    std::printf("%zu ways counted exactly, %zu not, %zu refuted, %zu more calls after %zu\n", exact,
                uncertain, refuted, more_calls, first_calls);
    check(exact >= 90 && refuted >= 75 && more_calls >= 3, "too few ways are compared");
}

// Labels from one recording, both, and none. What one recording has and the other one lacks is
// possible, so nobody calls it impossible, and most of it has an input.
void test_labels(const std::vector<Code> &functions, const Comparison &comparison,
                 const std::vector<PairRecording> &recordings)
{
    std::map<Label, size_t> numbers;
    // Blocks with ways of different labels to them.
    size_t predicted = 0, missed = 0, different = 0, impossible = 0, refuted = 0;
    for (size_t at = 0; at < functions.size(); ++at)
    {
        Description description = describe(functions[at]);
        WitnessOptions search;
        // The steps are limited, so that every run finds the same.
        search.most = std::chrono::minutes(10);
        std::vector<RecordedWays> ways;
        std::vector<FunctionCheck> checks;
        for (size_t recording = 0; recording < recordings.size(); ++recording)
        {
            ways.push_back(count_ways(description, *recordings[recording].store,
                                      *recordings[recording].mapping));
            FunctionCheckOptions options;
            options.most_calls = 1000;
            checks.push_back(comparison.run(description, recording, at, options));
        }
        const auto label = [&](const std::vector<size_t> &wanted)
        {
            std::vector<Evidence> evidence;
            for (size_t recording : wanted)
                evidence.push_back({&ways[recording], &checks[recording]});
            return label_ways(description, evidence, search);
        };
        const Labels none = label({}), first = label({0}), both = label({0, 1});
        check(none.ways.size() == both.ways.size() && first.ways.size() == both.ways.size(),
              names[at] + " has ways without a label");
        for (const auto &each_way : both.ways)
        {
            const Ways::Way &way = each_way.first;
            const LabelledWay &entry = each_way.second;
            const std::string place = names[at] + ": way " + std::to_string(way.way) +
                                      " out of block " + std::to_string(way.node);
            ++numbers[entry.label];
            uint64_t count = 0;
            for (const FunctionCheck &each : checks)
                if (const auto found = each.ways.find(way); found != each.ways.end())
                    count += found->second.count;
            check(entry.count == count && (entry.label == Label::recorded) == (count != 0),
                  place + " is " + name_of(entry.label) + " " + std::to_string(entry.count) +
                      " times, and not " + std::to_string(count));
            if (entry.label == Label::recorded)
            {
                const auto &seen = ways[entry.recording].ways;
                check(seen.count(way) != 0 && seen.at(way).first == entry.event && entry.is_exact,
                      place + " has another event");
                // Somebody took it, so it is possible.
                const LabelledWay &alone = none.ways.at(way);
                check(alone.label == Label::proved || alone.label == Label::unknown,
                      place + " is recorded without a recording");
                ++(alone.label == Label::proved ? predicted : missed);
            }
            for (const Labels *labels : {&none, &first, &both})
            {
                const LabelledWay &each = labels->ways.at(way);
                const bool is_taken =
                    each.witness &&
                    std::any_of(each.witness->ways.begin(), each.witness->ways.end(),
                                [&](const Ways::Way &taken)
                                { return taken.node == way.node && taken.way == way.way; });
                check((each.label == Label::proved) == is_taken, place + " has no input");
            }
        }
        const bool is_called = checks[0].calls + checks[1].calls != 0;
        check(both.nodes.at(0) == (is_called ? Label::recorded : Label::proved) &&
                  none.nodes.at(0) == Label::proved,
              names[at] + " begins with another label");
        for (uint32_t node = 0; node < both.nodes.size(); ++node)
        {
            const bool is_executed =
                std::any_of(checks.begin(), checks.end(), [&](const FunctionCheck &each)
                            { return each.blocks.count(node) != 0; });
            check(!is_executed || both.nodes[node] == Label::recorded,
                  names[at] + ": block " + std::to_string(node) + " was executed, and is " +
                      name_of(both.nodes[node]));
            // It has the best label of the ways to it.
            std::vector<Ways::Way> to;
            for (const auto &[way, entry] : both.ways)
                if (way.way != Ways::Way::leaves &&
                    description.code->blocks[way.node].targets[way.way].block == node)
                    to.push_back(way);
            for (size_t gone = 0; node != 0 && to.size() > 1 && gone < to.size(); ++gone)
            {
                // As if the recording did not have one of them.
                RecordedWays fewer_ways = ways[0];
                FunctionCheck fewer = checks[0];
                fewer_ways.ways.erase(to[gone]);
                fewer.ways.erase(to[gone]);
                const Labels labels = label_ways(description, {{&fewer_ways, &fewer}}, search);
                std::set<Label> found;
                for (const Ways::Way &way : to)
                    found.insert(labels.ways.at(way).label);
                check(labels.nodes[node] == *found.begin(), names[at] + ": block " +
                                                                std::to_string(node) + " is " +
                                                                name_of(labels.nodes[node]));
                different += found.size() > 1;
            }
        }
        // As if there had been no time to leave a way out after its proof.
        for (const auto &each_way : both.ways)
        {
            const Ways::Way &way = each_way.first;
            const std::string place = names[at] + ": way " + std::to_string(way.way) +
                                      " out of block " + std::to_string(way.node);
            const std::map<Ways::Way, Answer> answers = description.answers;
            description.answers[way] = Answer::impossible;
            const LabelledWay entry = label({0, 1}).ways.at(way);
            if (each_way.second.label != Label::recorded)
            {
                check(entry.label == Label::impossible && !entry.witness,
                      place + " is " + name_of(entry.label) + " and impossible");
                ++impossible;
            }
            else
            {
                // The recording refutes the proof.
                check(entry.label == Label::recorded, place + " is not recorded anymore");
                if (checks[0].ways.count(way) != 0)
                {
                    FunctionCheckOptions options;
                    options.most_calls = 1000;
                    const FunctionCheck check_again = comparison.run(description, 0, at, options);
                    check(checks[0].wrong == 0 && check_again.wrong != 0,
                          place + " is impossible, but nobody notices that it was taken");
                    ++refuted;
                }
            }
            description.answers = answers;
        }
    }
    std::printf("%zu ways are recorded, %zu proved and %zu unknown; %zu of %zu recorded ones have "
                "an input without the recordings\n",
                numbers[Label::recorded], numbers[Label::proved], numbers[Label::unknown],
                predicted, predicted + missed);
    check(numbers[Label::recorded] >= 30 && numbers[Label::proved] >= 5 &&
              numbers[Label::unknown] == 0 && missed == 0,
          "too many ways are unknown");
    check(different != 0, "no block has ways of different labels");
    check(impossible != 0 && refuted >= 10, "too few ways are called impossible");
}

// The steps of a block that something uses. Nothing uses most flags.
std::vector<bool> find_used_steps(const Code &code, uint32_t number,
                                  const std::vector<std::vector<bool>> &live_at_start)
{
    const Block &block = code.blocks[number];
    std::vector<bool> live(code.register_bytes);
    if (block.end == Block::End::stop || block.end == Block::End::computed)
    {
        live.assign(live.size(), true);
        for (const Register &each : code.registers)
            if (each.is_temporary)
                std::fill_n(live.begin() + each.place.offset, each.place.size, false);
    }
    for (const Block::Target &target : block.targets)
        for (size_t at = 0; at < live.size(); ++at)
            live[at] = live[at] || live_at_start[target.block][at];
    std::vector<bool> used(block.steps.size());
    const auto use = [&](uint32_t step)
    {
        if (step != Step::none)
            used[step] = true;
    };
    use(block.value);
    for (size_t at = block.steps.size(); at-- != 0;)
    {
        const Step &step = block.steps[at];
        if (step.op == Op::store)
            used[at] = true;
        else if (step.op == Op::write)
        {
            const auto first = live.begin() + ptrdiff_t(step.value);
            const auto last = first + block.steps[step.of[0]].bits / 8;
            used[at] = std::find(first, last, true) != last;
            std::fill(first, last, false);
        }
        else if (step.op == Op::call)
        {
            used[at] = true;
            const Call &call = code.calls[size_t(step.value)];
            for (const std::vector<Place> &places : {call.results, call.spoiled})
                for (const Place &place : places)
                    std::fill_n(live.begin() + place.offset, place.size, false);
            use(call.target);
            // Nothing in a recording tells which registers are arguments.
            for (const Call::Argument &argument : call.arguments)
                if (argument.value != Step::none && block.steps[argument.value].op != Op::read)
                    use(argument.value);
        }
        if (!used[at])
            continue;
        if (step.op == Op::read)
            std::fill_n(live.begin() + ptrdiff_t(step.value), step.bits / 8, true);
        std::for_each(step.of.begin(), step.of.end(), use);
    }
    return used;
}

// Changes one step after the other. What nobody notices is a value that is the same for the
// recorded inputs, such as an overflow that never happens.
void test_mistakes(const std::vector<Code> &functions, const Comparison &comparison,
                   bool show_missed)
{
    size_t made = 0, found = 0;
    for (size_t function = 0; function < functions.size(); ++function)
    {
        const Code &right = functions[function];
        const size_t made_before = made, found_before = found;
        const std::set<uint32_t> executed = comparison.list_executed(right, function);
        const std::vector<std::vector<bool>> live = find_live_bytes(right);
        for (const uint32_t block : executed)
        {
            const std::vector<bool> used = find_used_steps(right, block, live);
            for (size_t at = 0; at < used.size(); ++at)
            {
                const std::optional<Step> other = make_mistake(right.blocks[block].steps[at]);
                if (!other || !used[at])
                    continue;
                Code changed = right;
                changed.blocks[block].steps[at] = *other;
                check_code(changed);
                ++made;
                const bool is_found = !describe_problem(comparison.run(changed, function)).empty();
                found += is_found;
                if (!is_found && show_missed)
                    std::printf(
                        "not found: %s, block %u, step %zu, %s%s\n", names[function].c_str(), block,
                        at, name_of(right.blocks[block].steps[at].op),
                        comparison.has_wrong_instruction(changed) ? ", but one instruction is wrong"
                                                                  : "");
            }
        }
        std::printf("  %-8s %4zu of %4zu\n", names[function].c_str(), found - found_before,
                    made - made_before);
    }
    std::printf("%zu of %zu mistakes were found\n", found, made);
    check(made >= 585 && found >= 430, "too few mistakes were found");
}
} // namespace

int main(int count, char **arguments)
{
    const bool show_missed = count == 4 && std::string(arguments[3]) == "--missed";
    if (count != 3 && !show_missed)
        return 2;
    const std::vector<Code> functions = read_functions(arguments[1]);
    const std::vector<PairRecording> recordings = open_recordings(arguments[2]);
    const Comparison comparison(functions, recordings);
    // The arguments are "first text", "abc" and "", and "another text", "abc", "de" and "fgh".
    // `process` gets texts with 1 to 10 characters, and calls `add` for those with an odd code,
    // and `mix` for the others.
    const Calls calls = {{"start", {1, 1}},   {"add", {5, 4}},     {"mix", {8, 4}},
                         {"measure", {3, 4}}, {"process", {2, 3}}, {"inspect", {3, 4}},
                         {"report", {3, 4}},  {"run", {1, 1}}};
    test_right_models(functions, comparison, calls);
    test_left_out(functions, arguments[2]);
    test_unknown_conditions(functions, comparison);
    test_kept_registers(functions, comparison);
    test_additional_stores(functions, comparison);
    test_recorded_ways(functions, comparison, recordings);
    test_labels(functions, comparison, recordings);
    test_mistakes(functions, comparison, show_missed);
    if (failures == 0)
        std::puts("symbolic functions: all checks passed");
    return failures != 0;
}

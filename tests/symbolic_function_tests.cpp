// Models of whole functions against recordings: the right ones agree with every recorded call, and
// most of those that are made from changed code do not. The functions are those of
// tests/fixtures/trace/pair.c. The arguments are the directories with the functions and with the
// recordings.
#include "symbolic/code/builder.hpp"
#include "symbolic/explore/graph.hpp"
#include "symbolic/print/assumed.hpp"
#include "symbolic/recordings/function_check.hpp"
#include "symbolic/recordings/labels.hpp"
#include "symbolic/recordings/translation_check.hpp"
#include "symbolic/recordings/view_labels.hpp"
#include "symbolic_pair.hpp"

#include <array>
#include <set>
#include <utility>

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

    const std::vector<PairRecording> &recordings() const { return recordings_; }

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

// The program ran at other addresses than those of the database. That changes nothing.
void test_moved(const std::vector<Code> &functions, const Comparison &comparison,
                const Calls &calls, const std::filesystem::path &directory)
{
    const std::vector<Code> moved = move_functions(functions);
    const std::vector<PairRecording> recordings = open_moved_recordings(directory);
    const Comparison other(moved, recordings);
    test_right_models(moved, other, calls);
    for (size_t at = 0; at < functions.size(); ++at)
    {
        const std::vector<FunctionCheck> expected = comparison.run(functions[at], at),
                                         found = other.run(moved[at], at);
        for (size_t recording = 0; recording < expected.size(); ++recording)
            check(found[recording].equal == expected[recording].equal &&
                      found[recording].instructions == expected[recording].instructions,
                  names[at] + " has other values when it was moved");
        const std::vector<PairRecording> &originals = comparison.recordings();
        const Description before = describe(functions[at]), after = describe(moved[at]);
        for (size_t recording = 0; recording < recordings.size(); ++recording)
        {
            const auto count =
                [&](const Description &description, const std::vector<PairRecording> &all)
            {
                std::map<std::pair<uint32_t, uint32_t>, uint64_t> counts;
                for (const auto &[way, seen] :
                     count_ways(description, *all[recording].store, *all[recording].mapping).ways)
                    counts[{way.node, way.way}] = seen.count;
                return counts;
            };
            check(count(before, originals) == count(after, recordings),
                  names[at] + " has other recorded ways when it was moved");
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

// A call that changes a register without saying so refutes an assumption, when something needs
// the register afterwards. Otherwise the register is not compared.
void test_kept_registers(const std::vector<Code> &functions, const Comparison &comparison)
{
    const std::string start = "a call keeps ";
    // Without results, and when somebody wants all registers.
    size_t refuted[2] = {}, unused[2] = {};
    for (size_t at = 0; at < functions.size(); ++at)
    {
        Code changed = functions[at];
        for (Call &call : changed.calls)
            if (call.kind == Call::Kind::function)
                call.spoiled.clear();
        const Description description = describe(changed);
        for (const size_t has_results : {0, 1})
        {
            FunctionCheckOptions options;
            for (const Register &each : changed.registers)
                if (has_results != 0 && !each.is_temporary)
                    options.results.push_back(each.place);
            std::set<std::string> kept;
            for (const std::vector<Place> &places :
                 find_needed_registers(changed, options.results).kept)
                for (const Place &place : places)
                    kept.insert(changed.name_of(place));
            for (const size_t recording : {0, 1})
            {
                const FunctionCheck found = comparison.run(description, recording, at, options);
                check(found.wrong == 0, names[at] + " contradicts a recording, because a called "
                                                    "function changes registers");
                for (const auto &[what, event] : found.refuted)
                {
                    const bool is_kept =
                        what.rfind(start, 0) == 0 && kept.count(what.substr(start.size())) != 0;
                    check(is_kept, names[at] + " does not need that " + what);
                    refuted[has_results] += is_kept;
                }
                for (const auto &[what, seen] : found.unknown)
                    unused[has_results] += what.second == "changed by a called function";
            }
        }
    }
    // `start` only calls a function that never comes back.
    for (const size_t has_results : {0, 1})
        std::printf("%zu calls change registers that are needed, and %zu registers are not known, "
                    "%s results\n",
                    refuted[has_results], unused[has_results],
                    has_results != 0 ? "with" : "without");
    check(refuted[0] >= 2 && unused[0] >= 4 && refuted[1] > refuted[0] && unused[1] == 0,
          "other registers are needed");
}

// A function gives a register another value than in the recording, after a called function has
// changed it. Somebody wants it as a result, so the recording contradicts that.
void test_written_registers(const std::vector<Code> &functions, const Comparison &comparison)
{
    const std::string start = "register ";
    size_t wrong = 0;
    for (size_t at = 0; at < functions.size(); ++at)
    {
        Code changed = functions[at];
        for (Call &call : changed.calls)
            if (call.kind == Call::Kind::function)
                call.spoiled.clear();
        std::set<std::string> unused;
        for (const FunctionCheck &each : comparison.run(changed, at))
            for (const auto &[what, seen] : each.unknown)
                if (what.second == "changed by a called function")
                    unused.insert(what.first.substr(start.size()));
        for (const Register &each : changed.registers)
        {
            if (unused.count(changed.name_of(each.place)) == 0)
                continue;
            Code written = changed;
            for (Block &block : written.blocks)
                if (block.end == Block::End::computed && !block.has_all_targets)
                {
                    Builder b(written, block);
                    b.write(each.place.offset, b.number(each.place.size * 8, 0x5a));
                }
            check_code(written);
            FunctionCheckOptions options;
            options.results = {each.place};
            const Description description = describe(written);
            for (const size_t recording : {0, 1})
            {
                const FunctionCheck found = comparison.run(description, recording, at, options);
                check(found.calls == 0 || (found.wrong != 0 && found.refuted.empty()),
                      names[at] + " has another value in " + each.name);
                wrong += found.wrong != 0;
            }
        }
    }
    check(wrong >= 4, "too few registers get another value");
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

// The code has an instruction a second time, in a block of its own. What was recorded then belongs
// to the first place, so that one still has the same ways, and nothing contradicts the code.
void test_repeated_instructions(const std::vector<Code> &functions,
                                const std::vector<PairRecording> &recordings)
{
    size_t compared = 0;
    for (size_t at = 0; at < functions.size(); ++at)
    {
        const Description description = describe(functions[at]);
        const auto count = [&](const Code &code)
        {
            Description other;
            other.code = std::make_unique<const Code>(code);
            other.origins = description.origins;
            other.origins.resize(code.blocks.size(), 0);
            std::map<std::pair<uint32_t, uint32_t>, uint64_t> counts;
            for (const PairRecording &each : recordings)
            {
                const RecordedWays ways = count_ways(other, *each.store, *each.mapping);
                check(ways.refuted.empty(),
                      names[at] + ": a step to an instruction that is there twice has no way");
                for (const auto &[way, seen] : ways.ways)
                    counts[{way.node, way.way}] += seen.count;
            }
            return counts;
        };
        const auto expected = count(*description.code);
        for (uint32_t number = 0; number < description.code->blocks.size(); ++number)
        {
            const Block &block = description.code->blocks[number];
            // The last instruction decides where execution goes next.
            for (size_t mark = 1; mark + 1 < block.marks.size(); ++mark)
            {
                Code code = *description.code;
                Block again;
                again.marks = {block.marks[mark]};
                again.marks[0].first = 0;
                again.end = Block::End::go;
                again.targets.resize(1);
                again.targets[0].block = uint32_t(code.blocks.size());
                code.blocks.push_back(std::move(again));
                check(count(code) == expected, names[at] + ": block " + std::to_string(number) +
                                                   " has other counts when an instruction of it is "
                                                   "there twice");
                ++compared;
            }
        }
    }
    check(compared >= 50, "too few instructions are there twice: " + std::to_string(compared));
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
            const Labelled &entry = each_way.second;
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
                const Labelled &alone = none.ways.at(way);
                check(alone.label == Label::proved || alone.label == Label::unknown,
                      place + " is recorded without a recording");
                ++(alone.label == Label::proved ? predicted : missed);
            }
            for (const Labels *labels : {&none, &first, &both})
            {
                const Labelled &each = labels->ways.at(way);
                const bool is_taken =
                    each.witness &&
                    std::any_of(each.witness->ways.begin(), each.witness->ways.end(),
                                [&](const Ways::Way &taken)
                                { return taken.node == way.node && taken.way == way.way; });
                check((each.label == Label::proved) == is_taken, place + " has no input");
            }
        }
        const uint64_t calls = checks[0].calls + checks[1].calls;
        check(both.start.label == (calls != 0 ? Label::recorded : Label::proved) &&
                  both.start.count == calls && none.start.label == Label::proved &&
                  none.nodes.at(0).label == Label::proved,
              names[at] + " begins with another label");
        if (calls != 0)
            check(both.start.event == checks[both.start.recording].first &&
                      checks[both.start.recording].calls != 0,
                  names[at] + " begins at another event");
        for (uint32_t node = 0; node < both.nodes.size(); ++node)
        {
            // All calls were followed. Those without an end have come to one more block.
            uint64_t count = 0, unfinished = 0;
            for (const FunctionCheck &each : checks)
            {
                if (const auto found = each.blocks.find(node); found != each.blocks.end())
                    count += found->second.count;
                unfinished += each.followed - each.complete;
            }
            const Labelled &entry = both.nodes[node];
            check(entry.count >= count && entry.count <= count + unfinished &&
                      (entry.label == Label::recorded) == (entry.count != 0) &&
                      entry.is_exact == (entry.count != 0),
                  names[at] + ": block " + std::to_string(node) + " was executed " +
                      std::to_string(count) + " times, and is " + name_of(entry.label) + " " +
                      std::to_string(entry.count) + " times");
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
                check(labels.nodes[node].label == *found.begin(),
                      names[at] + ": block " + std::to_string(node) + " is " +
                          name_of(labels.nodes[node].label));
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
            const Labelled entry = label({0, 1}).ways.at(way);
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

// Everything about a label that somebody can see.
std::string to_text(const Labelled &entry)
{
    std::ostringstream text;
    text << name_of(entry.label);
    if (entry.label == Label::recorded)
        text << " " << entry.count << (entry.is_exact ? "" : " or more") << " in "
             << entry.recording << " at " << entry.event;
    if (entry.label == Label::proved && entry.witness)
        text << " with " << entry.witness->ways.size() << " ways, " << entry.witness->given.size()
             << " results";
    if (entry.label == Label::unknown)
        text << " " << name_of(entry.reason);
    return text.str() + (entry.is_uncertain ? ", uncertain" : "");
}

std::string to_text(const Labels &labels)
{
    std::string text = "start: " + to_text(labels.start) + "\n";
    for (const auto &[way, entry] : labels.ways)
        text += std::to_string(way.node) + "/" + std::to_string(int64_t(int32_t(way.way))) + ": " +
                to_text(entry) + "\n";
    for (size_t node = 0; node < labels.nodes.size(); ++node)
        text += std::to_string(node) + ": " + to_text(labels.nodes[node]) + "\n";
    return text;
}

// The text of a view with a label in front of each line that can have one. Recorded ones have how
// often, and the recording and the event of the first time.
std::string write_labels(View &view, const Labels &labels)
{
    std::string result = "\n";
    const Text text = write_text(*view.description.code, view.outline, {}, {});
    for (const Line &line : text.lines)
    {
        std::string label;
        if (const std::optional<Labelled> found = find_label(labels, line))
            label = found->label == Label::recorded
                        ? std::to_string(found->count) + " " + std::to_string(found->recording) +
                              ":" + std::to_string(found->event)
                        : name_of(found->label);
        label.resize(std::max<size_t>(label.size(), 9), ' ');
        result += label + "|" + std::string(size_t(line.indent) * 4, ' ');
        for (const Token &token : line.tokens)
            result += token.text;
        result += "\n";
    }
    return result;
}

// Labels of ways that lead to the same line.
void test_joined_labels()
{
    using Reason = Witnesses::Reason;
    const auto recorded = [](uint64_t count, size_t recording, uint64_t event, bool is_exact = true)
    {
        Labelled entry;
        entry.label = Label::recorded;
        entry.count = count;
        entry.recording = recording;
        entry.event = event;
        entry.is_exact = is_exact;
        return entry;
    };
    const auto other = [](Label label, bool is_uncertain = false)
    {
        Labelled entry;
        entry.label = label;
        entry.is_uncertain = is_uncertain;
        return entry;
    };
    const auto proved = [&](size_t results)
    {
        Labelled entry = other(Label::proved);
        auto witness = std::make_shared<Witness>();
        for (size_t number = 0; number < results; ++number)
            witness->given.emplace(Witness::Time{number, "f.rax"}, Number());
        entry.witness = std::move(witness);
        return entry;
    };
    Labelled pathless = other(Label::unknown);
    pathless.reason = Reason::no_path;
    const Labelled impossible = other(Label::impossible), unknown = other(Label::unknown),
                   easy = proved(0), hard = proved(2);

    Labels labels;
    const auto join = [&](const std::vector<Labelled> &all)
    {
        // Through a line that has them, as for a text.
        labels.ways.clear();
        Line line;
        for (uint32_t number = 0; number < all.size(); ++number)
        {
            labels.ways.emplace(Ways::Way{number, 0}, all[number]);
            line.ways.push_back({number, 0});
        }
        const std::optional<Labelled> found = find_label(labels, line);
        return found ? to_text(*found) : "nothing";
    };
    const std::vector<std::pair<std::vector<Labelled>, std::string>> cases = {
        {{}, "nothing"},
        {{recorded(3, 1, 20)}, "recorded 3 in 1 at 20"},
        // The first time is in the first recording, whatever the numbers of the events are.
        {{recorded(3, 1, 20), recorded(4, 0, 90), recorded(1, 0, 70)}, "recorded 8 in 0 at 70"},
        {{recorded(4, 0, 70), recorded(3, 1, 20)}, "recorded 7 in 0 at 70"},
        {{recorded(3, 1, 20), recorded(4, 0, 90, false)}, "recorded 7 or more in 0 at 90"},
        {{recorded(3, 1, 20, false), recorded(4, 0, 90)}, "recorded 7 or more in 0 at 90"},
        // Execution can also have been there.
        {{recorded(3, 1, 20), other(Label::unknown, true)}, "recorded 3 or more in 1 at 20"},
        {{other(Label::proved, true), recorded(3, 1, 20)}, "recorded 3 or more in 1 at 20"},
        {{hard, recorded(3, 1, 20), unknown}, "recorded 3 in 1 at 20"},
        {{impossible, unknown, hard}, "proved with 0 ways, 2 results"},
        // An input that needs nothing from elsewhere is a better proof.
        {{hard, easy}, "proved with 0 ways, 0 results"},
        {{easy, hard}, "proved with 0 ways, 0 results"},
        {{easy, other(Label::unknown, true)}, "proved with 0 ways, 0 results, uncertain"},
        {{pathless, impossible}, std::string("unknown ") + name_of(Reason::no_path)},
        {{impossible, pathless}, std::string("unknown ") + name_of(Reason::no_path)},
        {{impossible, impossible}, "impossible"}};
    for (const auto &[all, expected] : cases)
        check(join(all) == expected, "a line is " + join(all) + ", and not " + expected);

    labels.nodes = {easy, recorded(2, 0, 5)};
    Line line;
    line.node = 1;
    check(to_text(*find_label(labels, line)) == "recorded 2 in 0 at 5",
          "a line has the label of another block");

    // The first block can be a loop, which is executed more often than the function is called.
    labels.start = recorded(1, 0, 3);
    labels.nodes[0] = recorded(9, 0, 3);
    line = {};
    line.is_start = true;
    check(to_text(*find_label(labels, line)) == "recorded 1 in 0 at 3",
          "the first line has another label than the start");
}

trace::NumberedRecording load(const PairRecording &recording, uint32_t number)
{
    return {number, std::make_shared<const trace::LoadedRecording>(trace::LoadedRecording{
                        {}, {recording.store, {}, {}, {}}, {}, *recording.mapping})};
}

// The labels for a view, in the order in which they get better. In the end, they are those of
// `label_ways`, whoever has made them.
void test_view_labels(const std::vector<Code> &functions,
                      const std::vector<PairRecording> &recordings,
                      const std::filesystem::path &directory)
{
    using Stage = ViewLabels::Stage;
    // It is for another program, so nobody can say where the function is.
    const std::vector<PairRecording> others =
        open_recordings(directory, {"pair-a.rxt"}, {"another", std::string(64, '0'), 0x23f0});
    // The five texts for `process` have 21 characters. None of them is empty.
    const std::map<std::string, std::string> expected = {{"process", R"(
5 0:74   |void process(u64 rdx, u64 rdi, u32 rsi)
         |{
         |    u64 v2, i, v3, v4;
         |    u32 v1;
5 0:75   |    if (rsi >=s 1) {
5 0:88   |        v1 = 0;
5 0:88   |        v2 = rdx;
5 0:88   |        i = 0;
21 0:88  |        do {
21 0:92  |            v3 = &m_0 + ((u8[i + rdi] & 1) != 0 ? 0x2011d0 : 0x2011d8);
21 0:92  |            v1, v4 = (*v3)(v1, s32(u8[i + rdi]), v2, v3, ...);
21 0:100 |            v2 = v4;
21 0:100 |            i = i + 1;
16 0:102 |        } while (i != rsi);
5 0:232  |        return;
         |    }
proved   |    return;
         |}
)"},
                                                         // One of seven has more than 10
                                                         // characters, and one has none.
                                                         {"inspect", R"(
7 0:16   |void inspect(u64 rdi)
         |{
         |    u64 v2, v4;
         |    u32 v1;
         |    u8 v3;
7 0:16   |    v1 = measure(...);
1 1:77   |    if (v1 >=s 11) {
1 1:77   |        v2 = 2;
         |    }
6 0:69   |    else {
1 0:552  |        if (v1 <s 1) {
1 0:553  |            v2 = 0;
         |        }
5 0:71   |        else {
5 0:71   |            v3 = process(rdi, v1, ...);
5 0:234  |            v2 = (v3 & 1) != 0;
         |        }
         |    }
7 0:234  |    v4 = &m_2023a0 + 4 * v2;
7 0:234  |    u32[v4] = u32[v4] + 1;
7 0:239  |    return;
         |}
)"}};
    size_t cancelled = 0, refuted = 0, more_calls = 0;
    for (size_t at = 0; at < functions.size(); ++at)
    {
        const std::string &name = names[at];
        ViewOptions view_options;
        view_options.most = std::chrono::hours(1);
        View view = make_view(functions[at], {}, view_options);
        ViewLabelOptions options;
        options.check.most_calls = 3;
        options.search.most = std::chrono::minutes(10);
        const auto run = [&](const std::vector<trace::NumberedRecording> &given,
                             const Deadline &deadline, const LabelJob::Publish &publish)
        { label_view(given, options)(view, deadline, publish); };
        const auto collect = [&](const std::vector<trace::NumberedRecording> &given)
        {
            std::vector<ViewLabels> found;
            run(given, Deadline(), [&](ViewLabels labels) { found.push_back(std::move(labels)); });
            check(found.size() == 3 && found[0].stage == Stage::counted &&
                      found[1].stage == Stage::followed && found[2].stage == Stage::searched,
                  name + ": the labels come in another order");
            return found;
        };

        // What each stage has, made one after the other.
        std::vector<RecordedWays> ways;
        std::vector<FunctionCheck> checks;
        std::vector<Evidence> counted, followed;
        for (const PairRecording &each : recordings)
            ways.push_back(count_ways(view.description, *each.store, *each.mapping));
        for (size_t number = 0; number < recordings.size(); ++number)
        {
            FunctionCheckOptions check_options = options.check;
            check_options.ways = &ways[number];
            const RecordedCalls calls(*recordings[number].store, *recordings[number].mapping,
                                      {view.description.code.get()});
            checks.push_back(check_function(view.description, calls, 0, check_options));
        }
        for (size_t number = 0; number < recordings.size(); ++number)
        {
            counted.push_back({&ways[number], nullptr});
            followed.push_back({&ways[number], &checks[number]});
        }
        const std::vector<ViewLabels> both =
            collect({load(recordings[0], 7), load(recordings[1], 3)});
        const std::array<Labels, 3> right = {
            label_recorded(view.description, counted), label_recorded(view.description, followed),
            label_ways(view.description, followed, options.search)};
        for (size_t stage = 0; stage < both.size(); ++stage)
        {
            check(to_text(both[stage].labels) == to_text(right[stage]),
                  name + ": other labels in stage " + name_of(both[stage].stage) + ":\n" +
                      to_text(both[stage].labels) + "instead of\n" + to_text(right[stage]));
            check(both[stage].recordings.size() == 2 && both[stage].recordings[0].number == 7 &&
                      both[stage].recordings[1].number == 3,
                  name + ": another recording");
            for (size_t number = 0; number < both[stage].recordings.size(); ++number)
            {
                const ComparedRecording &each = both[stage].recordings[number];
                check(each.problem.empty() && each.check.has_value() == (stage != 0) &&
                          (!each.check || each.check->equal == checks[number].equal) &&
                          each.refuted.size() == ways[number].refuted.size(),
                      name + ": another result of a recording: " + each.problem);
            }
        }
        // A start that was called is not recorded before somebody has looked for calls.
        const uint64_t calls = checks[0].calls + checks[1].calls;
        check(both[0].labels.start.count == 0 && both[0].labels.start.is_uncertain &&
                  both[2].labels.start.count == calls && !both[2].labels.start.is_uncertain,
              name + ": the start has another label");
        if (const auto text = expected.find(name); text != expected.end())
            check(write_labels(view, both[2].labels) == text->second,
                  name + " has another text:\n" + write_labels(view, both[2].labels));

        // One that does not fit has a problem, and the other one goes on.
        const std::vector<ViewLabels> mixed = collect({load(others[0], 1), load(recordings[1], 2)});
        for (const ViewLabels &labels : mixed)
            check(!labels.recordings[0].problem.empty() && !labels.recordings[0].check &&
                      labels.recordings[1].problem.empty(),
                  name + ": a recording of another program is no problem");
        const Labels alone = label_ways(view.description, {{}, followed[1]}, options.search);
        check(to_text(mixed[2].labels) == to_text(alone),
              name + ": a recording of another program changes the labels");
        // All calls of the other one are known, so there is nothing uncertain about the start.
        const Labelled &start = mixed[2].labels.start;
        check(mixed[0].labels.start.is_uncertain && !start.is_uncertain &&
                  start.count == checks[1].calls && start.is_exact == (start.count != 0),
              name + ": a recording of another program makes the start uncertain");

        // One call is not enough when it does not show everything that the recording has.
        ViewLabelOptions few = options;
        few.check.most_calls = 1;
        FunctionCheckOptions check_options = few.check;
        check_options.ways = &ways[0];
        const RecordedCalls all(*recordings[0].store, *recordings[0].mapping,
                                {view.description.code.get()});
        const FunctionCheck shown = check_function(view.description, all, 0, check_options);
        label_view({load(recordings[0], 1)}, few)(
            view, Deadline(),
            [&](const ViewLabels &labels)
            {
                check(labels.stage == Stage::counted ||
                          labels.recordings[0].check->followed == shown.followed,
                      name + ": other calls are followed than those that show all ways");
            });
        more_calls += shown.followed > 1;

        // As if Z3 had proved that a recorded way is impossible. The model still needs its code.
        for (const auto &[way, entry] : right[1].ways)
        {
            if (entry.label != Label::recorded || way.way == Ways::Way::leaves)
                continue;
            Code changed = *view.description.code;
            changed.blocks[way.node].targets[way.way].is_impossible = true;
            std::unique_ptr<const Code> code = std::exchange(
                view.description.code, std::make_unique<const Code>(std::move(changed)));
            const std::vector<ViewLabels> wrong =
                collect({load(recordings[0], 1), load(recordings[1], 2)});
            for (size_t number = 0; number < recordings.size(); ++number)
            {
                const size_t count = count_ways(view.description, *recordings[number].store,
                                                *recordings[number].mapping)
                                         .refuted.size();
                for (const ViewLabels &labels : wrong)
                    check(labels.recordings[number].refuted.size() == count,
                          name + ": nobody hears about a wrong proof");
                refuted += count;
            }
            view.description.code = std::move(code);
        }

        // Without any recording, there are only inputs.
        const std::vector<ViewLabels> none = collect({});
        check(to_text(none[2].labels) ==
                      to_text(label_ways(view.description, {}, options.search)) &&
                  none[2].labels.start.label == Label::proved && !none[2].labels.start.is_uncertain,
              name + ": other labels without a recording");

        // Somebody cancels it after each stage. This is not the same as no time.
        for (size_t most = 0; most < 3; ++most)
        {
            const Deadline deadline;
            if (most == 0)
                deadline.cancel();
            size_t count = 0;
            bool has_stopped = false;
            try
            {
                run({load(recordings[0], 1)}, deadline,
                    [&](const ViewLabels &)
                    {
                        if (++count == most)
                            deadline.cancel();
                    });
            }
            catch (const OutOfTime &stop)
            {
                has_stopped = stop.is_cancelled;
            }
            check(has_stopped && count == most, name +
                                                    ": it goes on after it was cancelled, with " +
                                                    std::to_string(count) + " labels");
            ++cancelled;
        }
    }
    check(cancelled == 3 * functions.size(), "nobody has cancelled anything");
    check(refuted >= 75, "only " + std::to_string(refuted) + " wrong proofs are refuted");
    check(more_calls >= 2, "one call shows all ways of all but " + std::to_string(more_calls) +
                               " functions, so nobody looks for others");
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

// Registers that a called function should have kept. A view says so when its text needs them, and
// labels refute what it says, and nothing else.
void test_refuted_registers(const std::vector<Code> &functions,
                            const std::vector<PairRecording> &recordings)
{
    size_t refuted = 0, others = 0;
    for (size_t at = 0; at < functions.size(); ++at)
    {
        Code changed = functions[at];
        for (Call &call : changed.calls)
            if (call.kind == Call::Kind::function)
                call.spoiled.clear();
        // One register after the other is the result.
        for (const Register &each : functions[at].registers)
        {
            if (each.is_temporary || each.place.size != 8 ||
                each.place.offset == changed.stack_pointer)
                continue;
            Signature signature;
            signature.results = {each.place};
            View view = make_quick_view(changed, signature);
            const Text text = write_text(*view.description.code, view.outline, signature);
            std::set<std::string> assumed;
            for (const Assumed &one : list_assumptions(*view.description.model, view.outline, text))
                if (one.kind == Assumption::Kind::registers)
                    assumed.insert("a call keeps " + one.thing);
            ViewLabelOptions options;
            options.search.most = std::chrono::milliseconds(0);
            const LabelJob::Publish publish = [&](const ViewLabels &labels)
            {
                if (labels.stage != ViewLabels::Stage::followed)
                    return;
                for (const ComparedRecording &recording : labels.recordings)
                {
                    const std::map<std::string, uint64_t> &found = recording.check->refuted;
                    for (const auto &[what, event] : found)
                        check(assumed.count(what) != 0,
                              names[at] + " does not say that " + what + ", for " + each.name);
                    const bool has_result = found.count("a call keeps " + each.name) != 0;
                    refuted += has_result;
                    others += !found.empty() && !has_result;
                }
            };
            label_view({load(recordings[0], 1), load(recordings[1], 2)}, options)(view, Deadline(),
                                                                                  publish);
        }
    }
    std::printf("labels refute %zu times that a call keeps the result, and %zu times others\n",
                refuted, others);
    check(refuted >= 4 && others != 0, "labels refute too little");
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
    test_moved(functions, comparison, calls, arguments[2]);
    test_left_out(functions, arguments[2]);
    test_unknown_conditions(functions, comparison);
    test_kept_registers(functions, comparison);
    test_written_registers(functions, comparison);
    test_refuted_registers(functions, recordings);
    test_additional_stores(functions, comparison);
    test_recorded_ways(functions, comparison, recordings);
    test_repeated_instructions(functions, recordings);
    test_labels(functions, comparison, recordings);
    test_joined_labels();
    test_view_labels(functions, recordings, arguments[2]);
    test_mistakes(functions, comparison, show_missed);
    if (failures == 0)
        std::puts("symbolic functions: all checks passed");
    return failures != 0;
}

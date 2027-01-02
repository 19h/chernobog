// Translated functions against recordings: the right translation has no difference, and one with
// a mistake has. The functions are those of tests/fixtures/trace/pair.c. The arguments are the
// directories with the functions and with the recordings.
#include "symbolic/recordings/translation_check.hpp"
#include "symbolic_pair.hpp"

#include <functional>

using namespace symbolic_tests;

namespace
{
// The sums of all recordings.
struct Result
{
    size_t instructions = 0, wrong = 0, unknown = 0;
    uint64_t compared = 0;
    std::string first_problem;
};
Result compare(const std::vector<Code> &functions, const std::vector<PairRecording> &recordings)
{
    Result result;
    for (const PairRecording &recording : recordings)
        for (const InstructionCheck &each :
             check_translation(functions, *recording.store, *recording.mapping).instructions)
        {
            ++result.instructions;
            result.compared += each.compared;
            result.wrong += each.wrong != 0;
            result.unknown += !each.unknown.empty();
            if (!each.problems.empty() && result.first_problem.empty())
                result.first_problem = each.problems[0].place + ": " + each.problems[0].recorded +
                                       ", not " + each.problems[0].calculated;
        }
    return result;
}

// The step after the first one of an instruction with this operation.
Step *find_step(Code &code, uint64_t address, Op op)
{
    for (Block &block : code.blocks)
        for (size_t mark = 0; mark < block.marks.size(); ++mark)
        {
            if (block.marks[mark].address != address)
                continue;
            const size_t end =
                mark + 1 < block.marks.size() ? block.marks[mark + 1].first : block.steps.size();
            for (size_t at = block.marks[mark].first; at < end; ++at)
                if (block.steps[at].op == op)
                    return &block.steps[at];
        }
    return nullptr;
}

// Each kind of mistake has to be found, at the place where it is.
void test_single_mistakes(const std::vector<Code> &functions,
                          const std::vector<PairRecording> &recordings)
{
    // ADD EAX, EDI and so on are at these addresses in the program.
    struct Mistake
    {
        const char *what;
        size_t function;
        uint64_t address;
        Op op;
        std::function<void(Step &)> change;
        // What the first difference is about.
        const char *place;
    };
    const std::vector<Mistake> mistakes = {
        {"another operation", 1, 0x2011d0, Op::add, [](Step &step) { step.op = Op::subtract; },
         "rax: "},
        {"another register", 1, 0x2011d0, Op::read, [](Step &step) { step.value = 16; }, "rax: "},
        {"another number", 1, 0x2011d3, Op::number, [](Step &step) { step.value = 16; }, "rsp: "},
        {"another address", 1, 0x2011d3, Op::read, [](Step &step) { step.value = 48; }, "memory: "},
    };
    for (const Mistake &mistake : mistakes)
    {
        std::vector<Code> changed = functions;
        Step *const step = find_step(changed[mistake.function], mistake.address, mistake.op);
        if (!check(step != nullptr, std::string("no step for ") + mistake.what))
            continue;
        mistake.change(*step);
        check_code(changed[mistake.function]);
        const std::string problem = compare(changed, recordings).first_problem;
        check(problem.rfind(mistake.place, 0) == 0,
              std::string(mistake.what) + " was not found: " + problem);
    }

    std::vector<Code> changed = functions;
    size_t branches = 0;
    for (Code &code : changed)
        for (Block &block : code.blocks)
            if (block.end == Block::End::branch)
            {
                std::swap(block.targets[0], block.targets[1]);
                ++branches;
            }
    check(branches != 0 && compare(changed, recordings).wrong != 0,
          "turned branches were not found");
}

// Changes one step after the other. What nobody notices is a value that nothing uses, or one
// that is the same for the recorded inputs, such as an overflow that never happens.
void test_all_mistakes(const std::vector<Code> &functions,
                       const std::vector<PairRecording> &recordings)
{
    size_t made = 0, found = 0;
    std::map<std::string, std::pair<size_t, size_t>> by_operation;
    for (const Code &function : functions)
        for (size_t block = 0; block < function.blocks.size(); ++block)
            for (size_t at = made % 2; at < function.blocks[block].steps.size(); at += 2)
            {
                const Step &step = function.blocks[block].steps[at];
                const std::optional<Step> other = make_mistake(step);
                if (!other)
                    continue;
                // Only the changed function is needed.
                std::vector<Code> changed{function};
                changed[0].blocks[block].steps[at] = *other;
                check_code(changed[0]);
                const bool is_found = compare(changed, recordings).wrong != 0;
                ++made;
                found += is_found;
                auto &[all, caught] = by_operation[name_of(step.op)];
                ++all;
                caught += is_found;
            }
    for (const auto &[name, counts] : by_operation)
        std::printf("  %-14s %4zu of %4zu\n", name.c_str(), counts.second, counts.first);
    std::printf("%zu of %zu mistakes were found\n", found, made);
    check(made >= 300 && found * 10 >= made * 5, "too few mistakes were found");
}
} // namespace

int main(int count, char **arguments)
{
    if (count != 3)
        return 2;
    const std::vector<Code> functions = read_functions(arguments[1]);
    const std::vector<PairRecording> recordings = open_recordings(arguments[2]);
    const Result result = compare(functions, recordings);
    check(result.wrong == 0, "the right translation differs: " + result.first_problem);
    // What the kernel answers in `report` and in `run`, in each recording.
    check(result.unknown == 4, std::to_string(result.unknown) + " results are unknown");
    check(result.instructions == 260 && result.compared == 1347,
          std::to_string(result.instructions) + " instructions and " +
              std::to_string(result.compared) + " executions were compared");
    // The program ran at other addresses than those of the database.
    const Result moved = compare(move_functions(functions), open_moved_recordings(arguments[2]));
    check(moved.wrong == 0, "a program that was moved differs: " + moved.first_problem);
    check(moved.unknown == result.unknown && moved.instructions == result.instructions &&
              moved.compared == result.compared,
          "a program that was moved has " + std::to_string(moved.instructions) +
              " instructions and " + std::to_string(moved.compared) + " executions");
    test_single_mistakes(functions, recordings);
    test_all_mistakes(functions, recordings);
    if (failures == 0)
        std::puts("symbolic translation: all checks passed");
    return failures != 0;
}

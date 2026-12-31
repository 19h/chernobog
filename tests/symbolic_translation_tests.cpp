// Translated functions against recordings: the right translation has no difference, and one with
// a mistake has. The functions are those of tests/fixtures/trace/pair.c. The arguments are the
// directories with the functions and with the recordings.
#include "symbolic/code/text.hpp"
#include "symbolic/recordings/translation_check.hpp"
#include "trace/file.hpp"
#include "trace/sha256.hpp"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <sstream>

using namespace chernobog;
using namespace chernobog::symbolic;

namespace
{
int failures = 0;

bool check(bool condition, const std::string &description)
{
    if (condition)
        return true;
    std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    ++failures;
    return false;
}

std::vector<Code> read_functions(const std::filesystem::path &directory)
{
    std::vector<Code> functions;
    for (const char *name :
         {"start", "add", "mix", "measure", "process", "inspect", "report", "run"})
    {
        std::ifstream file(directory / (std::string(name) + ".code"), std::ios::binary);
        std::ostringstream text;
        text << file.rdbuf();
        functions.push_back(parse_code(text.str()));
    }
    return functions;
}

class Recordings
{
  public:
    explicit Recordings(const std::filesystem::path &directory)
    {
        for (const char *name : {"pair-a.rxt", "pair-b.rxt"})
        {
            stores_.push_back(std::make_unique<trace::Store>(
                trace::MappedFile::open((directory / name).string())));
            trace::DatabaseImage image;
            image.format = trace::rxt::ImageFormat::elf;
            image.name = "pair";
            const std::vector<uint8_t> digest = *trace::from_hex(
                "5f97349ed88698691137d35b08911faa11906e6fd05d5ba49c5af7b51f11376a");
            image.digest.emplace();
            std::copy(digest.begin(), digest.end(), image.digest->begin());
            image.isas = {trace::rxt::Isa::x86_64};
            image.base = 0x200000;
            image.size = 0x23f0;
            mappings_.push_back(std::make_unique<trace::Mapping>(*stores_.back(), image));
        }
    }

    // The sums of both recordings.
    struct Result
    {
        size_t instructions = 0, wrong = 0, unknown = 0;
        uint64_t compared = 0;
        std::string first_problem;
    };
    Result compare(const std::vector<Code> &functions) const
    {
        Result result;
        for (size_t at = 0; at < stores_.size(); ++at)
            for (const InstructionCheck &each :
                 check_translation(functions, *stores_[at], *mappings_[at]).instructions)
            {
                ++result.instructions;
                result.compared += each.compared;
                result.wrong += each.wrong != 0;
                result.unknown += !each.unknown.empty();
                if (!each.problems.empty() && result.first_problem.empty())
                    result.first_problem = each.problems[0].place + ": " +
                                           each.problems[0].recorded + ", not " +
                                           each.problems[0].calculated;
            }
        return result;
    }

  private:
    std::vector<std::unique_ptr<trace::Store>> stores_;
    std::vector<std::unique_ptr<trace::Mapping>> mappings_;
};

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
void test_single_mistakes(const std::vector<Code> &functions, const Recordings &recordings)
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
        const std::string problem = recordings.compare(changed).first_problem;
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
    check(branches != 0 && recordings.compare(changed).wrong != 0,
          "turned branches were not found");
}

// Another step in the place of this one, or nothing.
std::optional<Step> make_mistake(Step step)
{
    static const std::map<Op, Op> others = {{Op::add, Op::subtract},
                                            {Op::subtract, Op::add},
                                            {Op::multiply, Op::add},
                                            {Op::bit_and, Op::bit_or},
                                            {Op::bit_or, Op::bit_and},
                                            {Op::bit_xor, Op::bit_or},
                                            {Op::bit_not, Op::negate},
                                            {Op::negate, Op::bit_not},
                                            {Op::zero_extend, Op::sign_extend},
                                            {Op::sign_extend, Op::zero_extend},
                                            {Op::shift_left, Op::shift_right},
                                            {Op::shift_right, Op::shift_left},
                                            {Op::equal, Op::below},
                                            {Op::below, Op::less},
                                            {Op::less, Op::below}};
    if (const auto found = others.find(step.op); found != others.end())
        step.op = found->second;
    else if (step.op == Op::number)
        step.value ^= 1;
    else if (step.op == Op::address)
        ++step.value;
    else if ((step.op == Op::read || step.op == Op::write) && step.value < 128)
        step.value += step.value < 8 ? 1 : 8;
    else
        return std::nullopt;
    return step;
}

// Changes one step after the other. What nobody notices is a value that nothing uses, or one
// that is the same for the recorded inputs, such as an overflow that never happens.
void test_all_mistakes(const std::vector<Code> &functions, const Recordings &recordings)
{
    size_t made = 0, found = 0;
    std::map<std::string, std::pair<size_t, size_t>> by_operation;
    for (size_t function = 0; function < functions.size(); ++function)
        for (size_t block = 0; block < functions[function].blocks.size(); ++block)
            for (size_t at = made % 2; at < functions[function].blocks[block].steps.size(); at += 2)
            {
                const Step &step = functions[function].blocks[block].steps[at];
                const std::optional<Step> other = make_mistake(step);
                if (!other)
                    continue;
                // Only the changed function is needed.
                std::vector<Code> changed{functions[function]};
                changed[0].blocks[block].steps[at] = *other;
                check_code(changed[0]);
                const bool is_found = recordings.compare(changed).wrong != 0;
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
    const Recordings recordings(arguments[2]);
    const Recordings::Result result = recordings.compare(functions);
    check(result.wrong == 0, "the right translation differs: " + result.first_problem);
    check(result.unknown == 0, "a result is unknown");
    check(result.instructions == 209 && result.compared == 1018,
          std::to_string(result.instructions) + " instructions and " +
              std::to_string(result.compared) + " executions were compared");
    test_single_mistakes(functions, recordings);
    test_all_mistakes(functions, recordings);
    if (failures == 0)
        std::puts("symbolic translation: all checks passed");
    return failures != 0;
}

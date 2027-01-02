// Recordings that lack something: registers, memory, vectors, or the registers of x87, which none
// has. The model of a function needs none of them. What can be counted is the same, no comparison
// fails because something is missing, and it says what was not compared. The arguments are the
// directories with the steps and recordings of tests/fixtures/trace/pair.c, with the other
// recordings of it, and with everything of tests/fixtures/symbolic/x87.c.
#include "symbolic/recordings/function_check.hpp"
#include "symbolic/recordings/labels.hpp"
#include "symbolic_pair.hpp"

#include <chrono>
#include <exception>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

using namespace symbolic_tests;

namespace
{
const Program x87_program = {
    "x87", "badac1e0a9ab0bbd5680add004023e20b6688041e7f5b3b9c4a5510040df3358", 0x2394};

// What a recording shows of a function.
struct Result
{
    RecordedWays ways;
    // Nothing for a recording whose calls cannot be followed.
    std::optional<FunctionCheck> check;
    // With and without the followed calls.
    Labels labels, counted;
};

class Recorded
{
  public:
    Recorded(const PairRecording &recording, const std::vector<Code> &functions)
        : recording_(recording), functions_(functions)
    {
        std::vector<const Code *> all;
        for (const Code &each : functions)
            all.push_back(&each);
        try
        {
            calls_ = std::make_unique<RecordedCalls>(*recording.store, *recording.mapping, all);
        }
        catch (const trace::UnavailableError &error)
        {
            problem_ = error.what();
        }
    }
    // Why calls cannot be followed.
    const std::string &problem() const { return problem_; }

    Result compare(size_t function) const
    {
        const Description description = describe(functions_[function]);
        Result result;
        result.ways = count_ways(description, *recording_.store, *recording_.mapping);
        WitnessOptions search;
        // The steps are limited, so that every run finds the same.
        search.most = std::chrono::minutes(10);
        result.counted = label_ways(description, {{&result.ways, nullptr}}, search);
        if (calls_)
            result.check = check_function(description, *calls_, function);
        result.labels = label_ways(
            description, {{&result.ways, result.check ? &*result.check : nullptr}}, search);
        return result;
    }

  private:
    const PairRecording &recording_;
    const std::vector<Code> &functions_;
    std::unique_ptr<RecordedCalls> calls_;
    std::string problem_;
};

using Counts = std::map<std::pair<uint32_t, uint32_t>, std::pair<uint64_t, uint64_t>>;

Counts count(const std::map<Ways::Way, Seen> &ways)
{
    Counts counts;
    for (const auto &[way, seen] : ways)
        counts[{way.node, way.way}] = {seen.count, seen.first};
    return counts;
}

std::string write(const Labels &labels)
{
    std::string text;
    const auto add = [&](const Labelled &each)
    {
        text += std::string(name_of(each.label)) + " " + std::to_string(each.count) + " " +
                std::to_string(each.event) + (each.is_exact ? " exact\n" : "\n");
    };
    add(labels.start);
    for (const auto &[way, each] : labels.ways)
    {
        text += std::to_string(way.node) + "." + std::to_string(way.way) + " ";
        add(each);
    }
    for (const Labelled &each : labels.nodes)
        add(each);
    return text;
}

// Such as "memory: i2f.32", without the places of registers.
std::string list_unknown(const FunctionCheck &check)
{
    std::string text;
    for (const auto &[what, seen] : check.unknown)
        text += (text.empty() ? "" : ", ") + what.first + ": " + what.second;
    return text;
}

bool is_right(const Result &result)
{
    return result.ways.refuted.empty() &&
           (!result.check || (result.check->wrong == 0 && result.check->refuted.empty()));
}

// One run with the same arguments, recorded with different contents.
void test_profiles(const std::filesystem::path &pair, const std::filesystem::path &originals)
{
    const std::vector<Code> functions = read_functions(pair);
    std::vector<PairRecording> recordings = open_recordings(originals, {"pair-a.rxt"});
    const std::vector<std::string> names = {"coverage", "instructions", "lean", "full"};
    for (const std::string &name : names)
        recordings.push_back(std::move(open_recordings(pair, {name + ".rxt"}).front()));
    const Recorded standard(recordings[0], functions);
    check(standard.problem().empty(), "calls cannot be followed");
    const std::map<std::string, std::string> problems = {
        {"coverage", "the recording has no registers"},
        {"instructions", "the recording has no registers"},
        {"lean", "the recording has no memory accesses"},
        {"full", ""}};
    std::vector<Result> expected;
    for (size_t at = 0; at < functions.size(); ++at)
        expected.push_back(standard.compare(at));
    for (size_t number = 0; number < names.size(); ++number)
    {
        const Recorded recorded(recordings[number + 1], functions);
        check(recorded.problem() == problems.at(names[number]),
              names[number] + ": " + recorded.problem());
        for (size_t at = 0; at < functions.size(); ++at)
        {
            const Result &right = expected[at], found = recorded.compare(at);
            const std::string name = functions[at].name + ", " + names[number];
            check(is_right(found) && is_right(right), name + " contradicts the model");
            check(!found.ways.ways.empty() && count(found.ways.ways) == count(right.ways.ways),
                  name + " has other ways");
            check(write(found.counted) == write(right.counted), name + " is labelled otherwise");
            if (!found.check)
            {
                check(write(found.labels) == write(right.counted), name + " has other labels");
                // What the followed calls add is not lost: nobody calls it unrecorded.
                for (const auto &[way, each] : right.labels.ways)
                {
                    const Labelled &other = found.labels.ways.at(way);
                    check((each.label == Label::recorded) == (other.label == Label::recorded) ||
                              other.is_uncertain,
                          name + " calls a recorded way unrecorded");
                }
                continue;
            }
            check(write(found.labels) == write(right.labels), name + " has other labels");
            check(found.check->calls == right.check->calls &&
                      found.check->followed == right.check->calls &&
                      found.check->ends == right.check->ends &&
                      found.check->instructions == right.check->instructions &&
                      count(found.check->ways) == count(right.check->ways),
                  name + " has other calls");
            // At the end of a call, it has the vectors, too.
            check(found.check->equal >= right.check->equal &&
                      (right.check->complete == 0 || found.check->equal > right.check->equal) &&
                      list_unknown(*found.check) == list_unknown(*right.check),
                  name + ": " + std::to_string(found.check->equal) + " values instead of " +
                      std::to_string(right.check->equal) + ", without " +
                      list_unknown(*found.check));
        }
    }
}

// No recording has the registers of x87. What comes from them is not compared, also not in
// memory, and everything else is.
void test_x87(const std::filesystem::path &directory)
{
    const std::vector<std::string> names = {"start", "average", "half",      "keep_half",
                                            "order", "reset",   "is_larger", "run"};
    std::vector<Code> functions;
    for (const std::string &name : names)
        functions.push_back(read_function(directory, name));
    const std::vector<PairRecording> recordings =
        open_recordings(directory, {"standard.rxt", "full.rxt"}, x87_program);
    // A result of `half` is in ST(0), and only `full` has the vectors with which `is_larger`
    // calculates.
    const auto missing = [](const std::string &name, size_t number) -> std::string
    {
        if (name == "average")
            return "memory: fnstcw, memory: i2f.32";
        if (name == "keep_half")
            return "memory: i2f.32, memory: spoiled392";
        if (name == "order")
            return "register rax: x87_status, register zf: x87_status";
        if (name == "is_larger" && number == 0)
            return "register cf: ymm0, register pf: ymm0, register rax: ymm0, register zf: ymm0";
        if (name == "is_larger")
            return "register cf: fadd.64, register pf: fadd.64, register rax: fadd.64, "
                   "register ymm0: fadd.64, register zf: fadd.64";
        return "";
    };
    for (size_t number = 0; number < recordings.size(); ++number)
    {
        const Recorded recorded(recordings[number], functions);
        for (size_t at = 0; at < functions.size(); ++at)
        {
            const Result found = recorded.compare(at);
            const std::string name = names[at] + ", recording " + std::to_string(number);
            check(is_right(found), name + " contradicts the model");
            check(list_unknown(*found.check) == missing(names[at], number) &&
                      found.check->equal >= 20 * found.check->calls,
                  name + " has " + std::to_string(found.check->equal) + " values, without " +
                      list_unknown(*found.check));
            check(found.check->calls == (names[at] == "order" ? 2 : 1) &&
                      found.check->followed == found.check->calls,
                  name + " has other calls");
        }
    }
}
} // namespace

int main(int count, char **arguments)
{
    if (count != 4)
        return 2;
    try
    {
        test_profiles(arguments[1], arguments[2]);
        test_x87(arguments[3]);
    }
    catch (const std::exception &problem)
    {
        check(false, problem.what());
    }
    if (failures == 0)
        std::puts("symbolic profiles: all checks passed");
    return failures != 0;
}

#pragma once
#include "symbolic/code/text.hpp"
#include "trace/file.hpp"
#include "trace/mapping.hpp"
#include "trace/sha256.hpp"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <sstream>

// The functions of tests/fixtures/trace/pair.c and their recordings, for tests that compare them.
namespace symbolic_tests
{
using namespace chernobog;
using namespace chernobog::symbolic;

inline int failures = 0;

inline bool check(bool condition, const std::string &description)
{
    if (condition)
        return true;
    std::fprintf(stderr, "FAIL: %s\n", description.c_str());
    ++failures;
    return false;
}

inline Code read_function(const std::filesystem::path &directory, const std::string &name)
{
    std::ifstream file(directory / (name + ".code"), std::ios::binary);
    std::ostringstream text;
    text << file.rdbuf();
    return parse_code(text.str());
}

inline std::vector<Code> read_functions(const std::filesystem::path &directory)
{
    std::vector<Code> functions;
    for (const char *name :
         {"start", "add", "mix", "measure", "process", "inspect", "report", "run"})
        functions.push_back(read_function(directory, name));
    return functions;
}

struct PairRecording
{
    std::shared_ptr<const trace::Store> store;
    std::unique_ptr<trace::Mapping> mapping;
};

// With its SHA-256 and how many bytes it has in the database. The recordings have it at 0x200000.
struct Program
{
    std::string name, digest;
    uint64_t size = 0, base = 0x200000;
};
inline const Program pair_program = {
    "pair", "5f97349ed88698691137d35b08911faa11906e6fd05d5ba49c5af7b51f11376a", 0x23f0};

// The same function in a database that has the program somewhere else.
inline Code move_code(Code code, uint64_t distance)
{
    code.is_fixed = false;
    code.start += distance;
    for (Block &block : code.blocks)
    {
        for (Mark &mark : block.marks)
            mark.address += distance;
        for (Step &step : block.steps)
            if (step.op == Op::address)
                step.value += distance;
    }
    for (Constant &constant : code.constants)
    {
        constant.address += distance;
        for (auto &pointer : constant.pointers)
            pointer.second += distance;
    }
    return code;
}

inline std::vector<PairRecording>
open_recordings(const std::filesystem::path &directory,
                const std::vector<std::string> &names = {"pair-a.rxt", "pair-b.rxt"},
                const Program &program = pair_program)
{
    std::vector<PairRecording> recordings;
    for (const std::string &name : names)
    {
        PairRecording recording;
        recording.store =
            std::make_shared<trace::Store>(trace::MappedFile::open((directory / name).string()));
        trace::DatabaseImage image;
        image.format = trace::rxt::ImageFormat::elf;
        image.name = program.name;
        const std::vector<uint8_t> digest = *trace::from_hex(program.digest);
        image.digest.emplace();
        std::copy(digest.begin(), digest.end(), image.digest->begin());
        image.isas = {trace::rxt::Isa::x86_64};
        image.base = program.base;
        image.size = program.size;
        recording.mapping = std::make_unique<trace::Mapping>(*recording.store, image);
        recordings.push_back(std::move(recording));
    }
    return recordings;
}

// The functions and the program of the recordings, in a database that has them somewhere else.
constexpr uint64_t moved_by = 0x555555354000;
inline std::vector<Code> move_functions(const std::vector<Code> &functions)
{
    std::vector<Code> moved;
    for (const Code &each : functions)
        moved.push_back(move_code(each, moved_by));
    return moved;
}
inline std::vector<PairRecording> open_moved_recordings(const std::filesystem::path &directory)
{
    Program program = pair_program;
    program.base += moved_by;
    return open_recordings(directory, {"pair-a.rxt", "pair-b.rxt"}, program);
}

// Another step in the place of this one, or nothing.
inline std::optional<Step> make_mistake(Step step)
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
} // namespace symbolic_tests

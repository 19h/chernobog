#pragma once
#include "query.hpp"
#include "state_report.hpp"

// What a run of a program did, without the recording that it was taken from. It tells later
// whether other runs still do the same.
namespace chernobog::trace
{
struct Baseline
{
    // An instruction that ran. Offsets count from the first byte of an image.
    struct Code
    {
        uint64_t offset = 0;
        // Zero when the recording does not have the bytes.
        uint32_t size = 0;
        uint64_t executions = 0;
        // The first event with it. Only known when this was found in a recording.
        std::optional<uint64_t> event;
    };
    // The calls that an instruction made to one place.
    struct Call
    {
        uint64_t site = 0;
        // Position in `images`, and the offset there.
        uint32_t image = 0;
        uint64_t target = 0;
        uint64_t count = 0;
        std::optional<uint64_t> event;
    };
    struct Image
    {
        // The path is only the name of the file. The base is where the file was linked.
        rxt::Module file;
        // In ascending order: of the offsets, and of the sites and then the targets.
        std::vector<Code> code;
        std::vector<Call> calls;
    };

    // Those in which something ran, or which something called.
    std::vector<Image> images;
    // Whether something can have run in other images, which were not wanted.
    bool has_all_images = true;
    // Whether the recording has every instruction that ran, so that everything else did not.
    bool is_complete = false;
    // Whether the recording tells what was called.
    bool has_calls = false;
    rxt::Isa isa = rxt::Isa::x86_64;
    // How each lane and each process ended, in the order of these texts. Empty for a part of a
    // recording.
    std::vector<std::string> ends;
};

// `scope` can have a lane, a context, a window and events. Only `images` are wanted, which are
// positions in `History::images`, or all when it is missing. Copies of the same file are
// counted together. Throws UnavailableError when the recording does not tell which images there
// were.
Baseline find_baseline(const Store &store, const Filter &scope,
                       const std::optional<std::vector<uint32_t>> &images,
                       Progress *progress = nullptr);
// JSON with one line for code that ran equally often, so that people can compare two of them.
std::string write_baseline(const Baseline &baseline);
// Throws std::invalid_argument with a message for people.
Baseline read_baseline(const std::string &json);

struct BaselineOrder
{
    // Whether the same code must have run equally often.
    bool compares_counts = false;
    // Whether files with the same name are the same image, although they are other versions.
    bool by_name = false;
    uint64_t from = 0;
    size_t limit = 100;
};
// What is not as expected, one row for neighbours with the same difference. What a recording
// does not have is only "missing" when it is complete, and "undecided" otherwise. The facts
// count instructions, calls, images and ends with each result.
StateReport check_baseline(const Baseline &expected, const Baseline &found,
                           const BaselineOrder &order);
// Whether something is certainly not as expected.
bool is_different(const StateReport &report);
} // namespace chernobog::trace

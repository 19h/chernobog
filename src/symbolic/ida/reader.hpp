#pragma once
#include "symbolic/code/code.hpp"
#include "common/warn_off.h"
#include <pro.h>
#include "common/warn_on.h"
#include <chrono>
#include <optional>

namespace chernobog::symbolic
{
// What does not come directly from the microcode of the function.
struct ReadNotes
{
    // Instructions that were translated here, because Hex-Rays leaves them out of a function or
    // is not exact.
    std::vector<uint64_t> own_rules;
    // Instructions of which only the changed registers are known, with their names.
    std::vector<std::pair<uint64_t, std::string>> unknown;

    // Hex-Rays does not accept every function as a whole, for example a very large one. These
    // are the parts that were read one after the other.
    struct Part
    {
        uint64_t start = 0, end = 0;
        // Otherwise it comes from the instructions alone.
        bool has_microcode = false;
    };
    std::vector<Part> parts;
    // Why it was not read as a whole.
    std::string reason;
    // The offset that the database has for what is at offset 0 of the frame in Hex-Rays. Nothing
    // for a function that was not read as a whole.
    std::optional<int64_t> frame_start;
    // How long Hex-Rays needed for its microcode, as a part of the time for everything.
    std::chrono::microseconds generating{0};
};

// For tests. They make the reader do what it otherwise does only when it has to.
struct ReadOptions
{
    // Reads the function in parts with about as many bytes.
    uint32_t part_size = 0;
    bool without_microcode = false;
};

// The function that has this address, as the processor executes it. Only the main thread can
// call it, and nothing in the database changes. Throws std::runtime_error with a text for
// people when that is not possible.
Code read_function(ea_t address, ReadNotes *notes = nullptr, const ReadOptions &options = {});
} // namespace chernobog::symbolic

#pragma once
#include "symbolic/code/code.hpp"
#include "trace/mapping.hpp"
#include <set>

namespace chernobog::symbolic
{
// Something that a translated instruction did in another way than the recorded one.
struct TranslationProblem
{
    uint64_t event = 0;
    // A register, "memory", or "next instruction".
    std::string place;
    std::string recorded, calculated;
};

struct InstructionCheck
{
    // In the database.
    uint64_t address = 0;
    // How often it was recorded, and how many of these executions were compared.
    uint64_t executions = 0, compared = 0;
    // How many of them had a problem. Only the first ones are listed.
    uint64_t wrong = 0;
    std::vector<TranslationProblem> problems;
    // Registers and "memory" that got something without a known number, such as an undefined flag.
    std::set<std::string> unknown;
    // Names of operations without a model.
    std::set<std::string> named;
    // Whether it calls a function. Of a call, only the function is compared.
    bool is_call = false;
};

struct TranslationCheck
{
    // Of all functions, for each recorded instruction with a translation. They ascend.
    std::vector<InstructionCheck> instructions;
    // Registers of the code that the recording does not have, so that nothing compares them.
    std::set<std::string> not_recorded;
};

// Executes translated instructions with the registers and the memory that they found in a
// recording, and compares the results. At most `most_runs` executions of an instruction are
// compared in each part of the recording. The mapping must be usable. Throws UnavailableError
// when the recording has no registers or no contents of memory, and Cancelled.
TranslationCheck check_translation(const std::vector<Code> &functions, const trace::Store &store,
                                   const trace::Mapping &mapping, size_t most_runs = 256,
                                   trace::Progress *progress = nullptr);
} // namespace chernobog::symbolic

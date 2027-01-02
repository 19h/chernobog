#pragma once
#include "writer.hpp"

// What a model assumes, in words.
namespace chernobog::symbolic
{
struct Assumed
{
    Assumption::Kind kind = Assumption::Kind::outside;
    // Of `outside`: where the pointer comes from. Of `kept`: the function that is called. Of
    // `registers`: one of them. The stack pointer is never there, because every text with a call
    // would need it.
    std::string thing;
    // Where the text needs it, as addresses of blocks. Nothing when that is everywhere.
    std::vector<uint64_t> addresses;
};

// Each one only once, and parameters with their names from the text.
std::vector<Assumed> list_assumptions(Model &model, const Outline &outline, const Text &text);
std::string to_text(const Assumed &assumed);
// One comment for each kind.
std::vector<Line> write_assumptions(const std::vector<Assumed> &all);
} // namespace chernobog::symbolic

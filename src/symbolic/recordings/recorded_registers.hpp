#pragma once
#include "symbolic/code/machine.hpp"
#include "trace/register_part.hpp"

// The registers of code in a recording.
namespace chernobog::symbolic
{
// Where a recording has a register of the code.
struct RegisterLink
{
    Place place;
    std::string name;
    trace::RegisterPart part;
    // Only one bit of it, which the code has as a byte.
    std::optional<unsigned> bit;
};

struct RegisterLinks
{
    std::vector<RegisterLink> list;
    std::vector<std::string> missing;
    // The bits of each cell that a register of the code has.
    std::vector<uint64_t> covered;
};
RegisterLinks find_register_links(const trace::rxt::Architecture &architecture, const Code &code);

// A register of the code or a part of it, by any name that recordings understand, such as `edi` and
// `rdi[0,4]`. Throws std::invalid_argument when there is none.
Place find_place(const Code &code, const std::string &name);

// Of a recording, by their position in it.
using Cells = std::vector<std::optional<uint64_t>>;
// Nothing when a part is not known.
MaybeNumber read_register(const RegisterLink &link, const Cells &cells);
// All registers of the code whose values are known.
RegisterFile read_registers(const RegisterLinks &links, const Cells &cells, uint32_t bytes);
} // namespace chernobog::symbolic

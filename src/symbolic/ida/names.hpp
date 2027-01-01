#pragma once
#include "registers.hpp"
#include "symbolic/print/names.hpp"
#include "symbolic/print/outline.hpp"

namespace chernobog::symbolic
{
// Copies what the database calls places, and what it knows about their types. Only the main
// thread can use it, and nothing in the database changes.
class NameReader
{
  public:
    // `code` is that of the function.
    NameReader(ea_t function, const Code &code);

    // How the function gets its arguments. Without a prototype, all registers for arguments are
    // parameters, and those that nothing uses are not shown.
    Signature read_signature();
    // Of the frame. Names that somebody gave to variables in Hex-Rays come first. `frame_start`
    // is that of `ReadNotes`.
    void read_frame(std::optional<int64_t> frame_start);
    // Of everything that has one of these addresses.
    void read_items(const std::vector<uint64_t> &addresses);

    Names names;

  private:
    uint32_t find_type(tinfo_t type);
    void fill_structures();
    std::optional<Place> find_place(int number, uint64_t bytes) const;

    const ea_t function_;
    const Code &code_;
    const RegisterMap registers_;
    std::map<tinfo_t, uint32_t> types_;
    // Structures whose fields are still missing.
    std::vector<std::pair<uint32_t, tinfo_t>> open_;
};
} // namespace chernobog::symbolic

#pragma once
#include "outline.hpp"

// Places inside of arrays and structures: `a1->next`, `table[i].count`. They follow from the
// address alone. A type that does not fit makes a text strange, but never wrong.
namespace chernobog::symbolic
{
struct Path
{
    struct Step
    {
        // A field, or the element with this number.
        const Type::Field *field = nullptr;
        Term index = nullptr;
    };
    // It begins at something that the database knows, or where a value points. Then the first
    // step is the number of the element there.
    const Names::Item *item = nullptr;
    // Of an item that is not in the frame.
    std::optional<uint64_t> address;
    Term base = nullptr;
    std::vector<Step> steps;
    uint32_t type = Type::none;
};

class Paths
{
  public:
    // Finds the types of all variables.
    Paths(Outline &outline, const Signature &signature, const Names &names);

    // The number with this many bytes at an address. With 0, the largest thing that begins
    // there.
    std::optional<Path> find(Term address, uint64_t size);
    // What a value points at, or `Type::none`.
    uint32_t find_target(Term value);

  private:
    struct Part
    {
        Term term = nullptr;
        int64_t factor = 0;
    };

    void find_variables(const Signature &signature);
    std::optional<Path> find_in_item(const std::optional<Names::Found> &found, int64_t distance,
                                     const std::vector<Part> &parts, uint64_t size);
    bool walk(uint32_t type, int64_t distance, const std::vector<Part> &parts, uint64_t size,
              Path &path);
    // Into an element. `count` is 0 when nobody knows how many there are.
    bool enter(uint32_t type, uint64_t count, int64_t distance, const std::vector<Part> &parts,
               uint64_t size, Path &path);
    uint32_t calculate_target(Term value);

    Outline &outline_;
    Terms &t_;
    const Names &names_;
    const uint32_t bits_;
    // Of variables.
    std::unordered_map<Term, uint32_t> variables_;
    std::unordered_map<Term, uint32_t> targets_;
    uint32_t depth_ = 0;
};
} // namespace chernobog::symbolic

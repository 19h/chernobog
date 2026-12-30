#pragma once
#include "../function_text.hpp"
#include "pseudocode.hpp"

namespace chernobog::trace::ida
{
// Whether the value of an expression can come from several places.
bool has_decision(const cexpr_t &expression);

// Finds out for the conditions of a function what each of their jumps means.
// The text does not tell this. But a jump leads to code, and when all of this
// code belongs to one branch, the jump decided for it. Compilers can move code
// before a jump, share it between branches or remove it. When it is not certain
// what one of the jumps of a condition does, nothing is known about the
// condition.
class ConditionReader
{
  public:
    // The ranges must live longer.
    ConditionReader(cfunc_t &function, const StatementRanges &ranges);

    // Of a statement with a condition. Empty when nothing is known.
    std::vector<Site::Way> read(const cinsn_t &statement) const;

  private:
    // A statement. Those inside of it follow it.
    struct Node
    {
        const cinsn_t *statement = nullptr;
        // Position of the first one behind those inside, and of the one around
        // it.
        size_t end = 0, parent = 0;
        bool has_code = false;
    };
    // Statements that follow each other, by their positions.
    struct Region
    {
        size_t begin = 0, end = 0;
    };
    // What runs only when a condition has one of its results.
    struct Branch
    {
        Region all;
        // Where the first label is. Statements behind it can also be reached in
        // other ways.
        size_t label = 0;
        bool has_code = false;
    };
    struct Branches
    {
        size_t node = 0;
        Branch when_true, when_false;
    };
    // The code that a jump leads to, up to the next decision.
    struct Path
    {
        // The branch that has the first code that belongs only to one.
        std::optional<bool> result;
        // Whether there is code of other statements before.
        bool is_foreign = false;
        // Whether the result is missing although there may be one.
        bool is_unclear = false;
        // The jump of the same condition that it ends at.
        ea_t jump = BADADDR;

        // Whether the other jump decides.
        bool is_undecided() const
        {
            return jump != BADADDR && !result && !is_foreign && !is_unclear;
        }
    };
    struct Exit
    {
        ea_t jump = BADADDR, target = BADADDR;
        Path path;
    };
    struct Collector;

    Region region_of(const cinsn_t *statement) const;
    Branch make_branch(const Region &region) const;
    std::optional<Branches> find_branches(const cinsn_t &statement) const;
    // What runs after a statement that has nothing else to do.
    Branch find_continuation(size_t node) const;
    bool can_go_to(const Region &from, int label) const;

    std::vector<Exit> find_exits(const Branches &branches, size_t parts) const;
    Path follow(ea_t address, const Branches &branches, const std::vector<ea_t> &jumps) const;
    // Adds what an instruction tells.
    void look_at(ea_t address, const Branches &branches, Path &path) const;

    // Completes the paths without a result, or returns false.
    static bool decide_one(std::vector<Exit> &exits, const Branches &branches);
    static bool decide_several(std::vector<Exit> &exits, const Branches &branches);

    const StatementRanges &ranges_;
    std::vector<Node> nodes_;
    std::unordered_map<const cinsn_t *, size_t> numbers_;
    // The statements that an instruction belongs to.
    std::unordered_map<ea_t, std::vector<size_t>> owners_;
};
} // namespace chernobog::trace::ida

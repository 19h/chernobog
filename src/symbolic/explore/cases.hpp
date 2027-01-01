#pragma once
#include "symbolic/terms/ranges.hpp"

// A term that can have only a few values, such as the target of a jump through a table.
namespace chernobog::symbolic
{
// A term as a function of some of its parts.
class Function
{
  public:
    Function(Terms &terms, Term root, std::vector<Term> parts);

    // How many terms are made again for one result.
    size_t size() const { return inner_.size(); }
    // How many terms there are in all.
    size_t whole_size() const { return whole_size_; }
    // The term with others for its parts, in their order.
    Term operator()(const std::vector<Term> &by) const;

  private:
    Terms *t_;
    Term root_;
    std::vector<Term> parts_, inner_;
    size_t whole_size_ = 0;
};

struct Case
{
    // A number, or an address of the database.
    Term value = nullptr;
    // One bit: for which inputs the term has this value, wherever the ranges hold.
    Term condition = nullptr;
};

// Whether a term is a number or an address of the database.
bool is_constant(Term term);

// All values of a term, each one once. Every number of an index, and both ways of a condition,
// are tried until nothing but a constant is left. Returns nothing when a part of the term can
// have too many values.
std::vector<Case> list_cases(Terms &terms, Ranges &ranges, Term term, size_t most);
} // namespace chernobog::symbolic

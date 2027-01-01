#pragma once
#include "terms.hpp"

// How terms become simpler. Each rule replaces a term by one that is equal for every input.
// tests/symbolic_term_tests.cpp proves it with Z3 for terms of 8, 16, 32 and 64 bits.
namespace chernobog::symbolic
{
struct Rule
{
    const char *name = nullptr;
    // Returns nothing, or the same term, when there is nothing to do. The operands of the term
    // are simple already.
    Term (*apply)(Terms &terms, Term term) = nullptr;
};

// In the order in which they are tried.
const std::vector<Rule> &list_rules(Op op);

// A sum of products with a number, modulo a power of two.
struct Sum
{
    explicit Sum(uint32_t bits) : constant(bits) {}

    std::map<Term, Number, IsOlder> factors;
    Number constant;

    uint32_t bits() const { return constant.bits(); }
    void add(Terms &terms, Term term, const Number &factor);
    void add(Terms &terms, Term term) { add(terms, term, Number(bits(), 1)); }
    Term build(Terms &terms) const;
};

// `a - b`, when it is a number.
std::optional<Number> find_difference(Terms &terms, Term a, Term b);

// The rules for memory, from src/symbolic/memory.
Term simplify_load(Terms &terms, Term term);
Term simplify_store(Terms &terms, Term term);
Term remove_hidden_store(Terms &terms, Term term);

// What a choice between two states of memory has at an address, when it is known for each of
// them. When both values are still loads from there, it stays one load: the function has loaded
// it at once, from memory as it was after the ways had met.
Term choose_loaded(Terms &terms, Term memory, Term address, Term yes, Term no);
} // namespace chernobog::symbolic

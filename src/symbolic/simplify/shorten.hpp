#pragma once
#include "symbolic/terms/ranges.hpp"

// Finds shorter terms that the rules do not know: sums that hide behind operations on bits, and
// conditions that compare one value with one or two numbers. The search only guesses. Z3 has to
// prove that a result is equal for all values of its parts, or nobody gets it.
namespace chernobog::symbolic
{
class Shortener
{
  public:
    struct Counts
    {
        // Searches, and the results with and without a proof.
        size_t sums = 0, conditions = 0, proved = 0, unproved = 0;
    };

    explicit Shortener(Terms &terms) : t_(terms) {}

    // The term itself when nothing shorter is known.
    Term operator()(Term term);
    const Counts &counts() const { return counts_; }

    // How many operations somebody has to read, where a term with several uses counts each time.
    static size_t cost_of(Term term);

    // For tests: every guess is changed before the proof.
    std::function<Term(Term)> distort;
    // How many times as long as usual a search or a proof can take.
    unsigned patience = 1;

  private:
    size_t find_cost(Term term);
    Term shorten_sum(Term term);
    // Searches until nothing shorter is found.
    Term search_sum(Term term);
    // A sum can be a part of another one, or hide in some of its operands.
    Term shorten_operands(Term term);
    Term shorten_condition(Term term);
    // Whether Z3 proves it, for terms with inputs as their parts.
    bool prove(Term before, Term after);
    std::vector<Term> make_inputs(const std::vector<Term> &parts);

    Terms &t_;
    std::unordered_map<Term, Term> known_;
    std::unordered_map<Term, size_t> costs_;
    Counts counts_;
    // Thorough searches without a result since the last one with one.
    size_t failures_ = 0;
};

// A sum that can be equal to another one. Returns nothing when there is no reason to believe that
// something is shorter.
struct SumGuess
{
    // The terms that the search did not look into. All parts of both sums follow from them.
    std::vector<Term> sources;
    Term result = nullptr;
};
// A thorough search can take as long as some questions. Without `patience`, a search only sorts
// the parts.
std::optional<SumGuess> guess_sum(Terms &terms, Term term, unsigned patience);

// The values of one part, from `start` on and around the end of all numbers, for which a
// condition holds.
struct RangeGuess
{
    Range range;
    // Something when the condition is the same for every value.
    std::optional<bool> always;
};
// Of a condition about one input.
std::optional<RangeGuess> guess_range(Terms &terms, Term condition, Term input);
// The lowest bits of a term. Everything else in a condition follows from them.
struct DecidingPart
{
    Term of = nullptr;
    uint32_t bits = 0;
};
// Those with more of the condition above them come first.
std::vector<DecidingPart> list_deciding_parts(Term condition);
// A condition with as few comparisons as possible.
Term make_condition(Terms &terms, Term value, const Range &range);
} // namespace chernobog::symbolic

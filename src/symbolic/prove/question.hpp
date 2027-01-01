#pragma once
#include "symbolic/terms/evaluate.hpp"
#include <memory>

// Asks Z3 whether something is possible.
namespace chernobog::symbolic
{
enum class Answer : uint8_t
{
    // Proved for every input.
    impossible,
    // There is a solution. It was calculated again without Z3.
    possible,
    // The limits were reached, or the solution was wrong.
    unknown
};
const char *name_of(Answer answer);

struct Limits
{
    // Steps of Z3, which are the same on every computer.
    uint32_t steps = 3000000;
    // For the case that a step takes very long.
    uint32_t milliseconds = 10000;
    // More than all questions have together when this one begins.
    uint32_t megabytes = 1024;
    // Stores, multiplied by the addresses in the question. Z3 compares each store with each
    // address, and does not look at its other limits while it does.
    size_t pairs = 30000;
};

// Every question has its own context, so that one that fails cannot spoil another one.
class Question
{
  public:
    // Z3 gets the terms as the rules for memory change them, unless `is_plain` is set. A proof
    // of these rules needs that.
    explicit Question(Terms &terms, const Limits &limits = Limits(), bool is_plain = false);
    ~Question();
    Question(const Question &) = delete;
    Question &operator=(const Question &) = delete;

    // The conditions have one bit each, and must be 1. All at once take less time than one after
    // the other.
    void require(const std::vector<Term> &conditions);
    void require(Term condition) { require(std::vector<Term>{condition}); }
    // Whether all conditions can hold at once.
    Answer ask();
    // The inputs of the solution, after `possible`.
    Environment &solution();
    // Why the answer is not known.
    const std::string &reason() const;
    // The question in SMT-LIB 2.
    std::string to_text();

    // For tests of what happens when Z3 is wrong: changes every number of its solution.
    std::function<Number(const Number &)> distort;

  private:
    struct Data;
    std::unique_ptr<Data> data_;
};

// Whether two terms have equal values for every input: `impossible` is the proof that they
// never differ.
Answer ask_different(Terms &terms, Term a, Term b, const Limits &limits = Limits(),
                     bool is_plain = false);
} // namespace chernobog::symbolic

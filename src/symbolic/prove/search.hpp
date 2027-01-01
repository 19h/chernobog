#pragma once
#include "symbolic/terms/evaluate.hpp"
#include <memory>

// Looks for a solution by trying. That takes much less time than Z3 when many numbers are a
// solution, and proves nothing when there seems to be none.
namespace chernobog::symbolic
{
class Search
{
  public:
    Search();
    ~Search();
    Search(const Search &) = delete;
    Search &operator=(const Search &) = delete;

    // Whether there are numbers with which all conditions hold. Each one has one bit. The search
    // begins with the numbers of the last one, also when it had other terms, and gives up after
    // it has calculated about `most_terms` terms. What it finds is calculated again.
    bool find(const Terms &terms, const std::vector<Term> &conditions, size_t most_terms);
    // The next search begins with these numbers, and with any for all others.
    void forget();
    void begin_with(const std::string &input, const Number &value);
    void begin_with(const std::string &memory, uint64_t address, uint8_t value);
    // The numbers, until the next search.
    Environment &solution();
    // For tests: how many solutions were none when they were calculated again. Any of them is a
    // mistake of the search.
    size_t count_wrong() const;

  private:
    struct Data;
    std::unique_ptr<Data> data_;
};
} // namespace chernobog::symbolic

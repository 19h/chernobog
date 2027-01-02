#pragma once
#include "symbolic/terms/terms.hpp"
#include <map>
#include <string>
#include <tuple>
#include <unordered_map>
#include <vector>

// Terms in SMT-LIB 2. One with a single bit is a truth value there, and memory is an array of
// bytes.
namespace chernobog::symbolic
{
// The name as a file can have it.
std::string to_symbol(const std::string &name);
std::string write_number(const Number &value);

class SolverText
{
  public:
    // The names of inputs and memories are symbols already. Addresses of the database have to be
    // numbers or sums.
    SolverText(const Terms &terms, uint32_t address_bits)
        : terms_(terms), address_bits_(address_bits)
    {
    }

    // Everything has to be counted before something is written.
    void count(Term root);
    // What occurs several times gets a name. Its definition goes to the end of `definitions`.
    std::string write(Term root, std::string &definitions);
    std::string sort_of(uint32_t bits) const;
    // The name of the function that reads so many bits from a memory, at an address.
    std::string load(uint32_t bits);
    // The definitions of the functions that the texts use.
    std::string functions() const;

  private:
    struct Written
    {
        std::string text;
        uint32_t depth = 0;
    };
    // Longer ones get a name, so that people and other programs can read them.
    static constexpr size_t most_letters = 160;
    static constexpr uint32_t most_depth = 12;

    std::string write_one(Term term);
    std::string write_bitwise(Term term) const;
    std::string write_named(Term term);
    // As a number, also when it has only one bit.
    std::string bits_of(Term term) const;
    std::string distance_of(Term term, uint32_t bits);
    std::string fold(const char *operation, Term term) const;
    // The name of a function, which is written when it is new.
    std::string use(const std::string &name, const std::string &parameters, const std::string &sort,
                    const std::string &body);
    std::string store(uint32_t bits);
    std::string divide(const char *name, const char *operation, uint32_t bits);
    std::string count_zeros(bool is_leading, uint32_t bits);
    std::string count_ones(uint32_t bits);
    std::string parity(uint32_t bits);

    const Terms &terms_;
    uint32_t address_bits_;
    std::unordered_map<Term, size_t> uses_;
    std::unordered_map<Term, Written> written_;
    size_t named_ = 0;
    std::map<std::string, std::string> functions_;
    // Of operations that are only known by name: the name, the bits of the operands, and those of
    // the result.
    std::map<std::tuple<std::string, std::vector<uint32_t>, uint32_t>, std::string> operations_;
};
} // namespace chernobog::symbolic

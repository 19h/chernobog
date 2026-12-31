#pragma once
#include "claims.hpp"
#include <map>

namespace chernobog::trace
{
// What analyses have claimed about the functions of a database while they worked on them. It
// is only written down to compare recordings with it: no analysis reads it.
class ClaimLedger
{
  public:
    // More claims than these are not kept.
    explicit ClaimLedger(size_t most_in_function = 4096, size_t most_in_all = size_t(1) << 18)
        : most_in_function_(most_in_function), most_in_all_(most_in_all)
    {
    }

    // Another look at the function begins, whose results replace those of the last one.
    void begin(uint64_t function);
    // From now on, this look is at copies of the code that run in special cases. What is
    // claimed about them does not hold for the instructions in general, and is ignored.
    void specialize(uint64_t function);
    // Nothing is added twice, but a claim about memory gets all of its uses. Another result of
    // the same term replaces the last one.
    void add(uint64_t function, Claim claim);
    // The same for something that later looks at the function do not find out again.
    void add_lasting(uint64_t function, Claim claim);

    // The results of the last look at the function are out of date.
    void drop(uint64_t function);
    // Whatever was claimed about these bytes of the database is out of date.
    void forget(const AddressRange &bytes);
    void clear();

    // Of the functions with these addresses, or of all when there are none.
    ClaimCollection find(const std::vector<uint64_t> &functions) const;
    // Whether somebody has looked at the function, with or without results.
    bool has(uint64_t function) const;

  private:
    struct Function
    {
        std::vector<Claim> claims, lasting;
        bool is_seen = false, is_special = false, is_complete = true;
    };
    void add_to(Function &function, std::vector<Claim> &claims, Claim claim);

    size_t most_in_function_, most_in_all_;
    std::map<uint64_t, Function> functions_;
    // In all functions together.
    size_t count_ = 0;
};
} // namespace chernobog::trace

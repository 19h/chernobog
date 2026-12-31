#pragma once
#include "regions.hpp"

// Memory after something whose stores are not known one by one: a call, or the earlier rounds
// of a loop. Where it cannot have changed, a load goes on in the memory before.
namespace chernobog::symbolic
{
struct Change
{
    struct Place
    {
        Term address = nullptr;
        uint32_t size = 0;
    };

    Term before = nullptr;
    // What can be different.
    std::vector<Place> places;
    // And everything that does not belong to the function alone.
    bool has_everything_else = false;
    // Whether a call did it. That it left the rest alone is an assumption then.
    bool is_call = false;
};

class Changes
{
  public:
    // Answers `Terms::find_older` as long as it exists.
    Changes(Terms &terms, Regions &regions);
    ~Changes();
    Changes(const Changes &) = delete;
    Changes &operator=(const Changes &) = delete;

    // `memory` is a new one that no term uses.
    void add(Term memory, Change change);
    const Change *find(Term memory) const;
    // The memory before when this place has the same bytes there, and otherwise nothing.
    Term find_older(Term memory, Term address, uint32_t size, Ranges *ranges = nullptr);

    // The value at a place, with what `ranges` tell about addresses where it is loaded.
    Term load(Term memory, Term address, uint32_t bits, Ranges &ranges);

  private:
    Terms &terms_;
    Regions &regions_;
    std::unordered_map<Term, Change> changes_;
};
} // namespace chernobog::symbolic

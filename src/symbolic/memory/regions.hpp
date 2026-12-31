#pragma once
#include "symbolic/terms/ranges.hpp"
#include <set>

// Which places in memory have no byte in common, although their distance is not a number.
//
// The frame of the function and memory that it allocates are objects: what has another origin
// does not point there. That is no fact about the code, so every use of it becomes an assumption
// with the exact condition, which a recording can refute.
namespace chernobog::symbolic
{
struct Assumption
{
    enum class Kind : uint8_t
    {
        // The pointer has another origin than the object, and does not point into it.
        outside,
        // The pointer was calculated from the object with a number that can be anything, and
        // still points into it.
        inside
    };

    Kind kind = Kind::outside;
    // Where the object is, such as the stack pointer for the frame.
    Term object = nullptr;
    // An address without the number that is added to it.
    Term pointer = nullptr;
    // What has to hold for each use, one bit each. All of them follow from the assumption.
    std::vector<Term> conditions;
};
const char *name_of(Assumption::Kind kind);

class Regions
{
  public:
    // Answers `Terms::are_apart` as long as it exists.
    explicit Regions(Terms &terms);
    ~Regions();
    Regions(const Regions &) = delete;
    Regions &operator=(const Regions &) = delete;

    // The bytes from `address - before` to `address + after` belong to the function alone.
    // `address` is an input.
    void add_object(Term address, uint64_t before, uint64_t after);
    // An input, or a state of memory without stores, that can have the address of these objects
    // although it does not show. This has to be known before a term uses it.
    void add_origin(Term input, const std::set<Term, IsOlder> &objects);
    // The objects whose address a term can have, or can have been calculated from. For memory,
    // those that can be found in it.
    std::set<Term, IsOlder> find_origins(Term term);

    // Whether two places have no byte in common. It can add an assumption.
    bool are_apart(Term a, uint32_t size_a, Term b, uint32_t size_b);

    const std::vector<Assumption> &assumptions() const { return assumptions_; }
    Ranges &ranges() { return ranges_; }

  private:
    struct Object
    {
        Term address = nullptr;
        uint64_t before = 0, after = 0;
    };
    // An address in an object.
    struct Based
    {
        const Object *object = nullptr;
        // Whether all bytes are in the object, and whether none is.
        bool is_inside = false, is_outside = false;
    };
    // One bit for each object. The last one stands for all others.
    using Origins = uint64_t;
    // Two addresses with the numbers of their bytes.
    using Places = std::pair<std::pair<Term, uint32_t>, std::pair<Term, uint32_t>>;

    Sum split(Term address) const;
    Based find_object(Term address, uint32_t size);
    Origins origins_of(Term term);
    Origins find(Term term);
    Origins bit_of(const Object *object) const;
    bool decide(Term a, uint32_t size_a, Term b, uint32_t size_b);
    void assume(Assumption::Kind kind, const Object &object, Term pointer, Term condition);

    Terms &terms_;
    Ranges ranges_;
    std::deque<Object> objects_;
    std::unordered_map<Term, Origins> origins_;
    std::map<Places, bool> answers_;
    std::vector<Assumption> assumptions_;
};

// The condition that two places have no byte in common, for sizes of one byte or more.
Term make_apart(Terms &terms, Term a, uint32_t size_a, Term b, uint32_t size_b);
} // namespace chernobog::symbolic

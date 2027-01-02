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
        inside,
        // A call leaves this place in the object alone. The pointer is the memory after it.
        kept,
        // Called functions leave registers alone. This is never in `Regions`, because every
        // model has it; see `find_needed_registers`.
        registers
    };

    Kind kind = Kind::outside;
    // Where the object is, such as the stack pointer for the frame.
    Term object = nullptr;
    // An address without the number that is added to it.
    Term pointer = nullptr;
    struct Condition
    {
        // One bit.
        Term term = nullptr;
        // As in `Ranges`. It has to hold only there, because it was used only there.
        uint32_t place = Ranges::everywhere;
    };
    // What has to hold for each use. All of them follow from the assumption.
    std::vector<Condition> conditions;
};
const char *name_of(Assumption::Kind kind);

// An address in an object.
struct Location
{
    Term object = nullptr;
    // The distance to the address of the object.
    Range distance;
    // Whether all bytes are in the object, and whether none is.
    bool is_inside = false, is_outside = false;
};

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
    std::set<Term, IsOlder> find_origins(Term term) { return list_objects(origins_of(term)); }
    // The same with one bit for each object. The last one stands for all others.
    using Origins = uint64_t;
    Origins origins_of(Term term);
    std::set<Term, IsOlder> list_objects(Origins origins) const;
    // Where an address is when it is that of an object and a number. `ranges` can tell more
    // about the number at the place where the address is used.
    std::optional<Location> locate(Term address, uint32_t size, Ranges *ranges = nullptr);

    enum class Distance : uint8_t
    {
        // No byte is in both, for every input.
        apart,
        // At least one byte is in both, for every input.
        together,
        // That depends on the input, or is not known.
        open
    };
    // What the addresses of two places tell, without an assumption.
    Distance compare(Term a, uint32_t size_a, Term b, uint32_t size_b);
    // Whether two places have no byte in common. It can add an assumption.
    bool are_apart(Term a, uint32_t size_a, Term b, uint32_t size_b, Ranges *ranges = nullptr);
    // Whether a place belongs to the function alone. It can add an assumption.
    bool is_private(Term address, uint32_t size, Ranges *ranges = nullptr);

    void assume(Assumption::Kind kind, Term object, Term pointer, Assumption::Condition condition);
    const std::vector<Assumption> &assumptions() const { return assumptions_; }
    Ranges &ranges() { return ranges_; }

  private:
    struct Object
    {
        Term address = nullptr;
        uint64_t before = 0, after = 0;
    };
    // The one with the older address comes first.
    static PlacePair sort(Term a, uint32_t size_a, Term b, uint32_t size_b);
    const Sum &split(Term address);
    Sum find_parts(Term address) const;
    Sum subtract_places(Term a, Term b);
    const Object &object_at(Term address) const;
    Origins find(Term term);
    Origins bit_of(Term object) const;
    bool decide(Term a, uint32_t size_a, Term b, uint32_t size_b, Ranges &ranges);
    Term make_inside(Term address, uint32_t size, const Object &object);

    Terms &terms_;
    Ranges ranges_;
    std::deque<Object> objects_;
    std::unordered_map<Term, Origins> origins_;
    std::unordered_map<Term, Sum> parts_;
    std::unordered_map<PlacePair, Distance, HashPlaces> distances_;
    std::vector<Assumption> assumptions_;
};

// The condition that two places have no byte in common, for sizes of one byte or more.
Term make_apart(Terms &terms, Term a, uint32_t size_a, Term b, uint32_t size_b);
} // namespace chernobog::symbolic

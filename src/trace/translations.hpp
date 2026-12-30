#pragma once
#include "history.hpp"

namespace chernobog::trace
{
// Where the virtual pages of a machine were in physical memory, and which chunks
// tell about other changes of physical memory. It is derived from the events of
// all chunks and does not change. A recording of a program has nothing of this.
class Translations
{
  public:
    // A moment in a lane: the number of a chunk, and how many of its events have
    // happened.
    using Time = uint64_t;
    static constexpr Time time_at(uint32_t chunk, size_t events)
    {
        return uint64_t(chunk) << 32 | events;
    }

    // While a virtual page was at a physical one, which was memory.
    struct Use
    {
        uint64_t frame = 0;
        // The virtual address divided by `rxt::page_size`.
        uint64_t number = 0;
        // It holds after `begin` and until `end`.
        Time begin = 0, end = 0;

        bool holds_at(Time time) const { return begin < time && time <= end; }
        bool holds_in(uint32_t chunk) const
        {
            return begin < time_at(chunk + 1, 0) && time_at(chunk, 0) <= end;
        }
    };
    struct Uses
    {
        const Use *first = nullptr, *last = nullptr;
        const Use *begin() const { return first; }
        const Use *end() const { return last; }
    };

    // Throws FormatError and Cancelled.
    explicit Translations(const Store &store, Progress *progress = nullptr);

    // Where the page with a number is for a CPU that uses these tables, or none.
    // Nothing when the recording does not tell.
    std::optional<rxt::Place> find(uint32_t lane, const std::optional<rxt::Tables> &tables,
                                   uint64_t number, Time time) const;
    // Every use of a physical page. Two tables can have the same one, and a page
    // that `find` has for other tables may replace it.
    Uses uses(uint32_t lane, uint64_t frame) const;
    // Whether an event of the chunk changes something in a physical page that no
    // instruction has written.
    bool has_store(uint32_t lane, uint64_t frame, uint32_t chunk) const;

  private:
    // An event that tells about a page.
    struct Entry
    {
        uint64_t number = 0;
        rxt::Reach reach = rxt::Reach::root;
        // The physical address of the tables.
        uint64_t table = 0;
        Time time = 0;
        std::optional<rxt::Place> place;
    };
    // Changes of physical memory in a chunk.
    struct Stored
    {
        uint64_t frame = 0;
        uint32_t chunk = 0;
    };
    // What the lanes have, and first what each chunk has.
    struct Facts
    {
        std::vector<Entry> entries;
        // When all of it ends.
        std::vector<Time> clears;
        std::vector<Use> uses;
        std::vector<Stored> stored;
        // The chunks with changes that are too large for the list.
        std::vector<uint32_t> widely_stored;
    };

    static Facts read(const Store &store, const History &history, size_t segment);
    static void finish(Facts &facts);
    static bool is_before(const Entry &first, const Entry &second);
    static bool is_before(const Use &first, const Use &second);
    static bool is_before(const Stored &first, const Stored &second);

    std::vector<Facts> lanes_;
};
} // namespace chernobog::trace

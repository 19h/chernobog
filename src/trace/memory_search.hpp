#pragma once
#include "memory_walk.hpp"
#include "query.hpp"

namespace chernobog::trace
{
// Looks for the contents of memory at one time of a lane. It restores the chunks
// that are about this memory, first back from the event and then ahead of it.
class MemorySearch
{
  public:
    MemorySearch(const Store &store, uint64_t event, Moment moment, const MemoryWalk::Range &range,
                 Progress *progress);
    MemoryState run();

  private:
    using Time = MemoryWalk::Time;
    using Touch = MemoryWalk::Touch;
    using View = MemoryWalk::View;

    enum class Status : uint8_t
    {
        // Nothing was found yet.
        open,
        known,
        // Something says that the contents are not known.
        lost,
        // Not wanted.
        done
    };
    struct Found
    {
        Status status = Status::open;
        uint8_t value = 0;
        Evidence evidence = Evidence::read;
        Absence absence = Absence::unseen;
        // Or `Query::no_event`.
        uint64_t event = Query::no_event;
    };
    // What one chunk tells about the wanted bytes between two times. That is the
    // last thing, or the first one when it is searched ahead.
    struct Scan
    {
        MemoryWalk::Plan plan;
        Time begin = 0, end = ~Time(0);
        bool is_ahead = false;
        std::vector<Found> bytes;
        // How many of them are open.
        size_t open = 0;
    };

    // Takes what the event itself reads, if the memory can have changed without
    // the recording telling so.
    void search_event();
    void search_back();
    void search_ahead();
    // Restores chunks and passes each of them on, in their order. This stops
    // when nothing is open any more.
    void run_scans(std::vector<Scan> &scans);
    void merge(const Scan &scan);
    void run_scan(Scan &scan) const;
    // Takes what a touch tells about the wanted bytes from `begin` to before
    // `end`. `bytes` are their contents, or null.
    void fill(Scan &scan, const Touch &touch, size_t begin, size_t end, const uint8_t *bytes) const;
    // How the chunk has to be searched, or nothing when it is not about the
    // wanted memory.
    std::optional<Scan> plan(uint32_t chunk) const;
    // Updates `open_`.
    void find_open();
    bool has_open() const
    {
        return std::any_of(open_.begin(), open_.end(), [](uint64_t bits) { return bits != 0; });
    }
    bool has_open(size_t first, size_t last) const;
    MemoryState describe() const;

    const Store &store_;
    const uint64_t event_;
    const MemoryWalk walk_;
    std::vector<Found> bytes_;
    // One bit for each byte that is open.
    std::vector<uint64_t> open_;
};
} // namespace chernobog::trace

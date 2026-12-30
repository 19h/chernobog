#pragma once
#include "query.hpp"
#include "rxt/contents.hpp"
#include "state.hpp"
#include "translations.hpp"
#include <algorithm>

namespace chernobog::trace
{
// Looks for the contents of memory at one time of a lane. It restores the chunks
// that are about this memory, first back from the event and then ahead of it.
//
// In a program, the instructions of one address space see the wanted memory at
// its address. In a machine they can see each page of it at several addresses,
// or at none, and that changes with time.
class MemorySearch
{
  public:
    // Everything that a chunk tells about memory has a time: twice the position
    // of the instruction before which it happens, and one more for what this
    // instruction does itself.
    using Time = uint32_t;

    struct Range
    {
        uint64_t address = 0, size = 0;
        // Whether it is a range of physical memory.
        bool is_physical = false;
    };

    MemorySearch(const Store &store, uint64_t event, Moment moment, const Range &range,
                 Progress *progress);
    MemoryState run();

  private:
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
        size_t segment = 0;
        Time begin = 0, end = ~Time(0);
        bool is_ahead = false;
        // Whether instructions can have used the memory.
        bool has_accesses = true;
        std::vector<Found> bytes;
        // How many of them are open.
        size_t open = 0;
    };
    // Wanted bytes that follow each other from an address on: a virtual one that
    // instructions use, or a physical one.
    struct View
    {
        uint64_t address = 0;
        size_t size = 0;
        // Position of the first one in `bytes_`.
        size_t first = 0;
    };
    // A part of the wanted range. They follow each other.
    struct Part
    {
        uint64_t address = 0;
        size_t size = 0;
        // Missing when it is not known, or no memory.
        std::optional<uint64_t> physical;
        // Position in `bytes_`. Missing when the recording cannot tell the
        // contents because of `absence`.
        std::optional<size_t> first;
        Absence absence = Absence::no_page;
    };
    struct Touch;
    class Views;

    // Splits the range into parts.
    void find_parts(const Range &range, const Setting &setting, Translations::Time moment);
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
    // Takes what a touch tells about the bytes of a view, and about all bytes.
    void apply(Scan &scan, const Touch &touch, const View &view) const;
    void apply_everywhere(Scan &scan, const Touch &touch) const;
    // The same for a touch whose bytes are at a place in the contents of the
    // recording, or are zeros when there is none.
    void apply_contents(Scan &scan, const Touch &touch, std::optional<rxt::ContentsPlace> place,
                        rxt::ContentsReader &contents, const View &view) const;
    // `bytes` are the contents of those from `begin` to before `end`, or null.
    void fill(Scan &scan, const Touch &touch, size_t begin, size_t end, const uint8_t *bytes) const;
    // How the chunk has to be searched, or nothing when it is not about the
    // wanted memory.
    std::optional<Scan> plan(uint32_t chunk) const;
    // Whether instructions of a chunk can have used the memory. It is given by
    // its index and its number there.
    bool is_used(const rxt::Index &group, size_t number) const;
    // Updates `open_`.
    void find_open();
    bool has_open() const
    {
        return std::any_of(open_.begin(), open_.end(), [](uint64_t bits) { return bits != 0; });
    }
    // Whether one of the bytes of a memory page from `begin` to before `end` is
    // still open.
    bool has_open(const View &view, uint64_t page, size_t begin, size_t end) const;
    // Whether others can change the memory at an address without an event.
    bool is_shared(uint64_t address) const;
    MemoryState describe() const;

    const Store &store_;
    const History &history_;
    // Null for a program.
    const Translations *translations_ = nullptr;
    Progress *const progress_;
    const uint64_t event_;
    uint32_t lane_ = 0, chunk_ = 0;
    // The time in the chunk, and the position of the instruction in the lane.
    Time time_ = 0;
    uint64_t instruction_ = 0;
    std::optional<uint32_t> space_;
    // Whether the recording has everything that changes memory.
    bool has_changes_ = false;
    std::vector<Part> parts_;
    // Where the wanted bytes are, in ascending order of the addresses: in the
    // address space of the event, or in physical memory with one view for each
    // page.
    std::vector<View> places_;
    std::vector<Found> bytes_;
    // One bit for each byte that is open.
    std::vector<uint64_t> open_;
};
} // namespace chernobog::trace

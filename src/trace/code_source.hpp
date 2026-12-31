#pragma once
#include "memory_walk.hpp"
#include <tuple>

namespace chernobog::trace
{
// An instruction, and an event that ran it.
struct CodeUse
{
    uint64_t event = 0;
    // It has the address and the bytes.
    const rxt::Form *form = nullptr;
};

// The memory in which an instruction was. Instructions with equal places were at the
// same bytes of a program or of a machine, maybe at different times.
struct CodePlace
{
    // Whether the address is a physical one. All CPUs of a machine and all its address
    // spaces share it.
    bool is_physical = false;
    // Position in `rxt::Recording::lanes`, and the one in `History::spaces`, which can
    // be missing.
    uint32_t lane = 0;
    std::optional<uint32_t> space;
    uint64_t address = 0;
    // Threads that ran at the same time have an address space in the lane of each, and
    // one memory. This is the first of these address spaces.
    std::optional<uint32_t> memory;

    // Whether equal addresses are the same bytes.
    bool has_same_memory(const CodePlace &other) const { return owner() == other.owner(); }
    bool operator<(const CodePlace &other) const { return key() < other.key(); }
    bool operator==(const CodePlace &other) const { return key() == other.key(); }

  private:
    std::tuple<bool, uint32_t, std::optional<uint32_t>> owner() const
    {
        return {is_physical, is_physical || memory ? 0 : lane, is_physical ? std::nullopt : memory};
    }
    std::tuple<std::tuple<bool, uint32_t, std::optional<uint32_t>>, uint64_t> key() const
    {
        return {owner(), address};
    }
};

// What put an instruction into its memory before it ran.
struct CodeSource
{
    enum class Kind : uint8_t
    {
        // The recording has nothing that wrote it. It was there when the recording
        // began or when its file was mapped, or execution was left out since then.
        none,
        instruction,
        // Something else has written it: the operating system, or a device.
        system,
        // It was written, but the recording does not tell what did it: its last writes
        // are not the instruction that ran, or it has none although the memory had no
        // contents when the program got it, or shares it with other addresses. Or
        // another thread wrote there that ran at the same time.
        unknown,
        // The recording does not tell where the page is in the memory of the machine.
        // Something can have written it.
        no_page
    };
    Kind kind = Kind::none;
    // What wrote some of it last. For something outside of the instructions, this is
    // the next one of the lane, which can be missing.
    std::optional<uint64_t> event;
};

// Finds where instructions come from.
class CodeSources
{
  public:
    // The store must outlive this. Throws FormatError and Cancelled, like `find`.
    CodeSources(const Store &store, std::vector<CodeUse> uses, Progress *progress = nullptr);

    // In the order of the uses.
    const std::vector<CodePlace> &places() const { return places_; }
    // For the uses with these numbers. Throws UnavailableError when the recording does
    // not have the memory writes.
    std::vector<CodeSource> find(const std::vector<size_t> &wanted) const;

  private:
    class PageSearch;

    // The last write of an instruction so far.
    struct Found
    {
        CodeSource::Kind kind = CodeSource::Kind::none;
        std::optional<uint64_t> event;
        // Later writes have larger numbers: how often the lane was not the origin of the
        // one before, its chunk, and the time in it.
        std::tuple<int, uint32_t, MemoryWalk::Time> order;
        // Whether something else than the bytes of the instruction was written.
        bool differs = false;

        void add(const Found &other);
    };
    // The bytes of an instruction that are in one page of memory.
    struct Piece
    {
        // Position in the wanted ones.
        size_t use = 0;
        const rxt::Form *form = nullptr;
        // Number of the first byte in the instruction and in the page.
        uint32_t first = 0, offset = 0;
        // One bit for each byte whose last write is not known yet.
        uint64_t missing = 0;
        // Only what happened in the lane before this time matters. The instruction of
        // the lane is the one that finds the bytes.
        uint32_t chunk = 0;
        MemoryWalk::Time end = 0;
        uint64_t instruction = 0;
        Found found;
    };
    struct Page
    {
        // With the first address of the page. A physical one belongs to a lane, too,
        // because only this lane is searched.
        CodePlace place;
        // An event that finds the page.
        uint64_t event = 0;
        // Whether the instructions ran in another lane at the same time, so that nobody
        // knows what happened first.
        bool is_elsewhere = false;
        std::vector<Piece> pieces;
    };

    // For uses of a segment. `order` has their numbers from `begin` on.
    void find_places(const std::vector<size_t> &order, size_t begin, size_t end);
    std::vector<Page> split(const std::vector<size_t> &wanted) const;
    void search(std::vector<Page> &pages, int depth) const;
    // What is missing in memory that comes from the process of which this one is a copy.
    std::vector<Page> find_origins(const std::vector<Page> &pages) const;
    // The same memory in the lanes of what ran at the same time.
    std::vector<Page> find_others(const std::vector<Page> &pages) const;
    // What a program had mapped there when the instruction ran, if that is known.
    std::optional<MappedMemory> find_memory(const Page &page, const Piece &piece) const;
    // Whether something that this instruction is the first one to find is new. Otherwise
    // it can have been there before the recording, or a part of it, began.
    bool is_new(uint32_t lane, uint64_t instruction) const;

    const Store &store_;
    const History &history_;
    Progress *const progress_;
    const std::vector<CodeUse> uses_;
    // `CodePlace::memory` of each address space.
    std::vector<uint32_t> memories_;
    std::vector<CodePlace> places_;
    // Of the next page, when an instruction is in two of them. A physical one can be
    // anywhere.
    std::vector<std::optional<CodePlace>> next_places_;
    // Whether the page of a machine is not known, or that of the other part.
    std::vector<uint8_t> has_no_page_;
};
} // namespace chernobog::trace

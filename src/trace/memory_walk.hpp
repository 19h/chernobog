#pragma once
#include "state.hpp"
#include "translations.hpp"
#include <functional>

namespace chernobog::trace
{
// Memory that somebody asks for at an event, and what the chunks of the lane tell
// about it.
//
// In a program, the instructions of one address space see the wanted memory at
// its address. In a machine they can see each page of it at several addresses,
// or at none, and that changes with time.
class MemoryWalk
{
  public:
    // Everything that a chunk tells about memory has a time: twice the position
    // of the instruction before which it happens, and one more for what this
    // instruction does itself.
    using Time = uint32_t;
    static constexpr Time time_before(uint32_t position) { return 2 * position; }
    static constexpr Time time_of(uint32_t position) { return 2 * position + 1; }

    struct Range
    {
        uint64_t address = 0, size = 0;
        // Whether it is a range of physical memory.
        bool is_physical = false;
    };
    // Wanted bytes that follow each other from an address on: a virtual one that
    // instructions use, or a physical one.
    struct View
    {
        uint64_t address = 0;
        size_t size = 0;
        // Number of the first one among all wanted bytes.
        size_t first = 0;
    };
    // A part of the wanted range. They follow each other.
    struct Part
    {
        uint64_t address = 0;
        size_t size = 0;
        // Missing when it is not known, or no memory.
        std::optional<uint64_t> physical;
        // Number of its first byte among the wanted ones. Missing when the
        // recording cannot tell the contents because of `absence`.
        std::optional<size_t> first;
        Absence absence = Absence::no_page;
    };

    // One thing that a chunk tells about memory.
    struct Touch
    {
        enum class Kind : uint8_t
        {
            read,
            write,
            // By something other than the instructions.
            change,
            // Nothing has changed, but the recorder has looked at the memory.
            contents,
            // Execution was left out, so that all memory may be different.
            gap
        };
        Kind kind = Kind::read;
        Time time = 0;
        uint64_t address = 0, size = 0;
        // Null when they were not observed.
        const uint8_t *bytes = nullptr;
        // Whether it is about all memory, and has no address.
        bool is_everywhere = false;
        // Whether the address is a physical one.
        bool is_physical = false;
        // Another one for each touch of a chunk.
        uint32_t number = 0;

        // Whether it tells what was there before.
        bool is_look() const { return kind == Kind::read || kind == Kind::contents; }
    };
    // Gets each touch of the wanted memory, once for every view that it meets and
    // for every part of its contents. The bytes are those of the wanted ones from
    // number `begin` to before number `end`, or null. The view is null for a touch
    // of all memory. False when the rest of the chunk does not matter.
    using Visit = std::function<bool(const Touch &touch, const View *view, size_t begin, size_t end,
                                     const uint8_t *bytes)>;
    // Whether one of the wanted bytes from number `first` to number `last`
    // matters. Both are included.
    using Matters = std::function<bool(size_t first, size_t last)>;

    // How a chunk has to be read.
    struct Plan
    {
        size_t segment = 0;
        // Whether instructions can have used the memory.
        bool has_accesses = true;
    };

    // The range is that of the address space in which the event runs, at this
    // moment.
    MemoryWalk(const Store &store, uint64_t event, Moment moment, const Range &range,
               Progress *progress);

    // How a chunk of the lane has to be read, or nothing when it is not about the
    // wanted memory. Reads alone are no reason when they are not wanted.
    std::optional<Plan> plan(uint32_t chunk, const Matters &matters, bool wants_reads = true) const;
    // Passes on what a chunk tells from one time to before another one, in its
    // order. This can be called from several threads.
    void run(const Plan &plan, Time begin, Time end, const Visit &visit) const;

    // The event of an instruction of a segment, or the next one of the lane for
    // what happens behind the last instruction. Nothing when there is none.
    std::optional<uint64_t> event_at(size_t segment, Time time) const;

    uint32_t lane() const { return lane_; }
    // The place of the moment: a chunk of the lane, and a time in it.
    uint32_t chunk() const { return chunk_; }
    Time time() const { return time_; }
    const std::vector<Part> &parts() const { return parts_; }
    // Where the wanted bytes are, in ascending order of the addresses: in the
    // address space of the event, or in physical memory, where a view does not
    // leave its page.
    const std::vector<View> &places() const { return places_; }
    // Number of wanted bytes that have a place. None of them counts twice.
    size_t size() const { return size_; }
    // Whether the recording is about a machine.
    bool is_machine() const { return translations_ != nullptr; }
    // Whether the recording has everything that changes memory, apart from what
    // is shared.
    bool has_changes() const { return has_changes_; }
    // What a program had mapped at an address at the moment, if that is known.
    std::optional<MappedMemory> find_mapping(uint64_t address) const;
    // Whether others can change the memory at an address without an event.
    bool is_shared(uint64_t address) const;
    // Whether this is possible for any wanted byte of a program.
    bool is_any_shared() const;

  private:
    class Views;

    // Splits the range into parts.
    void find_parts(const Range &range, const Setting &setting, Translations::Time moment);
    // Whether instructions of a chunk can have used bytes that matter. It is
    // given by its index and its number there.
    bool is_used(const rxt::Index &group, size_t number, const Matters &matters,
                 bool wants_reads) const;
    // Whether a byte of a memory page from `begin` to before `end` matters.
    static bool does_matter(const View &view, uint64_t page, size_t begin, size_t end,
                            const Matters &matters);

    const Store &store_;
    const History &history_;
    // Null for a program.
    const Translations *translations_ = nullptr;
    Progress *const progress_;
    uint32_t lane_ = 0, chunk_ = 0;
    Time time_ = 0;
    // The position of the instruction in the lane.
    uint64_t instruction_ = 0;
    std::optional<uint32_t> space_;
    bool has_changes_ = false;
    std::vector<Part> parts_;
    std::vector<View> places_;
    size_t size_ = 0;
};

// Runs work on several parts of a recording, with threads when it is worth it.
// `instructions` is how many of them have to be restored.
void run_batch(size_t count, uint64_t instructions, const std::function<void(size_t)> &work);
// Most chunks that are restored at the same time.
constexpr size_t largest_batch = 32;
} // namespace chernobog::trace

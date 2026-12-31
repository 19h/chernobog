#pragma once
#include "progress.hpp"
#include "rxt/recording.hpp"
#include <list>
#include <memory>
#include <mutex>

namespace chernobog::trace
{
class Allocations;
struct AllocatorFunction;
class History;
class Invocations;
class StateReader;
struct TextChoice;
class TextUses;
class Texts;
class Translations;

// Consecutive instructions of a chunk that ran in one context and window
// without a gap between them.
struct Span
{
    // Positions in the chunk.
    uint32_t begin = 0, end = 0;
    uint64_t context = 0, window = 0;
    // Whether the chunk says that execution was left out directly before.
    bool after_gap = false;
};

struct Spans
{
    // They cover all instructions. None is empty.
    std::vector<Span> list;
    // Whether execution was left out after the last instruction.
    bool ends_in_gap = false;
};
Spans find_spans(const rxt::Chunk &chunk);

// A chunk with its path.
struct Section
{
    rxt::Chunk chunk;
    // Local forms; see `rxt::Chunk::forms`.
    std::vector<uint32_t> path;
    // See `Spans`.
    std::vector<Span> spans;
    bool ends_in_gap = false;

    const Span &span_at(uint32_t position) const;
};

// An executed instruction.
struct Execution
{
    // Its number among the events of the recording.
    uint64_t event = 0;
    // Position in `rxt::Recording::lanes`, and the number within the lane.
    uint32_t lane = 0;
    uint64_t instruction = 0;
    uint64_t context = 0, window = 0;
    // It lives as long as the store.
    const rxt::Form *form = nullptr;
    // Missing when the instruction retired, or when the recording does not
    // tell; see `rxt::Capability::outcomes`.
    std::optional<rxt::Outcome> outcome;
    // Whether execution was left out between it and the previous instruction of
    // the lane.
    bool after_gap = false;
};

// An open recording. It numbers the events of all lanes and keeps the chunks
// that were used last. All functions can be called from several threads. They
// throw FormatError when the recording is damaged.
//
// Within a lane, the numbers have the order of execution. Chunks of different
// lanes are ordered by the time when they ended, because the exact order of
// their instructions is not known.
class Store
{
  public:
    // The instructions of a chunk among all events.
    struct Segment
    {
        uint64_t first = 0;
        uint32_t instructions = 0;
        // Position in `rxt::Recording::lanes`.
        uint32_t lane = 0;
        uint32_t chunk = 0;

        uint64_t end() const { return first + instructions; }
    };
    struct LaneData
    {
        rxt::Forms forms;
        // One for each `rxt::index_group` chunks.
        std::vector<rxt::Index> index;
        // The segment of every chunk.
        std::vector<uint32_t> segments;
    };

    static constexpr size_t default_cache = size_t(128) << 20;

    // `owner` keeps the bytes of the file alive.
    Store(std::shared_ptr<const void> owner, Bytes file, size_t cache_bytes = default_cache);
    // Does not keep in memory what it has read of the file.
    explicit Store(const std::shared_ptr<const MappedFile> &file,
                   size_t cache_bytes = default_cache);

    const rxt::Recording &recording() const { return recording_; }
    const LaneData &lane(size_t number) const { return lanes_[number]; }
    // One for every chunk, in the order of their events.
    const std::vector<Segment> &segments() const { return segments_; }
    // Number of recorded instructions.
    uint64_t events() const { return segments_.empty() ? 0 : segments_.back().end(); }
    // The segment of an event, which must exist.
    size_t segment_of(uint64_t event) const;
    // The event of an instruction of a lane, or nothing when the lane has fewer
    // instructions.
    std::optional<uint64_t> event_of(uint32_t lane, uint64_t instruction) const;
    // The number of an event, which must exist, among the instructions of its lane.
    uint64_t instruction_of(uint64_t event) const;
    // Nothing when the lane has no instructions.
    std::optional<uint64_t> last_event(uint32_t lane) const;

    // The chunk of a segment without its path.
    rxt::Chunk chunk(size_t segment) const;
    // A walk over many segments sets `keep` to false. It then leaves those in
    // the cache that others are using.
    std::shared_ptr<const Section> section(size_t segment, bool keep = true) const;
    // What the chunks of an index of a lane have used, see `LaneData::index`.
    // They are read when they are needed for the first time.
    std::shared_ptr<const rxt::UsedBytes> used_bytes(uint32_t lane, size_t group) const;
    // An event that exists.
    Execution execution(uint64_t event) const;
    Execution execution(size_t segment, const Section &section, uint32_t position) const;

    // What the system around the instructions did. The first call reads every
    // chunk, while others wait. It lives as long as the store.
    const History &history(Progress *progress = nullptr) const;
    // Where the pages of a machine were, read in the same way.
    const Translations &translations(Progress *progress = nullptr) const;
    // All calls, found in the same way. Throws UnavailableError when the recording
    // does not tell which instructions follow each other.
    const Invocations &invocations(Progress *progress = nullptr) const;
    // All texts, found in the same way. Throws UnavailableError when the recording has
    // no contents of memory.
    const Texts &texts(Progress *progress = nullptr) const;
    // Which of them some instructions used. The last ones are kept.
    std::shared_ptr<const TextUses> text_uses(const TextChoice &choice,
                                              Progress *progress = nullptr) const;
    // Memory that programs got from these functions and from those of the emulator. The
    // last ones are kept. Throws what the constructor of `Allocations` does.
    std::shared_ptr<const Allocations> allocations(const std::vector<AllocatorFunction> &functions,
                                                   Progress *progress = nullptr) const;
    // Restores registers and memory. It lives as long as the store.
    const StateReader &states() const { return *states_; }

    // Checks every digest, restores every instruction and reads every event.
    // Progress counts the instructions.
    void verify(Progress *progress = nullptr) const;

  private:
    struct Entry
    {
        std::shared_ptr<const Section> section;
        size_t bytes = 0;
        std::list<size_t>::iterator use;
    };
    struct UsedEntry
    {
        uint32_t lane = 0;
        size_t group = 0;
        std::shared_ptr<const rxt::UsedBytes> bytes;
    };

    Store(std::shared_ptr<const void> owner, rxt::Recording recording, size_t cache_bytes);

    void number_events();
    std::shared_ptr<const Section> read_section(size_t segment) const;

    std::shared_ptr<const void> owner_;
    rxt::Recording recording_;
    rxt::AllForms forms_;
    std::vector<LaneData> lanes_;
    std::vector<Segment> segments_;
    size_t cache_bytes_;
    mutable std::mutex mutex_;
    // By segment. The segment that was used last comes first in `uses_`.
    mutable std::unordered_map<size_t, Entry> cache_;
    mutable std::list<size_t> uses_;
    mutable size_t cached_bytes_ = 0;
    mutable std::mutex used_mutex_;
    // The one that was used last comes first.
    mutable std::list<UsedEntry> used_;
    mutable std::mutex history_mutex_;
    mutable std::shared_ptr<const History> history_;
    mutable std::mutex translations_mutex_;
    mutable std::shared_ptr<const Translations> translations_;
    mutable std::mutex invocations_mutex_;
    mutable std::shared_ptr<const Invocations> invocations_;
    mutable std::mutex texts_mutex_;
    mutable std::shared_ptr<const Texts> texts_;
    mutable std::mutex text_uses_mutex_;
    // The one that was used last comes first.
    mutable std::list<std::shared_ptr<const TextUses>> text_uses_;
    mutable std::mutex allocations_mutex_;
    // The same for these.
    mutable std::list<std::shared_ptr<const Allocations>> allocations_;
    std::shared_ptr<const StateReader> states_;
};
} // namespace chernobog::trace

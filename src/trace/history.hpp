#pragma once
#include "kinds.hpp"
#include "progress.hpp"
#include "store.hpp"
#include <map>
#include <tuple>

namespace chernobog::trace
{
// Addresses from `first` to `last`, both included.
struct AddressRange
{
    uint64_t first = 0;
    uint64_t last = ~uint64_t(0);

    bool operator==(const AddressRange &other) const
    {
        return first == other.first && last == other.last;
    }
};

// Memory as instructions of the recording saw it. The same address can have
// other contents in another address space.
struct AddressSpace
{
    // One that a process of an emulated operating system had. A process gets
    // another one when it runs another program. A process that was forked has
    // its own copy.
    struct OfProcess
    {
        // Position in `rxt::Recording::lanes`.
        uint32_t lane = 0;
        uint64_t process = 0;
        // The recorder's number, which only this one has in its lane.
        uint64_t number = 0;
        // The first instruction of the lane that can use it, and the first one
        // that cannot.
        uint64_t begin = 0;
        std::optional<uint64_t> end;
        // How the process ended while it had this address space.
        std::optional<rxt::Ending> ending;
        // Whether the lane has it from its origin.
        bool is_copy = false;
    };
    // Otherwise the translation tables with which CPUs of a machine read
    // instructions, in any lane. They are not a process: the guest can use them
    // for several ones, and nothing tells when it uses their memory for others.
    std::variant<OfProcess, rxt::TranslationEvent> owner;
    // Recorded instructions that ran in it, and the first and last event.
    uint64_t instructions = 0;
    uint64_t first = 0, last = 0;

    const OfProcess *process() const { return std::get_if<OfProcess>(&owner); }
    const rxt::TranslationEvent *translation() const
    {
        return std::get_if<rxt::TranslationEvent>(&owner);
    }
};

// An image while it was loaded at one place. When it is loaded again, that is
// another one.
struct LoadedImage
{
    rxt::Module module;
    uint32_t lane = 0;
    // Position in `History::spaces`. Missing for an image that was named for a
    // machine, which every address space can have.
    std::optional<uint32_t> space;
    // The first instruction of the lane that finds it, and the first one that
    // does not.
    uint64_t begin = 0;
    std::optional<uint64_t> end;
    // Whether the lane has it from its origin.
    bool is_copy = false;
    // Whether another image was loaded later that has some of its addresses.
    bool is_covered = false;

    bool contains(uint64_t address) const { return address - module.base < module.size; }
    bool is_loaded_at(uint64_t instruction) const
    {
        return begin <= instruction && (!end || instruction < *end);
    }
};

// A change of what an address space has as memory.
struct MappingChange
{
    // Position in `History::spaces`.
    std::optional<uint32_t> space;
    // The first instruction of the lane that finds it.
    uint64_t instruction = 0;
    std::variant<rxt::MapEvent, rxt::UnmapEvent, rxt::ProtectEvent> event;

    bool contains(uint64_t address) const
    {
        return std::visit([address](const auto &range)
                          { return address - range.address < range.length; }, event);
    }
};

// Memory that an instruction found mapped at an address.
struct MappedMemory
{
    // What was mapped. It lives as long as the history. Its access can have
    // changed since.
    const rxt::MapEvent *source = nullptr;
    // See `rxt::access`.
    uint8_t access = 0;
    // The first instruction of the lane that finds it, and the first one that
    // does not find it at this address.
    uint64_t begin = 0;
    std::optional<uint64_t> end;
};

// Where an instruction ran, as far as the recording tells.
struct Setting
{
    // Position in `History::spaces`.
    std::optional<uint32_t> space;
    std::optional<uint64_t> privilege;

    bool operator==(const Setting &other) const
    {
        return space == other.space && privilege == other.privilege;
    }
};

// Consecutive instructions of a chunk with the same setting. None is empty.
struct Stay
{
    // Positions in the chunk.
    uint32_t begin = 0, end = 0;
    Setting setting;
};

struct ThreadEnd
{
    uint32_t lane = 0;
    uint64_t context = 0;
    rxt::Ending ending;
};

// What the events of a chunk tell about.
struct ChunkKinds
{
    // Before the first instruction, between the others, and after the last one.
    // In a chunk without instructions everything is at the end.
    KindSet start, inside, end;

    KindSet all() const { return start | inside | end; }
};

// What the system around the instructions did, derived from all chunks. It does
// not change. Everything is empty when the recording does not tell.
class History
{
  public:
    // Reads every chunk. Throws FormatError and Cancelled.
    explicit History(const Store &store, Progress *progress = nullptr);

    const std::vector<AddressSpace> &spaces() const { return spaces_; }
    // Those of a lane follow each other in the order in which they were loaded.
    const std::vector<LoadedImage> &images() const { return images_; }
    const std::vector<ThreadEnd> &thread_ends() const { return thread_ends_; }

    // The settings of all instructions of a chunk that belongs to `segment`.
    std::vector<Stay> stays(size_t segment, const rxt::Chunk &chunk) const;
    // The address space of all instructions of a segment, which can be unknown.
    // Nothing when they may have different ones.
    std::optional<std::optional<uint32_t>> only_space(size_t segment) const;
    // Position in `images` of the one that has the address for an instruction
    // of a lane. An image that was loaded later replaces older ones.
    std::optional<uint32_t> find_image(uint32_t lane, uint64_t instruction,
                                       const std::optional<uint32_t> &space,
                                       uint64_t address) const;
    // Positions in `images` and in `spaces` of what an event of a lane names:
    // `rxt::Module::number`, and an event for a process or for translation
    // tables.
    std::optional<uint32_t> find_module(uint32_t lane, uint64_t number) const;
    std::optional<uint32_t> find_space(uint32_t lane, const rxt::SystemEvent &event) const;
    // The last event of another process before this one separated from it. Nothing
    // when the address space of this one is not a copy from there.
    std::optional<uint64_t> find_origin(uint32_t lane, const std::optional<uint32_t> &space) const;
    // What an instruction of a lane found at an address. Nothing when it was
    // not mapped, or when the recording does not tell about mappings.
    std::optional<MappedMemory> find_memory(uint32_t lane, uint64_t instruction,
                                            const std::optional<uint32_t> &space,
                                            uint64_t address) const;

    // The setting at the start of a segment, before its events.
    const Setting &start(size_t segment) const { return segments_[segment].start; }
    // Changes the setting when the event is about it. `lane` has the event.
    void apply(uint32_t lane, const rxt::Event &event, Setting &setting) const;
    // The translation tables of the CPU of a machine. Nothing when it uses none,
    // or when the recording does not tell.
    std::optional<rxt::Tables> tables(const Setting &setting) const;

    // Whether an event of a segment tells the contents of some of this memory. The
    // range does not wrap around. Its addresses are physical ones in a machine
    // whose pages the recording knows, and otherwise those of any address space.
    bool has_contents(size_t segment, uint64_t address, uint64_t size) const;

    // What the events of the recording and those of a segment tell about.
    KindSet kinds() const { return kinds_; }
    const ChunkKinds &chunk_kinds(size_t segment) const { return segments_[segment].kinds; }
    // What lies directly before the first instruction of a segment and after its
    // last one. That includes events of the chunks around it.
    KindSet kinds_before(size_t segment) const;
    KindSet kinds_after(size_t segment) const;
    // What can belong to an instruction of the segment.
    KindSet kinds_at(size_t segment) const
    {
        return kinds_before(segment) | chunk_kinds(segment).inside | kinds_after(segment);
    }

  private:
    struct SegmentState
    {
        // Before the events of the chunk.
        Setting start;
        // Of the first instruction.
        std::optional<uint32_t> space;
        bool is_only_space = true;
        ChunkKinds kinds;
        // Memory whose contents events tell, in ascending order. There are gaps
        // between the ranges.
        std::vector<AddressRange> contents;
    };
    // Positions in `spaces_`, `images_` and `mappings_`.
    struct LaneState
    {
        size_t first_space = 0, end_space = 0;
        size_t first_image = 0, end_image = 0;
        size_t first_mapping = 0, end_mapping = 0;
    };
    // Whether there is translation, root, upper root and tag.
    using TranslationKey = std::tuple<bool, uint64_t, uint64_t, uint64_t>;
    class Builder;

    static TranslationKey key_of(const rxt::TranslationEvent &event);

    const Store &store_;
    std::vector<AddressSpace> spaces_;
    std::vector<LoadedImage> images_;
    // Those of a lane follow each other in their order.
    std::vector<MappingChange> mappings_;
    std::vector<ThreadEnd> thread_ends_;
    KindSet kinds_;
    std::vector<SegmentState> segments_;
    std::vector<LaneState> lanes_;
    std::map<TranslationKey, uint32_t> translations_;
};

// Finds where events ran. Reading events that are close to each other is fast.
class SettingReader
{
  public:
    // The store must outlive the reader.
    explicit SettingReader(const Store &store, Progress *progress = nullptr)
        : store_(store), history_(store.history(progress))
    {
    }
    Setting setting(uint64_t event);
    // Position in `History::images` of the one in which an instruction ran with
    // this setting.
    std::optional<uint32_t> image(const Execution &execution, const Setting &setting);

  private:
    const Store &store_;
    const History &history_;
    std::optional<size_t> segment_;
    std::vector<Stay> stays_;
};
} // namespace chernobog::trace

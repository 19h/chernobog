#pragma once
#include "history.hpp"
#include <stdexcept>
#include <tuple>

namespace chernobog::trace
{
// Thrown when a query depends on something that the recording does not have.
// An empty result would look as if it had not happened.
struct UnavailableError : std::runtime_error
{
    using std::runtime_error::runtime_error;
};

// Memory that an instruction reads or writes.
struct AccessRange
{
    AddressRange addresses;
    bool reads = true, writes = true;

    bool operator==(const AccessRange &other) const
    {
        return addresses == other.addresses && reads == other.reads && writes == other.writes;
    }
};

// Which events are wanted. Everything that is set must apply.
struct Filter
{
    // Where the instruction starts. Empty stands for every address.
    std::vector<AddressRange> addresses;
    // Positions in `rxt::Architecture::registers`. The instruction must change
    // one of them, unless there are none.
    std::vector<size_t> registers;
    // The instruction must access one of them, unless there are none.
    std::vector<AccessRange> accesses;
    // Positions in `History::images`. The instruction must be in one of them
    // while it is loaded, unless there are none. `addresses` then count from
    // the first byte of the image.
    std::vector<uint32_t> images;
    // Positions in `History::spaces`. The instruction must run in one of them,
    // unless there are none.
    std::vector<uint32_t> spaces;
    // The instruction must have one of these flows, or something of `kinds` must
    // have happened to it or next to it as `Happenings` tells, unless both are
    // empty.
    FlowSet flows;
    KindSet kinds;
    // Position in `rxt::Recording::lanes`.
    std::optional<uint32_t> lane;
    std::optional<uint64_t> context, window;
    // Numbers of events. `end` is not included.
    uint64_t begin = 0, end = ~uint64_t(0);

    bool operator==(const Filter &other) const
    {
        const auto members = [](const Filter &filter)
        {
            return std::tie(filter.addresses, filter.registers, filter.accesses, filter.images,
                            filter.spaces, filter.flows, filter.kinds, filter.lane, filter.context,
                            filter.window, filter.begin, filter.end);
        };
        return members(*this) == members(other);
    }
};

// Finds events. The store must outlive the query. An operation throws Cancelled
// when its progress is cancelled, which it notices after each chunk.
class Query
{
  public:
    // Throws UnavailableError. The progress is used when images, address spaces
    // or happenings are wanted and nobody has asked for the history yet.
    Query(const Store &store, Filter filter, Progress *progress = nullptr);

    // The first event from `event` on.
    std::optional<uint64_t> next(uint64_t event, const Progress *progress = nullptr) const;
    // The last event before `event`.
    std::optional<uint64_t> previous(uint64_t event, const Progress *progress = nullptr) const;
    // At most `limit` events from `event` on, in ascending order.
    std::vector<uint64_t> list(uint64_t event, size_t limit,
                               const Progress *progress = nullptr) const;
    // The last events before `event`, at most `limit`, in ascending order.
    std::vector<uint64_t> list_before(uint64_t event, size_t limit,
                                      const Progress *progress = nullptr) const;
    uint64_t count(Progress *progress = nullptr) const;
    // How often each form was executed, by the position of the lane and the
    // number of the form.
    std::vector<std::vector<uint64_t>> executions(Progress *progress = nullptr) const;
    // How many of these did not complete, because the instruction faulted or was
    // undone. Zero can also mean that the recording does not tell.
    std::vector<std::vector<uint64_t>> failures(Progress *progress = nullptr) const;
    // The first or the last event of each form, or `no_event`.
    static constexpr uint64_t no_event = ~uint64_t(0);
    std::vector<std::vector<uint64_t>> first_events(Progress *progress = nullptr) const
    {
        return outer_events(Side::first, progress);
    }
    std::vector<std::vector<uint64_t>> last_events(Progress *progress = nullptr) const
    {
        return outer_events(Side::last, progress);
    }
    // How many of the events ran in each address space, by its position in
    // `History::spaces`. The last number is for those without one.
    std::vector<uint64_t> count_by_space(Progress *progress = nullptr) const;

    // The segments that can have wanted events, and the positions of these events
    // in one of them. Both ascend.
    std::vector<size_t> segments() const;
    std::vector<uint32_t> positions(size_t segment,
                                    const std::shared_ptr<const Section> &section) const;

  private:
    enum class Side : uint8_t
    {
        first,
        last
    };
    // An image that is wanted, with ascending numbers of the forms in it.
    struct ImagePart
    {
        // Position in `History::images`.
        uint32_t image;
        std::vector<uint32_t> forms;
    };
    // What a lane has to offer.
    struct Selection
    {
        // Ascending numbers of the wanted forms. Not used when all are wanted.
        std::vector<uint32_t> forms;
        // The wanted images of the lane.
        std::vector<ImagePart> parts;
        // The chunks of each group that can contain wanted events.
        std::vector<rxt::ChunkSet> chunks;
    };
    // Positions in a chunk. `end` is not included.
    struct Run
    {
        uint32_t begin = 0, end = 0;
    };
    // The instructions of a chunk that are wanted, if they are also in a run.
    struct Choice
    {
        const Section &section;
        // Flags for each local form and for each position. Empty when all are
        // wanted.
        std::vector<uint8_t> forms, positions;

        bool has(uint32_t position) const
        {
            return (forms.empty() || forms[section.path[position]]) &&
                   (positions.empty() || positions[position]);
        }
    };

    void check_available() const;
    void check_types() const;
    // Without kinds, the flow is a property of the forms.
    bool chooses_flows() const { return !filter_.flows.empty() && filter_.kinds.empty(); }
    // Whether forms are chosen by address, image, register or flow.
    bool chooses_forms() const
    {
        return !filter_.addresses.empty() || !filter_.images.empty() ||
               !filter_.registers.empty() || chooses_flows();
    }
    Selection select(uint32_t lane) const;
    std::vector<uint32_t> select_forms(const Store::LaneData &data) const;
    std::vector<ImagePart> select_images(uint32_t lane) const;
    // Leaves only those that change a wanted register and have a wanted flow.
    void keep_wanted(const Store::LaneData &data, std::vector<uint32_t> &forms) const;
    void keep_changing(const Store::LaneData &data, std::vector<uint32_t> &forms) const;
    rxt::ChunkSet select_by_access(uint32_t lane, size_t group) const;
    // For a filter with kinds.
    rxt::ChunkSet select_by_type(const Store::LaneData &data, size_t group) const;
    bool is_wanted_space(const std::optional<uint32_t> &space) const;
    // Whether all instructions of a segment find an image at its addresses, or
    // none of them. Nothing when it depends on the instruction.
    std::optional<bool> is_present(uint32_t image, size_t segment) const;
    bool may_match(size_t segment) const;
    // Whether all instructions of a segment with a wanted form are wanted, as
    // far as images and address spaces decide it.
    bool is_uniform(size_t segment) const;
    // The instructions of a chunk that fit by event, context, window and
    // address space.
    std::vector<Run> runs(size_t segment, const Section &section) const;
    // The section must outlive the choice.
    Choice choose(size_t segment, const std::shared_ptr<const Section> &section) const;
    // A flag for each local form that is one of `wanted`, which ascend.
    static std::vector<uint8_t> flag_forms(const rxt::Chunk &chunk,
                                           const std::vector<uint32_t> &wanted);
    std::vector<uint8_t> find_types(size_t segment,
                                    const std::shared_ptr<const Section> &section) const;
    std::vector<uint8_t> find_in_images(size_t segment, const Section &section) const;
    std::vector<uint8_t> find_accesses(const Store::Segment &segment, const Section &section,
                                       const std::vector<uint8_t> &forms) const;
    bool is_wanted(bool write, uint64_t address, uint64_t size) const;
    // Calls `add` with a lane, a form and a number of wanted executions, not in
    // parallel. The same form can come several times.
    template <typename Add> void each_count(Progress *progress, Add add) const;
    // Adds what the index knows and returns the segments that must be read.
    template <typename Add> std::vector<size_t> count_indexed(Add &add) const;
    std::vector<std::vector<uint64_t>> outer_events(Side side, Progress *progress) const;
    // The first segment from a chunk of the lane on that has a form and can have
    // wanted events, or the last one in front of this chunk.
    std::optional<size_t> find_segment(uint32_t lane, uint32_t form, size_t chunk, Side side) const;
    // Finds the first or last events of forms in a segment and removes these
    // forms.
    void find_outer(size_t segment, Side side, std::vector<uint32_t> &forms,
                    std::vector<uint64_t> &events) const;
    // One number for every form of every lane.
    std::vector<std::vector<uint64_t>> for_forms(uint64_t value) const;

    const Store &store_;
    Filter filter_;
    // Only when the filter needs it.
    const History *history_ = nullptr;
    std::vector<Selection> lanes_;
};
} // namespace chernobog::trace

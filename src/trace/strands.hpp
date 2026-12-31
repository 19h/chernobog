#pragma once
#include "common_places.hpp"
#include <list>

namespace chernobog::trace
{
// The instructions of a thread or CPU in the order in which it ran them, without those
// of others. Its positions count from its first instruction on.
class Strand
{
  public:
    // Consecutive instructions of a chunk.
    struct Piece
    {
        // The position of the first one.
        uint64_t first = 0;
        size_t segment = 0;
        // Positions in the chunk.
        uint32_t begin = 0, end = 0;
        // Whether execution was left out since the last piece.
        bool after_gap = false;

        uint64_t behind() const { return first + (end - begin); }
    };

    // Number in `CommonPlaces::recordings`.
    size_t recording = 0;
    // Position in `rxt::Recording::lanes`.
    uint32_t lane = 0;
    uint64_t context = 0;

    // Adds instructions behind the others.
    void add(size_t segment, uint32_t begin, uint32_t end, bool after_gap);

    uint64_t size() const { return pieces_.empty() ? 0 : pieces_.back().behind(); }
    const std::vector<Piece> &pieces() const { return pieces_; }
    // The number in `pieces` of the one that has a position, which must exist.
    size_t piece_at(uint64_t position) const;
    uint64_t event_at(const Store &store, uint64_t position) const;
    // The first position whose event is not before this one.
    uint64_t position_of(const Store &store, uint64_t event) const;

  private:
    std::vector<Piece> pieces_;
};

// The strands of the executions that fit a filter, of which only the lane, the context,
// the window and the events count. They have the order of their first events.
std::vector<Strand> find_strands(const Store &store, size_t recording, const Filter &filter,
                                 Progress *progress = nullptr);

// Reads the places of a strand. Reading near the last position is fast.
class StrandReader
{
  public:
    // Everything must outlive the reader.
    StrandReader(const CommonPlaces &places, const Strand &strand)
        : places_(places), store_(places.store(strand.recording)), strand_(strand)
    {
    }

    const Strand &strand() const { return strand_; }
    const Store &store() const { return store_; }
    // The places from a position to the end of its piece. They stay valid until this
    // is called again.
    struct Block
    {
        const uint32_t *places = nullptr;
        uint64_t count = 0;
    };
    Block read(uint64_t position);
    uint64_t event_at(uint64_t position) { return strand_.event_at(store_, position); }

  private:
    const std::vector<uint32_t> &load(size_t segment);

    const CommonPlaces &places_;
    const Store &store_;
    const Strand &strand_;
    size_t piece_ = 0;
    // The segments that were used last, the newest one first.
    static constexpr size_t most_segments = 4;
    std::list<std::pair<size_t, std::vector<uint32_t>>> loaded_;
};
} // namespace chernobog::trace

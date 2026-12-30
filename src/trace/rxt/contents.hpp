#pragma once
#include "recording.hpp"
#include "system.hpp"

// Contents of memory that events name. The memory of a guest is much larger than
// what the instructions of a chunk use, so its bytes have pages of their own.
namespace chernobog::trace::rxt
{
// Bytes of a block, which is a stream of a page. Only the last one of a page can
// be shorter.
constexpr size_t contents_block = size_t(64) << 10;

// Reads contents. It keeps the last page and block, because neighbours in memory
// are often neighbours here.
class ContentsReader
{
  public:
    // The recording must outlive the reader.
    explicit ContentsReader(const Recording &recording) : recording_(recording) {}

    // Bytes from a place on, but not always all that follow it. There are none
    // when the file lacks them, for example because the recorder was interrupted.
    // They live until the next call. Throws FormatError.
    Bytes read(const ContentsPlace &place);

  private:
    // Whether the block has the byte at a place.
    bool has_byte(const ContentsPlace &place) const
    {
        return begin_ && begin_->lane == place.lane &&
               place.offset - begin_->offset < block_.bytes().size;
    }

    const Recording &recording_;
    const PageRef *page_ref_ = nullptr;
    Page page_;
    // Where the block begins. Missing when there is none.
    std::optional<ContentsPlace> begin_;
    Stream block_;
};

// Passes on each block of the contents of a lane, with its offset in them. Throws
// FormatError when they have holes.
void walk_contents(const Recording &recording, const Lane &lane,
                   const std::function<void(uint64_t, Bytes)> &visit);
} // namespace chernobog::trace::rxt

#include "contents.hpp"

namespace chernobog::trace::rxt
{
namespace
{
constexpr const char *damaged = "contents of memory";
} // namespace

Bytes ContentsReader::read(const ContentsPlace &place)
{
    if (!has_byte(place))
    {
        const Lane *lane = recording_.find_lane(place.lane);
        const PageRef *page = lane ? lane->contents_page(place.offset) : nullptr;
        if (!page)
            return {};
        begin_.reset();
        if (page != page_ref_)
        {
            page_ref_ = nullptr;
            page_ = recording_.load(*page);
            page_ref_ = page;
        }
        const uint64_t block = (place.offset - page->base) / contents_block;
        if (block >= UINT16_MAX)
            return {};
        // Streams have numbers from 1 on.
        block_ = page_.stream(uint16_t(block + 1));
        if (block_.bytes().size > contents_block)
            fail_invalid(damaged);
        begin_ = ContentsPlace{place.lane, page->base + block * contents_block};
        if (!has_byte(place))
            return {};
    }
    return block_.bytes().from(size_t(place.offset - begin_->offset));
}

void walk_contents(const Recording &recording, const Lane &lane,
                   const std::function<void(uint64_t, Bytes)> &visit)
{
    uint64_t end = 0;
    for (const PageRef &place : lane.contents)
    {
        if (place.base != end)
            fail_invalid("contents of memory out of order");
        const Page page = recording.load(place);
        const uint32_t streams = page.header().streams;
        bool is_last = false;
        for (uint32_t number = 1; number <= streams; ++number)
        {
            if (number > UINT16_MAX)
                fail_invalid(damaged);
            const Stream stream = page.stream(uint16_t(number));
            const Bytes block = stream.bytes();
            if (is_last || !block.size || block.size > contents_block)
                fail_invalid(damaged);
            visit(end, block);
            is_last = block.size < contents_block;
            end += block.size;
        }
    }
}
} // namespace chernobog::trace::rxt

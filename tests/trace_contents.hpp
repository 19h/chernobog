#pragma once
#include "trace/rxt/contents.hpp"
#include "trace/rxt/writer.hpp"

#include <algorithm>
#include <map>
#include <optional>
#include <vector>

// Writes contents of memory for the events of recordings that tests make.
class ContentsWriter
{
  public:
    // They are in the contents of a lane, and events of any lane can name them.
    struct Kept
    {
        chernobog::trace::rxt::ContentsPlace place;
        std::vector<uint8_t> bytes;
    };

    explicit ContentsWriter(chernobog::trace::rxt::RecordingWriter &file) : file_(file) {}

    // Adds bytes to the contents of a lane that has not ended. `first_size` of
    // them get a page of their own, unless there are fewer.
    const Kept &keep(uint32_t lane, const std::vector<uint8_t> &bytes, size_t first_size)
    {
        using namespace chernobog::trace;
        const uint64_t offset = ends_[lane];
        for (size_t at = 0; at < bytes.size();)
        {
            const size_t rest = bytes.size() - at;
            const size_t size = at || !first_size || first_size > rest ? rest : first_size;
            rxt::PageBuilder page(rxt::PageKind::contents, lane, offset + at);
            for (size_t block = 0; block * rxt::contents_block < size; ++block)
            {
                const size_t begin = block * rxt::contents_block;
                Output stream;
                stream.raw(
                    {bytes.data() + at + begin, std::min(size - begin, rxt::contents_block)});
                page.stream(uint16_t(block + 1), std::move(stream));
            }
            file_.append(page);
            at += size;
        }
        ends_[lane] += bytes.size();
        kept.push_back({{lane, offset}, bytes});
        return kept.back();
    }

    // An event that memory has them. Without a place there are only zeros.
    static void tell(chernobog::trace::rxt::LaneWriter &lane, uint64_t address, uint64_t size,
                     const std::optional<chernobog::trace::rxt::ContentsPlace> &place)
    {
        chernobog::trace::Output payload;
        payload.varint(address);
        payload.varint(size);
        payload.varint(place ? uint64_t(place->lane) + 1 : 0);
        if (place)
            payload.varint(place->offset);
        lane.system_event(chernobog::trace::rxt::system_code::contents, std::move(payload));
    }

    std::vector<Kept> kept;

  private:
    chernobog::trace::rxt::RecordingWriter &file_;
    std::map<uint32_t, uint64_t> ends_;
};

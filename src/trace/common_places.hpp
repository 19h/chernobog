#pragma once
#include "common_images.hpp"
#include <array>
#include <atomic>
#include <deque>
#include <map>
#include <mutex>
#include <tuple>

namespace chernobog::trace
{
// Some executions of one of several recordings.
struct ComparedPart
{
    // Its number in `CommonPlaces::recordings`.
    size_t recording = 0;
    Filter filter;

    bool operator==(const ComparedPart &other) const
    {
        return recording == other.recording && filter == other.filter;
    }
};

// An instruction where several recordings can have it. Equal addresses are different
// places when other code was there.
struct CommonPlace
{
    // For code that was in no image.
    static constexpr uint32_t outside = ~uint32_t(0);

    // Position in `CommonImages::list`, or `outside`.
    uint32_t image = outside;
    // Counted from the first byte of the image.
    uint64_t address = 0;
    // Has the mode and the bytes. It is from the first of the recordings that has the
    // place, and belongs to its store.
    const rxt::Form *form = nullptr;
    // Where the image was then.
    uint64_t base = 0;
    uint32_t recording = 0;

    // By image, address, and code.
    bool operator<(const CommonPlace &other) const;
};

// An address in one of the images of `CommonImages`, or `CommonPlace::outside` of them.
struct CommonAddress
{
    uint32_t image = CommonPlace::outside;
    uint64_t address = 0;

    bool operator<(const CommonAddress &other) const
    {
        return std::tie(image, address) < std::tie(other.image, other.address);
    }
    bool operator==(const CommonAddress &other) const
    {
        return image == other.image && address == other.address;
    }
};

// Whether two instructions do the same. They can have addresses in them that differ
// because their images were loaded elsewhere. An instruction without bytes is the
// same as every other one without bytes.
bool is_same_code(const rxt::Form &one, uint64_t base, const rxt::Form &other, uint64_t other_base);

// Gives every instruction of several recordings a number, which is equal when the
// place is. Can be used from several threads.
class CommonPlaces
{
  public:
    static constexpr uint32_t nowhere = ~uint32_t(0);

    CommonPlaces(std::vector<ComparedRecording> recordings, bool by_name,
                 Progress *progress = nullptr);
    CommonPlaces(const CommonPlaces &) = delete;
    CommonPlaces &operator=(const CommonPlaces &) = delete;

    const std::vector<ComparedRecording> &recordings() const { return recordings_; }
    const Store &store(size_t recording) const { return *recordings_[recording].store; }
    const CommonImages &images() const { return images_; }

    // Whether the code can be compared, because all recordings have the bytes.
    bool has_bytes() const { return has_bytes_; }
    // The number does not tell anything about the order. Which recording is the first
    // one is only known when all their instructions have a number.
    CommonPlace get(uint32_t number) const;

    // The place of an address, for an instruction that can be there or elsewhere.
    CommonAddress find(size_t recording, uint32_t lane, uint64_t instruction,
                       const std::optional<uint32_t> &space, uint64_t address) const;

  private:
    friend class PlaceReader;
    struct Lane
    {
        // For every form one more than its last number, or zero.
        std::vector<std::atomic<uint32_t>> known;
        // Instructions that find other images than the one before them. They ascend.
        std::vector<uint64_t> changes;
        explicit Lane(size_t forms) : known(forms) {}
    };

    uint32_t number_of(size_t recording, uint32_t lane, uint32_t form, uint64_t instruction,
                       const std::optional<uint32_t> &space) const;
    uint32_t add(const CommonPlace &place) const;

    const std::vector<ComparedRecording> recordings_;
    const CommonImages images_;
    bool has_bytes_ = true, has_modes_ = true;
    // Whether the recording has something that depends on the address space.
    std::vector<bool> depends_on_space_;
    // By recording and lane.
    mutable std::vector<std::deque<Lane>> lanes_;
    // Not a shared one: that of some MinGW runtimes does not always keep others out.
    mutable std::mutex mutex_;
    mutable std::vector<CommonPlace> places_;
    // The numbers of the different code at an address of an image.
    mutable std::map<std::pair<uint32_t, uint64_t>, std::vector<uint32_t>> numbers_;
};

// The places of the instructions of a segment, in parts in which each form has only
// one place.
class PlaceReader
{
  public:
    // Everything must outlive the reader.
    PlaceReader(const CommonPlaces &places, size_t recording, size_t segment,
                const Section &section);

    // Goes to the next part. False when there is none.
    bool next();
    // Positions in the chunk.
    uint32_t begin() const { return begin_; }
    uint32_t end() const { return end_; }
    // The place of an instruction of the part, by its local form.
    uint32_t place(uint32_t form)
    {
        if (numbers_[form] == CommonPlaces::nowhere)
            number(form);
        return numbers_[form];
    }
    // Where an address is that an instruction of the part uses.
    CommonAddress find(uint64_t address)
    {
        const uint64_t page = address >> rxt::page_bits;
        const Page &known = pages_[page % pages_.size()];
        if (known.part != part_ || address - known.first > known.last - known.first)
            return look_at(page, address);
        return {known.image, address - known.base};
    }

  private:
    // Consecutive addresses of a page that are in one image, or in none.
    struct Page
    {
        // They are only valid in this part, of which the first one has the number 1.
        size_t part = 0;
        // Both are included.
        uint64_t first = 0, last = 0;
        uint32_t image = CommonPlace::outside;
        uint64_t base = 0;
    };

    void number(uint32_t form);
    CommonAddress look_at(uint64_t page, uint64_t address);
    std::optional<uint32_t> space() const
    {
        return stays_.empty() ? std::nullopt : stays_[stay_].setting.space;
    }

    const CommonPlaces &places_;
    const size_t recording_;
    const Store::Segment &segment_;
    const Section &section_;
    // The first instruction of the chunk.
    const uint64_t first_;
    // Where the parts end, in ascending order.
    std::vector<uint32_t> ends_;
    std::vector<Stay> stays_;
    size_t part_ = 0, stay_ = 0;
    uint32_t begin_ = 0, end_ = 0;
    std::vector<uint32_t> numbers_;
    std::array<Page, 256> pages_;
};
// The place of every instruction of a segment.
std::vector<uint32_t> read_places(const CommonPlaces &places, size_t recording, size_t segment,
                                  const Section &section);
} // namespace chernobog::trace

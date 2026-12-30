#pragma once
#include "history.hpp"
#include "text_finder.hpp"

namespace chernobog::trace
{
// A text that instructions of a recording have used.
struct Text
{
    using Edge = FoundText::Edge;
    enum : uint32_t
    {
        // Addresses that all address spaces of a machine have in common.
        common_space = ~uint32_t(0),
        unknown_space = common_space - 1
    };

    // Position in `History::spaces`, or one of these.
    uint32_t space = unknown_space;
    uint64_t address = 0;
    // In bytes.
    uint64_t size = 0;
    TextEncoding encoding = TextEncoding::utf8;
    // See `FoundText`.
    Edge begin = Edge::unknown, end = Edge::unknown;
    bool is_read = false, is_written = false, is_from_outside = false;
    // The first event that shows all of it, because the last character was written
    // or read then for the first time. It can have been a part of a longer text that
    // became this one. And the last event that used any of it.
    uint64_t first = 0, last = 0;
    // The first event that finds one of its characters, after an older text at this
    // address was used for the last time.
    uint64_t begun = 0;
    // How many different texts began at this address in its address space.
    uint32_t versions = 1;
    // Where its bytes are in those of all texts, and how many of them.
    uint64_t offset = 0;
    uint32_t stored = 0;

    // Whether the recording shows where it ends, and all of it.
    bool is_complete() const { return end == Edge::zero && stored == size; }
};

// The space of a text at an address that an instruction uses.
uint32_t find_text_space(const Store &store, const Setting &setting, uint64_t address);

// The texts that a recording shows, in the order of their first events. What
// instructions did not use is not among them.
class Texts
{
  public:
    // Of one text and of all, more bytes than these are not kept. The number of
    // the first is even, so that no half of a character is left of UTF-16.
    static constexpr size_t max_text = 4096;
    static constexpr uint64_t max_bytes = uint64_t(256) << 20;

    // Throws UnavailableError when the recording does not have the contents of
    // memory. Progress counts instructions.
    explicit Texts(const Store &store, Progress *progress = nullptr);

    const std::vector<Text> &list() const { return list_; }
    Bytes bytes(const Text &text) const { return {bytes_.data() + text.offset, text.stored}; }
    // In UTF-8.
    std::string read(const Text &text) const;
    // Whether there were more than fit.
    bool is_limited() const { return is_limited_; }

  private:
    std::vector<Text> list_;
    std::vector<uint8_t> bytes_;
    bool is_limited_ = false;
};
} // namespace chernobog::trace

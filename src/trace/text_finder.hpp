#pragma once
#include "text_rules.hpp"
#include <array>
#include <functional>
#include <vector>

namespace chernobog::trace
{
// A text that memory had for some time.
struct FoundText
{
    // What is directly before or behind it.
    enum class Edge : uint8_t
    {
        zero,
        // Something that is no text.
        other,
        // Nobody has looked there at the same time.
        unknown
    };

    uint32_t space = 0;
    uint64_t address = 0;
    TextEncoding encoding = TextEncoding::utf8;
    Edge begin = Edge::unknown, end = Edge::unknown;
    // Whether instructions have read all of it since it was there.
    bool is_read = false;
    // Whether all of it was written, and whether that was by something other than
    // the instructions.
    bool is_written = false, is_from_outside = false;
    // Since when the characters and their end were known. A byte that was read there
    // later was there before, but one that was written was not. And when any of the
    // characters was used last.
    uint32_t first = 0, last = 0;
    // When the first of its characters was there, and when any of them or what is
    // around them was seen for the first time.
    uint32_t begun = 0, seen = 0;
    // In bytes, of which `bytes` can have only the first ones.
    uint64_t size = 0;
    std::vector<uint8_t> bytes;
};

// Follows the memory that instructions use, and finds the texts in it. A text
// consists of characters that were all there at the same time. It counts when
// all of them were read while it was there, or when all of them were written.
// This leaves out what memory had for a moment while a text replaced another
// one.
class TextFinder
{
  public:
    // It ascends by two for an instruction. Something else changes memory at the time
    // before the one of the next instruction. Zero is not used.
    using Time = uint32_t;
    static constexpr Time step = 2;
    enum class Use : uint8_t
    {
        read,
        write,
        // A change that no instruction has made.
        outside
    };
    // A longer text loses its end.
    static constexpr size_t max_text = 65536;
    // A text that nobody has read must stay for so much time to count.
    static constexpr Time least_life = 32 * step;
    // Texts are mostly used within so much time.
    static constexpr Time recent = 4096 * step;

    struct Options
    {
        // Of an address, in bytes.
        unsigned word = 8;
        // Tells whether a number is the address of something that was used, so that
        // it is no text even if it looks like one.
        std::function<bool(uint64_t)> is_address;
    };
    using Found = std::function<void(FoundText &&)>;

    // Every text goes to `found`, some of them several times.
    TextFinder(Options options, Found found);

    // Addresses belong to a space. The same address in another one is another
    // place.
    void see(uint32_t space, Use use, uint64_t address, const uint8_t *bytes, uint64_t size,
             Time time);
    // The contents are not known any more.
    void forget(uint32_t space, uint64_t address, uint64_t size, Time time);
    void forget_all();

  private:
    static constexpr size_t line_size = 64;
    // About 19 MB.
    static constexpr size_t max_lines = 16384;

    // What is known about consecutive bytes. Sets have one bit for each.
    struct Line
    {
        uint64_t number = 0;
        uint32_t space = 0;
        // Of the last use.
        Time last = 0;
        uint64_t known = 0;
        // Used since a text with this byte was found.
        // For each encoding.
        uint64_t fresh[3] = {};
        // The value came with a write, which can be one from outside.
        uint64_t made = 0;
        // Written since the value was there, by instructions or not.
        uint64_t written = 0, outside = 0;
        // The value before could belong to a text, or nobody knew it when another
        // one was written.
        uint64_t cut = 0, unsure = 0;
        // Used as one half of two bytes, or in another way.
        uint64_t halves = 0, others = 0;
        uint8_t bytes[line_size];
        // Since when the byte has this value, and when it was read and written
        // last. Zero when that did not happen since.
        Time since[line_size], read[line_size], write[line_size];
        // When something that is no character of a text replaced one, or was written over
        // a value that nobody knew. Zero when that did not happen.
        Time ended[line_size];
    };
    struct Range
    {
        uint64_t begin = 0, end = 0;
    };
    struct Facts;
    struct Border;

    // The bytes among the `usable` ones that can belong to a text.
    static uint64_t find_parts(const Line &line, uint64_t usable, TextEncoding encoding);
    static uint64_t find_utf16(const Line &line, uint64_t usable, bool is_big_endian);

    static size_t slot_of(uint32_t space, uint64_t number, size_t slots);
    // Null when nothing is known there. It is valid until a line is added.
    Line *find(uint32_t space, uint64_t number);
    Line &find_or_add(uint32_t space, uint64_t number);
    void add_slot(uint32_t position);
    void rebuild_slots(size_t count);
    // Removes lines that were not used recently.
    void make_room(Time time);

    // The known bytes that get another value.
    static uint64_t find_changes(const Line &line, size_t offset, const uint8_t *bytes,
                                 size_t size);
    static void store(Line &line, Use use, size_t offset, const uint8_t *bytes, size_t size,
                      bool is_half, uint64_t changes, Time time);
    // Reports the texts that end because these bytes of a line change, which are a
    // part of a larger change.
    void settle(uint32_t space, uint64_t number, uint64_t changes, const Range &change);
    // `done` has the end of the last text for each encoding.
    void settle_byte(uint32_t space, uint64_t address, const Range &change, uint64_t *done);
    // For the text that ends at an address or goes on there, and that has a fresh
    // character at `inside` or behind it. The result is where it ends.
    uint64_t settle_text(uint32_t space, TextEncoding encoding, uint64_t from, uint64_t inside,
                         const Range &change);
    // Whether a text cannot count yet, because something of this part of it or next to
    // it has just been written.
    bool is_new(uint32_t space, const Range &range, unsigned unit);
    // Tells `stale_` about a use.
    void end_stale(uint32_t space, const Range &change);
    // How far the bytes go on that can belong to a text, and where the last fresh
    // one of them ends. They stop somewhere behind a limit.
    struct Walk
    {
        uint64_t end = 0, last = 0;
    };
    uint64_t walk_back(uint32_t space, uint64_t address, TextEncoding encoding,
                       uint64_t limit = max_text);
    Walk walk_on(uint32_t space, uint64_t address, TextEncoding encoding,
                 uint64_t limit = ~uint64_t(0));
    // Calls `visit` with each line of a range that is known, and with the position
    // of its first byte there and their number.
    template <typename Visit> void each_part(uint32_t space, const Range &range, Visit visit);
    // For bytes that are not known or written later than that.
    void make_stale(uint32_t space, TextEncoding encoding, const Range &range, Time until);

    // Reports the texts of all lines.
    void report_all();
    // For lines in ascending order.
    void report_lines(const std::vector<uint32_t> &order, TextEncoding encoding);
    void report_run(uint32_t space, TextEncoding encoding, Range range);
    // Reports the texts among bytes that can belong to some. `is_over` tells whether
    // they change now. Bytes that were not written later than the result are done,
    // which is zero for a text that is too new.
    Time report(uint32_t space, TextEncoding encoding, const Range &range, bool is_over);
    Time report_text(uint32_t space, TextEncoding encoding, const Range &range,
                     const uint8_t *bytes, bool is_over);
    Facts collect(uint32_t space, TextEncoding encoding, const Range &range);
    // For a text that was written since then, or seen.
    Border look_around(uint32_t space, TextEncoding encoding, uint64_t address, Time written);
    std::optional<uint8_t> byte_at(uint32_t space, uint64_t address);
    FoundText::Edge edge_at(uint32_t space, uint64_t address, unsigned size);
    // Whether the words with these bytes are addresses.
    bool are_addresses(uint32_t space, const Range &range);

    Options options_;
    Found found_;
    std::vector<Line> lines_;
    // Positions in `lines_` plus one, by their numbers and spaces.
    std::vector<uint32_t> slots_;
    // The line that was used last.
    uint32_t recent_ = 0;
    // The time of the last use.
    Time now_ = 0;
    // Bytes without a fresh one among them and the rest of their text, for each
    // encoding, so that nobody looks for one again while they are replaced.
    struct Stale
    {
        uint32_t space = 0;
        Range range;
    };
    std::array<Stale, 3> stale_;
};
} // namespace chernobog::trace
